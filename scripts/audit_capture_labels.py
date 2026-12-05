#!/usr/bin/env python3
"""
audit_capture_labels.py — is the phishing arm actually phishing?

urlscan's free tier cannot filter `verdicts.overall.malicious` (watch_urlscan_brands.py:23), so
`label=phish` really means "hostname with a Vietnamese brand token that urlscan happened to scan".
The feed's `is_official()` correction is exact-domain only: it holds `bidv.com.vn` but not
`bidv.vn`, and knows nothing of `sepay.vn`, `teko.vn`, `vbsp.vn`. The study reads the label as ground
truth, so this measures the damage before the registered n>=500 trigger locks it in — using only
evidence INDEPENDENT of infrastructure (Tranco, the project's allowlists, the three blocklists on
disk), since DNS/TLS/hosting are the study's dependent variables and a label derived from them would be
circular.

Two questions, kept separate: EXCLUSION (positive evidence of a legitimate operator) vs
CORROBORATION (an independent blocklist named it). Neither -> UNCORROBORATED, the honest state for
most of this feed: reporting it as phishing is the audited error, but silently dropping it would
make the arm look clean rather than small, so it prints as its own row.

ONE DELIBERATE EXCEPTION to the no-DNS rule: the registry-wildcard guard. dotPH resolves any
unregistered `.ph`/`.com.ph` name to its ParkLogic parking IP (45.79.222.138, observed 2026-08-16
when 797 brand-token ".ph phishing domains" turned out to be this: one shared IP, zero NS/MX,
unverifiable cert, capture = dotPH's "Redirecting..." ad page). Probe a name that cannot have been
registered; if it resolves, the suffix wildcards, and a candidate inside the wildcard's addresses
has NO REGISTRATION AT ALL. Not the forbidden circularity: the address is the registry's, fixed by
TLD policy (the same artefact family as the `.vn` WHOIS gap) — no phisher, no choice. Like
`hosted_subdomain`, the verdict marks a unit whose registration-level features are undefined.

RUN:  python scripts/audit_capture_labels.py            # audit the conditioned phishing arm
      python scripts/audit_capture_labels.py --all      # audit every live urlscan_brands detection
"""
from __future__ import annotations

import argparse
import datetime as _dt
import glob
import json
import os
import re
import socket
from pathlib import Path
import sys

import pandas as pd
import tldextract

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))
try:
    from _path import ROOT, add_script_dirs
    add_script_dirs()
except ImportError:  # flat public-mirror layout
    ROOT = os.path.dirname(_HERE)

# BELOW the bootstrap, not above it: psl.py lives in scripts/, which is only on sys.path once
# add_script_dirs() has run. Imported above, this module could still be IMPORTED (watch_ct_benign,
# make_infra_assets and four others bootstrap before importing it, so their path is already set) but
# could not be RUN -- and running it is how the gate is audited and how content_map.csv is
# exported on the collector. It was that way from 2026-08-28 (435e6f9) to 2026-08-31, three days
# in which every importer worked and `python3 scripts/audit_capture_labels.py` raised
# ModuleNotFoundError on both machines.
from psl import apex  # noqa: E402
from label_policy import feed_evidence, observable, source_tier

P4_DATASET = os.path.join("data", "processed", "infra", "infra_dataset.csv")
DETECTIONS = os.path.join("data", "raw", "urlscan_brands", "detections.csv")
TOKENS_JSON = os.path.join("data", "processed", "brand_tokens.json")
OUT = os.path.join("data", "interim", "label_audit.csv")
# Every suffix the wildcard guard probed during a run, with what the resolver answered, so the
# data article can publish the probe instead of asking readers to trust the verdicts.
WILDCARD_PROBE_OUT = os.path.join("data", "processed", "infra", "wildcard_probe.csv")
WATCHER_START = "2026-07-30"   # same boundary make_infra_assets.py uses for the live stratum

# include_psl_private_domains=True -- without it every site on a free subdomain host collapses to
# the HOST's registration (`login-bidv.pages.dev` -> `pages.dev`): distinct phishing sites merge
# into one unit carrying Cloudflare's DNS/TLS, which then ranks in Tranco and is excluded as
# "legitimate". watch_host_infra.py used the default until 2026-08-03, so split host_infra.csv
# rows on `captured_at` before trusting `registered_domain`.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)

# No registration of its own: NS/TTL/WHOIS belong to the host, so registration-level features are
# undefined -- counted as their own stratum, not mixed into either arm. `translate.goog` added
# 2026-08-24 (PREREG amendment): it is a rewriting PROXY, so the capture carries Google's
# address, Google's certificate and ns_count 0 whatever the proxied site is, and the language
# evidence is the PROXIED page's -- which may be a legitimate one. Both admitted rows were that.
HOSTED_SUFFIXES = ("pages.dev", "netlify.app", "vercel.app", "web.app", "firebaseapp.com",
                   "webflow.io", "weebly.com", "wixsite.com", "blogspot.com", "github.io",
                   "duckdns.org", "ddns.net", "r2.dev", "workers.dev", "glitch.me", "repl.co",
                   "translate.goog",
                   # Added 2026-11-28 (FREEZE_PLAN.md Amendment 8): platforms found as registrable
                   # domains of report-feed rows by the CIRCL bronze check, and Blogger's country
                   # domains seen in host_infra.csv. `edgeone.dev` (same provider) added the same day, Amendment 9.
                   "b-cdn.net", "edgeone.app", "edgeone.dev", "appdomain.cloud", "builder-preview.com",
                   "5gbfree.com", "elementfx.com", "freewebhostmost.com", "code.blog",
                   "000webhostapp.com",
                   "blogspot.sn", "blogspot.bg", "blogspot.ie", "blogspot.com.eg", "blogspot.ca",
                   "blogspot.com.tr", "blogspot.co.il", "blogspot.in", "blogspot.lt",
                   "blogspot.com.uy", "blogspot.com.mt", "blogspot.be", "blogspot.com.ee",
                   "blogspot.co.ke",
                   # Added 2026-12-05 (FREEZE_PLAN.md Amendment 13): site builders and hosts whose tenants
                   # appeared as subdomains in vn_phishing_live, found by a review of feed hosts that looked
                   # like compromised sites. The last three are Vietnamese site builders.
                   "godaddysites.com", "mybluehost.me", "temporary.site", "usrfiles.com", "ubpages.com",
                   "agilecrm.com", "arweave.io.vn", "webstore.vn", "webmau.vn", "shopweb.com.vn")


# LEXICAL subset of vn_filter.VN_TOKENS: Vietnamese common nouns/verbs only, every brand name
# removed -- brand tokens produced this audit's false positives (`bidv` sits innocently in
# Bidvest, bidvine.de). `dichvucong`, `baohiemxahoi`, `kekhai` are Vietnamese WORDS: spelling
# one out addresses Vietnamese speakers, a fact about LANGUAGE independent of the study's dependent
# variables. Not proof of malice, so the exclusion filters still run first.
VN_LEXICAL = re.compile(
    r"(nganhang|taikhoan|thanhtoan|chuyentien|nhantien|naptien|ruttien|vaytien|tietkiem|tindung|"
    r"chinhphu|congan|thuedientu|baohiem|bhxh|bhyt|dichvucong|kekhai|khaibao|vneid|cccd|canhcuoc|"
    r"muahang|khuyenmai|trungthuong|nhanqua|tichdiem|giaohang|vanchuyen|buukien|donhang|napthe|"
    r"muathe|thecao|khachhang|dangnhap|dangky|xacminh|xacnhan|capnhat|kichhoat|baomat|luadao|"
    r"quocgia|tuvan|vieclam|hosokhaithue)", re.I)


def registrable(host: str) -> str:
    return apex(_EXTRACT(str(host))).lower()


# FIXED probe label, not random: a random one would make two runs disagree about which suffixes
# wildcard whenever resolution is flaky. stdlib resolution on purpose -- dnspython is not on the
# analysis Mac and must not be quietly imported (b15ed86 turned DNS failures into observations).
_WILDCARD_PROBE_LABEL = "phishvn-wildcard-probe-x7q9z3"


def _resolve(name: str) -> frozenset[str]:
    try:
        return frozenset(socket.gethostbyname_ex(name)[2])
    except OSError:
        return frozenset()


_WILDCARD_CACHE: dict[str, frozenset[str]] = {}
_WILDCARD_PROBED_ON: dict[str, str] = {}
# Names the screen had to resolve live because their capture carried no address. Persisted for
# the same reason as the probe answers: two builds minutes apart must see the same registry.
LIVE_RESOLVE_OUT = os.path.join("data", "processed", "infra", "live_resolve_cache.csv")
_LIVE_RESOLVE_CACHE: dict[str, frozenset[str]] = {}
_LIVE_RESOLVE_ON: dict[str, str] = {}
_CACHES_LOADED = False
# PHISHVN_REPROBE=1 (or audit --reprobe) discards both stored caches and asks the network again.
REPROBE = os.environ.get("PHISHVN_REPROBE", "") not in ("", "0")


def _today() -> str:
    return _dt.datetime.now(_dt.timezone.utc).date().isoformat()


def _load_caches() -> None:
    """Read the persisted probe answers so the funnel is a function of the data on disk.

    DETERMINISM (2026-08-21). The registry probe and the no-address fallback both ask live DNS, and
    two builds minutes apart disagreed (wildcard 1,471 vs 1,472) because one suffix answered
    differently. A time-stamped pre-specified design cannot have a population that depends on the minute it was
    built. So the answers are records: read from disk, probed only for names the file has never
    seen, refreshed as a whole only on --reprobe. The file IS the probe; the network is its source."""
    global _CACHES_LOADED
    if _CACHES_LOADED:
        return
    _CACHES_LOADED = True
    if REPROBE:
        return
    for path, cache, when, key in ((WILDCARD_PROBE_OUT, _WILDCARD_CACHE, _WILDCARD_PROBED_ON,
                                    "suffix"),
                                   (LIVE_RESOLVE_OUT, _LIVE_RESOLVE_CACHE, _LIVE_RESOLVE_ON,
                                    "domain")):
        try:
            df = pd.read_csv(path, keep_default_na=False, dtype=str)
        except OSError:
            continue
        for r in df.itertuples(index=False):
            k = getattr(r, key)
            cache[k] = frozenset(a for a in str(r.answers).split(";") if a)
            when[k] = getattr(r, "probed_on", "") or getattr(r, "resolved_on", "")


def wildcard_ips(suffix: str) -> frozenset[str]:
    """The addresses the registry hands out for names that do not exist, one probe per public
    suffix, read from the persisted probe file and asked of the network only for a suffix the
    file has never seen (see _load_caches). Empty set = the suffix does not wildcard."""
    _load_caches()
    if suffix not in _WILDCARD_CACHE and not REPROBE:
        return frozenset()
    if suffix not in _WILDCARD_CACHE:
        _WILDCARD_CACHE[suffix] = (_resolve(f"{_WILDCARD_PROBE_LABEL}.{suffix}")
                                   if suffix else frozenset())
        _WILDCARD_PROBED_ON[suffix] = _today()
    return _WILDCARD_CACHE[suffix]


def _resolve_cached(domain: str) -> frozenset[str]:
    _load_caches()
    if domain not in _LIVE_RESOLVE_CACHE and not REPROBE:
        return frozenset()
    if domain not in _LIVE_RESOLVE_CACHE:
        _LIVE_RESOLVE_CACHE[domain] = _resolve(domain)
        _LIVE_RESOLVE_ON[domain] = _today()
    return _LIVE_RESOLVE_CACHE[domain]


def is_registry_wildcard(domain: str, recorded_ips: frozenset[str] | None = None) -> bool:
    """Are the observed addresses compatible with the registry wildcard probe?

    Prefers capture-time recorded addresses; uncached live queries require explicit reprobe. A
    registered domain parked on the registry's IP is excluded too -- its infrastructure is still the
    registry's. A registered parked name can match too; shared addresses do not prove
    non-registration or benignness. Rotation can also cause missed matches."""
    wc = wildcard_ips(_EXTRACT(str(domain)).suffix)
    if not wc:
        return False
    ips = recorded_ips if recorded_ips else _resolve_cached(domain)
    return bool(ips) and ips <= wc


# Cong An followed by H must be a province starting with H (Hanoi, Haiphong, Hatinh, Haiduong, Hanam, Haugiang, Hoabinh, Hungyen).
# Otherwise "conganh" / "boconganh" is "Bồ Công Anh" (dandelion) or personal name "Công Anh".
NON_POLICE_CONGANH = re.compile(
    r"conganh(?!(?:anoi|aiphong|atinh|aiduong|anam|augiang|oabinh|ungyen))", re.I)

# Dich vu cong followed by nghiep (industrial), nghe (tech), chung (notary), ty (company).
NON_PUBLIC_SERVICE_DVC = re.compile(
    r"dichvucong(?:nghiep|nghe|chung|ty)", re.I)


def is_vn_lexical(domain: str) -> bool:
    d = domain.lower()
    if NON_POLICE_CONGANH.search(d):
        d = NON_POLICE_CONGANH.sub("", d)
    if NON_PUBLIC_SERVICE_DVC.search(d):
        d = NON_PUBLIC_SERVICE_DVC.sub("", d)
    return bool(VN_LEXICAL.search(d))


def is_hosted_subdomain(domain: str) -> bool:
    # `domain == s` since Amendment 8: on a platform outside the PSL's private section every tenant
    # rolls up to the platform's own name as its registrable domain (vcbnxbmn.b-cdn.net -> b-cdn.net),
    # so the suffix test alone never fired for the unit the gate audits.
    return any(domain == s or domain.endswith("." + s) for s in HOSTED_SUFFIXES)


# VNNIC gates `.vn` behind legal-entity or citizen documentation, which inverts the base rate for
# EVERY signal a page can emit about itself. The paperwork makes a real business the likelier
# registrant of `viettelmoney.com.vn` or `vietinbankgold.vn` than a phisher; Vietnamese SMEs sit
# outside Tranco, so `in_tranco == 0` screens none of them back out; a registered business with a
# login page is a business with a login page, which is why `credential_form` is no safer here than
# `renders_vietnamese` -- its own comment already calls it only a candidate signal. Under a gated
# suffix, third-party corroboration is the only admissible evidence.
# The repository measured this twice before the guard existed. 2026-08-03, in make_infra_assets:
# "of 32 conditioned .vn phishing domains, zero blocklist-corroborated, ten (31%) verifiably
# legitimate (bidv.vn, viettelpost.vn, sepay.vn...)". 2026-09-12: of 17 admitted `.vn`, the 9 with
# a `vn_phishing_live` hit are transparent Facebook typosquats and the 8 without one are
# `vietinbankgold.vn`, `viettel-cloud.com.vn`, `vaytienonline365.vn` and the like -- no feed, any
# feed, ever reported them. It is the error load_content_map's docstring names with `sepay.vn` /
# `vnptpay.vn`, reached by a second route: the suffix rather than the host the audit ran on.
# `id.vn` and `io.vn` are the exceptions: they sell cheaply without the entity check, so they keep
# the ordinary rule. Matched on the NAME, never on `_EXTRACT(...).suffix` -- tldextract 3.2.0 and
# 5.3.1 disagree about whether those two are public suffixes (the 2026-08-24 grouping bug), and a
# guard that changes with the installed version is not a guard.
UNGATED_VN_SUFFIXES = (".id.vn", ".io.vn")


def is_registry_gated_vn(domain: str) -> bool:
    d = str(domain).lower()
    return d.endswith(".vn") and not d.endswith(UNGATED_VN_SUFFIXES)


def load_tranco() -> set[str]:
    """Global top-100k plus the Vietnamese slice. Ranking is a reputation signal,
    not evidence that a host or URL is free of phishing."""
    out: set[str] = set()
    for path in (os.path.join("data", "external", "tranco_top100k.csv"),
                 os.path.join("data", "raw", "tranco_vn", "benign.csv")):
        try:
            df = pd.read_csv(path, header=None, low_memory=False, on_bad_lines="skip")
        except OSError:
            continue
        for col in df.columns:
            s = df[col].astype(str).str.lower().str.removeprefix("www.")
            if s.str.contains(".", regex=False, na=False).mean() > 0.5:
                out |= set(s)
    return {d for d in out if d and d != "nan"}


def load_allowlists() -> set[str]:
    """The feed's own official-domain set, the brand-token registry's domains, and the
    trusted-org registry. Absence proves nothing (these are certification lists, not censuses),
    so this is used only to exclude, never to confirm."""
    from watch_urlscan_brands import load_official
    from watch_ct_brands import CT_BRAND_OWNED

    out = {d.lower() for d in load_official()}
    # The CT feed's brand-owned names (docs/decisions/ct-brands-brand-owned.md). That set stays out
    # of load_official() so it cannot move a registered source's filter, which left this gate blind
    # to it: on 2026-09-19 `ahamove.com` stood here as content-corroborated phishing because the
    # operator's own site renders Vietnamese. The gate matches registered domains, so a tenant
    # HOST in the set (`vinpearltravel.cloudhms.io`) is not screened here.
    out |= set(CT_BRAND_OWNED)
    try:
        with open(TOKENS_JSON, encoding="utf-8") as f:
            for tok in json.load(f).get("tokens", []):
                for d in tok.get("domains", []):
                    out.add(d.lower().removeprefix("www."))
    except (OSError, ValueError):
        pass
    for path in glob.glob(os.path.join("data", "raw", "tinnhiem_org", "*.csv")):
        try:
            df = pd.read_csv(path, on_bad_lines="skip", low_memory=False)
        except OSError:
            continue
        for col in df.columns:
            if col.lower() in ("domain", "host", "website", "url"):
                s = (df[col].astype(str).str.lower()
                     .str.replace(r"^https?://", "", regex=True)
                     .str.split("/").str[0].str.removeprefix("www."))
                out |= set(s)
    LEGIT_VN_ENTITIES = {
        "duhocalpha.vn", "giaiphapduhoc.com", "kienthucduhocmy.com",
        "eduwork.vn", "ecinvest.vn", "ntcs.com.vn", "vemaybay2424.com",
        "mobiedu.vn", "edu4life.com.vn", "phatnguoi.com.vn", "checkphatnguoi.com.vn",
        "damsenwaterpark.com.vn", "evnspc.vn", "coopbank.co.tz", "byltbasics.com",
        "booking.com", "safekidsfoundation.org", "nutri-ana.online",
        # partner, fintech integration & legitimate educational/career platforms
        "sobanhang.com", "truedoc.vn", "siten.vn", "bluestar.com.vn", "nghebanker.com",
        "hairbank.net", "honguyenvietnam.org", "isb.vn",
        "jobfinance.vn", "dinhlucsoccer.vn",
        # telecom, insurance partner & official remittance portals
        "vnpthub.vn", "pvi-partners.com.vn", "sacombank-sbr.com.vn",
        "microsoft-vinaphone.vn", "ivan.vn", "labs.com.vn",
        # official corporate portals & tech units
        "viettelsecurity.com", "vnptai.io", "sacombank-sbj.com",
        "dienluctkv.vn", "mobifone8.com.vn", "mobifone8.vn",
        "icdt.vn", "viettelmydata.vn", "viettel-ict.com.vn",
        # polysemic & educational / technology / domain sales platforms
        "quamon.vn", "testbank.vn", "abcm.vn", "xtracking.vn",
        "banker.org.vn", "ibank.com.vn", "investor.pro.vn",
        # fintech, payment soundbox & partner platforms
        "loatingting.vn", "loathanhtoan.com.vn", "quikpay.vn",
        "etsdata.vn", "govi.ai.vn",
        # notary, technology & industrial compound entities
        "dichvucongchung.com.vn", "dichvucongchung.org", "dichvucongnghe.io.vn",
        "dichvucongnghiephc.vn", "xaydungvadichvucongnghiepvanan.com", "dichvucongtybacninh.vn",
        # verified official e-commerce & shipping platforms
        "shopee.vn", "lazada.vn", "tiki.vn", "sendo.vn", "aeon.com.vn", "aeon.vn",
        "giaohangnhanh.vn", "ghn.vn",
        # A white-label "mua sam hoan tien" (shopping cashback) webview embedded in banking apps,
        # admitted on 2026-09-15 as content-corroborated phishing because the error page it shows
        # without the app's token is in Vietnamese. Evidence that does not come from the page:
        # registered 2020-08-08 at a Vietnamese registrar; 377 certificates since 2020 for
        # `webview-<bank>` and `<bank>` names of nine banks plus crm/status/upload; and that bank
        # set overlaps the participants press and bank pages list for a multi-bank cashback
        # platform (CafeF 2023-12-19; tpb.vn). No source names this domain, so WHO operates it is
        # an inference; that it is an operator's platform and not a lure is what is claimed.
        "atcashback.com",
    }
    out |= LEGIT_VN_ENTITIES
    return {d for d in out if d and d != "nan"}


def load_blocklists() -> dict[str, set[str]]:
    """Historical exact-host reports; no parent-domain or sibling propagation.

    URL-scoped feeds remain in the evidence ledger and cannot confirm a hostname.
    A match does not establish source independence or capture-time maliciousness.
    """
    evidence, _ = feed_evidence(Path(ROOT))
    lists = {}
    for host, records in evidence.items():
        for record in records:
            if record['scope'] == 'hostname':
                lists.setdefault(record['source'], set()).add(host)
    return lists


# A password input is only a candidate signal. Legitimate login forms also match;
# a regex over saved markup does not establish visibility, impersonation or exfiltration.
CRED_INPUT = re.compile(r"type\s*=\s*[\"']?password", re.I)


def content_evidence() -> dict[str, dict[str, bool]]:
    """registrable domain -> {renders_vietnamese, credential_form}, from the stored captures.

    Independent list corroboration is sparse for the live stratum (a channel never corroborates
    itself, see own_lists), so content is the positive evidence that keeps working. The language test is `vn_filter.is_vietnamese_text`, the same gate as the URL
    corpus' content manifest, so the two cannot disagree about what "Vietnamese" means. A brand-token
    hit rendering no Vietnamese is substring collision or an out-of-scope global site. NEITHER test
    separates a brand's own portal from an impersonation, so exclusions run first and both are
    evidence, not proof."""
    from vn_filter import is_vietnamese_text, visible_text

    try:
        det = pd.read_csv(DETECTIONS, low_memory=False)
    except OSError:
        return {}
    out: dict[str, dict[str, bool]] = {}
    for _, r in det.iterrows():
        path = r.get("dom_file")
        if not isinstance(path, str) or not os.path.exists(path):
            continue
        reg = registrable(r["domain"])
        cur = out.get(reg)
        if cur and cur["renders_vietnamese"] and cur["credential_form"]:
            continue
        with open(path, encoding="utf-8", errors="ignore") as f:
            html = f.read()
        # visible text, not the raw file: the density threshold cannot survive markup dilution, and scoring
        # html here is what made this gate disagree with the corpus' own on 73 domains.
        ev = {"renders_vietnamese": is_vietnamese_text(visible_text(html)),
              "credential_form": bool(CRED_INPUT.search(html))}
        # a domain may have several captures; any capture carrying the evidence carries it
        out[reg] = ({k: cur[k] or ev[k] for k in ev} if cur else ev)
    return out


# Online-casino vocabulary. Vietnamese gambling sites take brand tokens into their names
# (yy88vnpay.com, fun88vnpay.com, ...) and render Vietnamese, so before 2026-11-27 they entered
# the phishing arm as `vietnamese_content`: 237 of the 655 domains of the 2026-11-25 build. A
# casino is abuse, but not a page that impersonates a brand to take credentials. Any one term in
# the title or the visible text marks the page; "hoàn trả" (rebate) and "nạp đầu" (first deposit)
# are left out because loan and shopping-refund pages use them too. Checked by hand against every
# page the list marked on that build and a sample of the rest.
GAMBLING_TERMS = ("casino", "cá cược", "cá độ", "nhà cái", "nổ hũ", "game bài", "tài xỉu",
                  "xóc đĩa", "baccarat", "bắn cá", "lô đề", "đá gà", "tỷ lệ kèo", "soi kèo", "poker",
                  "rồng hổ", "thể thao ảo", "sòng bài", "slot game", "cược")
GAMBLING_MAP = os.path.join("data", "interim", "gambling_map.csv")


def gambling_terms(text: str) -> list[str]:
    text = text.lower()
    return [t for t in GAMBLING_TERMS if t in text]


def gambling_evidence(until: str | None = None) -> dict[str, list[str]]:
    """registrable domain -> gambling terms found in any stored page title or DOM.

    Reads the urlscan_brands and vn_phishing_live detection logs (the two sources that store a
    page). `until` (ISO date, exclusive) keeps only detections first recorded before it, so the
    map can be rebuilt for a pinned build. Every domain with a readable page gets a row, empty
    when nothing matched, so "looked and found nothing" stays apart from "never looked"."""
    from vn_filter import visible_text

    out: dict[str, list[str]] = {}
    for path in (DETECTIONS, VPL_DETECTIONS):
        try:
            det = pd.read_csv(path, low_memory=False)
        except OSError:
            continue
        for _, r in det.iterrows():
            if until and str(r.get("first_detected", "")) >= until:
                continue
            doc = r.get("dom_file")
            title = r.get("title") if isinstance(r.get("title"), str) else ""
            text = title
            if isinstance(doc, str) and os.path.exists(doc):
                with open(doc, encoding="utf-8", errors="ignore") as f:
                    text += " " + visible_text(f.read())
            elif not title:
                continue
            reg = registrable(r["domain"])
            out[reg] = sorted(set(out.get(reg, [])) | set(gambling_terms(text)))
    return out


# What a lure does that a Vietnamese business page does not have to: it asks. Since 2026-11-27 a
# candidate admitted on its Vietnamese text alone must also show, in a stored page, a visible
# input field (search boxes, hidden fields and buttons do not count), a link to an Android
# package, or the vocabulary of asking for credentials, payment or identity (LURE_TERMS). Without
# any of these the page gives no content evidence of a lure: the 2026-11-25 build's arm held AEON
# MALL's own sites, a real-estate site, job boards, vendor demos, 404s and redirect stubs on that
# tier alone. The rule reads the page only, never a DNS, TLS or WHOIS field.
LURE_TERMS = ("mật khẩu", "otp", "mã xác thực", "xác thực", "số tài khoản", "số thẻ", "cccd",
              "căn cước", "đăng nhập", "nhận thưởng", "giải ngân", "khoản vay", "vay ", "hoàn tiền",
              "tải ứng dụng", "cài đặt ứng dụng", "xác minh", "cập nhật thông tin", "định danh")
LURE_MAP = os.path.join("data", "interim", "lure_map.csv")
# Amendment 6 (same day): the absence of an ask counts only on a page that showed itself. A lure's
# first capture is often a shell: a redirect stub to a random domain ("Đang chuyển hướng..."), a
# JavaScript app that did not render, a near-empty clone with only the portal's title. On the
# 2026-11-25 build the plain rule removed such pages (homecredit-vn.*, kekhaithongtindichvucong.com,
# vn-postindung.online) with the resellers. A page is judged only if its visible text reaches
# JUDGEABLE_CHARS and it is not a shell, and a page that names a government portal off .gov.vn or
# mixes scripts in its title (homoglyphs) is impersonation evidence in itself. The threshold was
# set after reading the removed pages, which the amendment states.
JUDGEABLE_CHARS = 400
_SHELL = re.compile(r"enable javascript|đang chuyển hướng|redirecting", re.I)
_GOV_PORTAL = re.compile(r"cổng dịch vụ công|dịch vụ công quốc gia|bảo hiểm xã hội việt nam|"
                         r"tổng cục thuế|bộ công an|cổng thông tin điện tử chính phủ", re.I)


def mixed_script(s: str) -> bool:
    """True if letters from a non-Latin script sit in a title (homoglyph spoofing)."""
    import unicodedata
    for ch in s:
        if ch.isalpha() and "LATIN" not in unicodedata.name(ch, "LATIN"):
            return True
    return False
_INPUT = re.compile(r"<input\b[^>]*>", re.I)
_SKIP_TYPES = {"hidden", "submit", "button", "checkbox", "radio", "image", "reset", "file"}


def visible_inputs(html: str) -> int:
    n = 0
    for tag in _INPUT.findall(html):
        m = re.search(r"type\s*=\s*[\"']?([a-z]+)", tag, re.I)
        if (m.group(1).lower() if m else "text") in _SKIP_TYPES:
            continue
        if re.search(r"search|tim-?kiem|tìm kiếm|keyword|name\s*=\s*[\"']?q\b", tag, re.I):
            continue
        n += 1
    return n


def lure_evidence(until: str | None = None) -> dict[str, dict]:
    """registrable domain -> {inputs, apk, terms} over its stored pages (urlscan_brands and
    vn_phishing_live DOMs; titles add terms). Only domains with a readable DOM get a row."""
    from vn_filter import visible_text

    out: dict[str, dict] = {}
    for path in (DETECTIONS, VPL_DETECTIONS):
        try:
            det = pd.read_csv(path, low_memory=False)
        except OSError:
            continue
        for _, r in det.iterrows():
            if until and str(r.get("first_detected", "")) >= until:
                continue
            doc = r.get("dom_file")
            if not isinstance(doc, str) or not os.path.exists(doc):
                continue
            with open(doc, encoding="utf-8", errors="ignore") as f:
                html = f.read()
            title = r.get("title") if isinstance(r.get("title"), str) else ""
            text = (title + " " + visible_text(html)).lower()
            reg = registrable(r["domain"])
            cur = out.setdefault(reg, {"inputs": 0, "apk": 0, "terms": set(), "textlen": 0,
                                       "shell": 0, "impersonates": 0})
            vis = visible_text(html)
            if len(vis.strip()) >= cur["textlen"]:
                cur["textlen"] = len(vis.strip())
                cur["shell"] = int(bool(_SHELL.search(vis)))
            cur["impersonates"] = max(cur["impersonates"], int(
                mixed_script(title)
                or (bool(_GOV_PORTAL.search(title + " " + vis[:500])) and not reg.endswith(".gov.vn"))))
            cur["inputs"] = max(cur["inputs"], visible_inputs(html))
            cur["apk"] = max(cur["apk"], int(bool(re.search(r"\.apk\b", html, re.I))))
            cur["terms"] |= {t for t in LURE_TERMS if t in text}
    return out


def load_lure_map(path: str = LURE_MAP) -> dict[str, bool] | None:
    """registrable domain -> True unless its stored page showed itself in full (JUDGEABLE_CHARS of
    visible text, not a shell), asked for nothing and impersonated nothing (Amendment 6). True
    means "Vietnamese text may admit"; False means "vietnamese_content_only". None if absent."""
    if not os.path.exists(path):
        return None
    df = pd.read_csv(path, keep_default_na=False)
    return {r["registered_domain"]: not (int(r["judgeable"]) and not int(r["solicits"])
                                         and not int(r["impersonates"]))
            for _, r in df.iterrows()}


def load_gambling_map(path: str = GAMBLING_MAP) -> dict[str, bool] | None:
    if not os.path.exists(path):
        return None
    df = pd.read_csv(path, keep_default_na=False)
    return {r["registered_domain"]: bool(int(r["gambling"])) for _, r in df.iterrows()}


def load_content_map(path: str) -> dict[str, dict[str, bool]]:
    """Content evidence computed elsewhere: captures live on the Jetson, exclusion lists (Tranco
    especially) on the Mac -- running the whole audit on the Jetson disables every exclusion and
    promotes `sepay.vn`/`vnptpay.vn` to "vietnamese_content", the exact error this script exists to
    catch. Hence `--export-content` on the collector, `--content-map` here. Maps exported before
    2026-08-16 lack credential_form; that evidence loads as absent, never guessed."""
    df = pd.read_csv(path)
    has_cred = "credential_form" in df.columns
    return {r["registered_domain"]: {"renders_vietnamese": str(r["renders_vietnamese"]).strip().lower() in {"1", "true", "yes"},
                                     "credential_form": str(r["credential_form"]).strip().lower() in {"1", "true", "yes"} if has_cred
                                     else False}
            for _, r in df.iterrows()}


# Sources whose report is corroborated ONLY by an independent list, never by what the name or the
# page says (gate amendment of 2026-09-19, docs: label_gate_inputs.md). A certificate-transparency
# hit proves that a name carrying a brand token was set up, not that a lure was served: every
# other phishing source here is a report ABOUT a page or a listing of one. Under the prefix query
# the first eight such names the gate admitted had no list behind any of them, and included a
# contractor's house-building site and a reseller's login page, admitted because the page was in
# Vietnamese or had a form. The content fields still land in label_audit.csv.
LIST_ONLY_SOURCES = ("ct_brands",)


# A channel never corroborates itself (2026-11-25). `historical_feed_match` means an exact-host
# record in ANOTHER list; until this date a vn_phishing_live candidate matched its own row in
# vn_phishing_live/detections.csv (one of label_policy.FEEDS) and was admitted on nothing else.
# vn_phishing_live is fetch_phishing_feeds.py: the union of OpenPhish, URLhaus, Phishing.Database,
# PhishTank and the ChongLuaDao denylist sample, filtered to Vietnamese-targeting names, so the
# sub-feeds its `sources` column names are its own too.
SOURCE_LISTS = {"vn_phishing_live": frozenset({"vn_phishing_live"}),
                "chongluadao_live": frozenset({"chongluadao"})}
SUBFEED_LISTS = {"openphish": "openphish", "chongluadao": "chongluadao"}
VPL_DETECTIONS = os.path.join("data", "raw", "vn_phishing_live", "detections.csv")


def own_lists(ph: pd.DataFrame, vpl_detections: str = VPL_DETECTIONS) -> dict[str, frozenset[str]]:
    """registered_domain -> the lists that cannot corroborate it. A list is excluded only if EVERY
    channel that reported the domain is that list (or fed it): a urlscan candidate that
    vn_phishing_live also listed keeps that list as a second, separate channel. `ph` needs
    `registered_domain` and `source`."""
    sub: dict[str, set[str]] = {}
    if os.path.exists(vpl_detections):
        det = pd.read_csv(vpl_detections, usecols=["domain", "sources"], dtype=str)
        for host, srcs in zip(det["domain"].fillna(""), det["sources"].fillna("")):
            reg = registrable(host)
            if reg:
                sub.setdefault(reg, set()).update(
                    SUBFEED_LISTS[t] for t in srcs.split("|") if t in SUBFEED_LISTS)
    per: dict[str, list[frozenset[str]]] = {}
    for reg, src in zip(ph["registered_domain"], ph["source"]):
        own = set(SOURCE_LISTS.get(src, frozenset()))
        if src == "vn_phishing_live":
            own |= sub.get(reg, set())
        per.setdefault(reg, []).append(frozenset(own))
    return {reg: frozenset.intersection(*v) for reg, v in per.items()}


def corroborating_lists(d: str, blocks: dict[str, set[str]],
                        own: dict[str, frozenset[str]] | None = None) -> list[str]:
    """The lists holding exact host `d`, less the ones that are `d`'s own reporting channel."""
    mine = (own or {}).get(d, frozenset())
    return [name for name, s in blocks.items() if d in s and name not in mine]


# Amendment 10 (2026-11-28). urlscan_brands also searches page titles for generic words. A hit on
# `title:bank` names no brand: "ngân hàng" titles every Vietnamese page about banks (question banks,
# job boards, branch finders, bank-API resellers, fake-receipt generators). Of the 56 admitted
# domains it alone had found on 2026-11-28, about 48 were none of phishing by their titles. A domain
# that only such a query found, and no other source reported, is not admitted on its page's
# language, form or name; a blocklist still admits it (the test sits below the feed match).
GENERIC_TITLE_QUERIES = frozenset({"title:bank"})
URLSCAN_DETECTIONS = os.path.join("data", "raw", "urlscan_brands", "detections.csv")


def generic_query_domains(ph: pd.DataFrame, detections: str = URLSCAN_DETECTIONS) -> frozenset[str]:
    """Registered domains whose every urlscan_brands query was generic and that no other source
    reported. `ph` needs `registered_domain` and `source`. A domain with no ledger row is not
    counted: its query is unknown, not generic."""
    if not os.path.exists(detections):
        return frozenset()
    det = pd.read_csv(detections, dtype=str, usecols=["domain", "brand"]).fillna("")
    det["rd"] = det["domain"].map(registrable)
    queries = det.groupby("rd")["brand"].agg(set)
    generic = {d for d, q in queries.items() if q and q <= GENERIC_TITLE_QUERIES}
    other = set(ph.loc[ph["source"] != "urlscan_brands", "registered_domain"])
    return frozenset(generic - other)


def list_only_domains(ph: pd.DataFrame) -> frozenset[str]:
    """Registered domains that ONLY a list-only source reported. `ph` needs `registered_domain`
    and `source`; a domain another source also reported keeps the ordinary rules."""
    weak = ph["source"].isin(LIST_ONLY_SOURCES)
    return frozenset(set(ph.loc[weak, "registered_domain"]) - set(ph.loc[~weak, "registered_domain"]))


def audit(domains: list[str], use_content: bool = False,
          content_map: dict[str, bool] | None = None,
          ipmap: dict[str, frozenset[str]] | None = None,
          list_only: frozenset[str] = frozenset(),
          own: dict[str, frozenset[str]] | None = None,
          gambling: dict[str, bool] | None = None,
          lure: dict[str, bool] | None = None,
          generic: frozenset[str] = frozenset()) -> pd.DataFrame:
    tranco, allow, blocks = load_tranco(), load_allowlists(), load_blocklists()
    if not tranco:
        print("[!] Tranco lists absent — reputation screening is incomplete; "
              "run on the analysis host, or pass --content-map from the collector.",
              file=sys.stderr)
    content = content_map if content_map is not None else (content_evidence() if use_content else {})
    ipmap = ipmap or {}
    rows = []
    for d in sorted(set(domains)):
        d = observable(d)[0]
        hits = corroborating_lists(d, blocks, own)
        in_tranco, in_allow = d in tranco, d in allow
        ev = content.get(d)
        vi = None if ev is None else ev["renders_vietnamese"]
        pw = None if ev is None else ev["credential_form"]
        lex = is_vn_lexical(d)
        gam = None if gambling is None else gambling.get(d, False)
        # The wildcard guard outranks the positive-evidence verdicts: `vn_lexical` reads only the NAME,
        # and a Vietnamese-rendering capture of a wildcard name predates what the row's infra fields
        # describe. `renders_vietnamese` still lands in the CSV, so past content evidence stays visible.
        if is_hosted_subdomain(d):
            verdict = "hosted_subdomain"
        elif in_tranco or in_allow:
            verdict = "reputation_screened"
        elif is_registry_wildcard(d, ipmap.get(d)):
            verdict = "registry_wildcard"
        # Above the feed match on purpose: a casino is not phishing whoever lists it, and
        # lists do list them. A named verdict so that what it removes stays countable.
        elif gam:
            verdict = "gambling_content"
        elif hits:
            verdict = "historical_feed_match"
        # Placed directly under the blocklist test, which is the point: corroboration still
        # admits under a gated suffix, and nothing the page says about itself does.
        elif is_registry_gated_vn(d) and (pw or vi or lex):
            verdict = "vn_registry_gated"
        # Below the blocklist test for the same reason as the line above: a list still admits.
        # A NAMED verdict for the same reason too: what this rule takes out has to stay countable.
        elif d in list_only and (pw or vi or lex):
            verdict = "list_only_source"
        # Same shape as the line above, for a generic title query (Amendment 10): a named verdict,
        # so that what it removes stays countable.
        elif d in generic and (pw or vi or lex):
            verdict = "generic_title_query"
        # A login form alone is not evidence of impersonating a Vietnamese brand: any site with a
        # sign-in box has one. Up to 2026-11-25 this branch admitted on `pw` alone, and nine
        # ordinary sites reached through a chance urlscan match (citymattress.com,
        # thepioneerwoman.com, ...) entered the phishing arm that way. The form now admits only
        # beside a Vietnamese signal, the page's language or the name; without one the candidate
        # is removed under its own verdict, so what this rule takes out stays countable.
        elif pw and (vi or lex):
            verdict = "credential_form"
        elif pw:
            verdict = "credential_form_only"
        # Vietnamese text alone does not admit a page that showed itself in full and asked for
        # nothing (inputs, an app package, LURE_TERMS) and impersonated nothing (Amendments 5, 6).
        elif vi and lure is not None and not lure.get(d, False):
            verdict = "vietnamese_content_only"
        elif vi:
            verdict = "vietnamese_content"
        elif lex:
            verdict = "vn_lexical"
        elif vi is None and (use_content or content):
            verdict = "no_capture"
        else:
            verdict = "uncorroborated"
        rows.append({"registered_domain": d, "verdict": verdict, "in_tranco": int(in_tranco),
                     "in_allowlist": int(in_allow), "blocklists": ",".join(hits),
                     "renders_vietnamese": "" if vi is None else int(vi),
                     "credential_form": "" if pw is None else int(pw),
                     "vn_lexical": int(lex),
                     "gambling": "" if gam is None else int(gam),
                     # Source-tier policy (v3): an admitted verdict carries the source's
                     # phishing label with the status of its evidence; a removed class carries
                     # no label. Reviewed overrides are applied by build_population, which is
                     # where the review file is joined.
                     **source_tier("phish", verdict,
                                   conflict=bool(hits and (in_tranco or in_allow)))})
    if REPROBE:
        write_wildcard_probe()
    return pd.DataFrame(rows)


def write_wildcard_probe(path: str = WILDCARD_PROBE_OUT) -> int:
    """Persist the probe cache (one row per suffix probed this run). Records only: the verdicts
    never read this file. Returns the number of rows written (0 = nothing probed, no file)."""
    if not _WILDCARD_CACHE:
        return 0
    host = socket.gethostname()
    rows = [{"suffix": s, "probe_name": f"{_WILDCARD_PROBE_LABEL}.{s}",
             "probed_on": _WILDCARD_PROBED_ON.get(s) or _today(),
             "resolver_host": host, "answers": ";".join(sorted(ips)), "wildcards": bool(ips)}
            for s, ips in sorted(_WILDCARD_CACHE.items()) if s]
    if _LIVE_RESOLVE_CACHE:
        lrows = [{"domain": d, "resolved_on": _LIVE_RESOLVE_ON.get(d) or _today(),
                  "resolver_host": host, "answers": ";".join(sorted(ips))}
                 for d, ips in sorted(_LIVE_RESOLVE_CACHE.items())]
        ltmp = f"{LIVE_RESOLVE_OUT}.{os.getpid()}.tmp"
        pd.DataFrame(lrows, columns=["domain", "resolved_on", "resolver_host", "answers"]
                     ).to_csv(ltmp, index=False)
        os.replace(ltmp, LIVE_RESOLVE_OUT)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # Atomic replace: asset builds import this module and can run concurrently with a manual
    # audit; two writers sharing one open file interleave rows.
    tmp = f"{path}.{os.getpid()}.tmp"
    pd.DataFrame(rows, columns=["suffix", "probe_name", "probed_on", "resolver_host",
                                "answers", "wildcards"]).to_csv(tmp, index=False)
    os.replace(tmp, path)
    return len(rows)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--all", action="store_true",
                    help="audit every urlscan_brands detection, not just the conditioned arm")
    ap.add_argument("--live", action="store_true",
                    help="audit the live-stratum conditioned phishing arm with NO TLD restriction, "
                         "recomputed from host_infra.csv (the direction-1 population)")
    ap.add_argument("--content", action="store_true",
                    help="add the Vietnamese-rendering content gate (needs the captures on disk; "
                         "they live on the Jetson, so run this there)")
    ap.add_argument("--export-content", metavar="PATH",
                    help="collector host: write the content map (domain,renders_vietnamese) and "
                         "exit, for --content-map on the analysis host")
    ap.add_argument("--export-gambling", metavar="PATH",
                    help="write the gambling map (domain,gambling,terms) from the stored pages and exit")
    ap.add_argument("--export-lure", metavar="PATH",
                    help="write the lure map (domain,solicits,inputs,apk,terms) from the stored pages and exit")
    ap.add_argument("--until", metavar="DATE",
                    help="with --export-gambling / --export-lure: only detections first recorded before DATE")
    ap.add_argument("--reprobe", action="store_true",
                    help="discard the stored probe/resolve caches and ask the network afresh "
                         "(same as PHISHVN_REPROBE=1); the new answers are written back")
    ap.add_argument("--content-map", metavar="PATH",
                    help="analysis host: read content evidence exported by --export-content")
    args = ap.parse_args()
    if args.reprobe:
        global REPROBE
        REPROBE = True

    if args.export_content:
        ev = content_evidence()
        pd.DataFrame([{"registered_domain": k,
                       "renders_vietnamese": int(v["renders_vietnamese"]),
                       "credential_form": int(v["credential_form"])}
                      for k, v in sorted(ev.items())]).to_csv(args.export_content, index=False)
        print(f"[+] {args.export_content} ({len(ev)} domains with a readable capture)")
        return 0

    if args.export_gambling:
        ev = gambling_evidence(args.until)
        pd.DataFrame([{"registered_domain": k, "gambling": int(bool(v)), "terms": "|".join(v)}
                      for k, v in sorted(ev.items())]).to_csv(args.export_gambling, index=False)
        print(f"[+] {args.export_gambling} ({len(ev)} domains with a page, "
              f"{sum(1 for v in ev.values() if v)} gambling)")
        return 0

    if args.export_lure:
        ev = lure_evidence(args.until)
        rows = [{"registered_domain": k,
                 "solicits": int(bool(v["inputs"] or v["apk"] or v["terms"])),
                 "judgeable": int(v["textlen"] >= JUDGEABLE_CHARS and not v["shell"]),
                 "impersonates": v["impersonates"],
                 "inputs": v["inputs"], "apk": v["apk"], "textlen": v["textlen"],
                 "shell": v["shell"], "terms": "|".join(sorted(v["terms"]))}
                for k, v in sorted(ev.items())]
        pd.DataFrame(rows).to_csv(args.export_lure, index=False)
        print(f"[+] {args.export_lure} ({len(rows)} domains with a stored page, "
              f"{sum(r['solicits'] for r in rows)} asking for something, "
              f"{sum(r['judgeable'] for r in rows)} judgeable)")
        return 0

    ipmap: dict[str, frozenset[str]] = {}
    list_only: frozenset[str] = frozenset()
    own: dict[str, frozenset[str]] = {}
    if args.live:
        df = pd.read_csv(os.path.join("data", "raw", "host_infra", "host_infra.csv"),
                         low_memory=False)
        df["fd"] = pd.to_datetime(df["first_detected"], errors="coerce")
        ph = df[(df["label"] == "phish") & (df["fd"] >= WATCHER_START)]
        cond = (ph["a_records"].fillna("").astype(str).str.strip().astype(bool)
                & (pd.to_numeric(ph["tls_present"], errors="coerce") == 1))
        domains = [registrable(h) for h in ph[cond]["domain"].dropna()]
        live = ph[cond].assign(registered_domain=ph[cond]["domain"].map(registrable))
        list_only = list_only_domains(live)
        own = own_lists(live)
        # Capture-time addresses for the wildcard guard, unioned across attempts so a domain that
        # ever resolved beyond the registry's answer is never mistaken for the wildcard.
        for _, r in ph[cond].iterrows():
            reg = registrable(r["domain"])
            ips = frozenset(x.strip() for x in str(r["a_records"]).split(";") if x.strip())
            ipmap[reg] = ipmap.get(reg, frozenset()) | ips
        scope = "live-stratum conditioned phishing arm, no TLD restriction"
    elif args.all:
        df = pd.read_csv(DETECTIONS, low_memory=False)
        domains = [registrable(h) for h in df["domain"].dropna()]
        scope = f"all urlscan_brands detections ({df['domain'].nunique()} hostnames)"
    else:
        df = pd.read_csv(P4_DATASET)
        domains = list(df[df["arm"] == "phish"]["registered_domain"])
        scope = "conditioned phishing arm"

    cmap = load_content_map(args.content_map) if args.content_map else None
    # BEFORE audit(), not after: write_wildcard_probe() runs inside audit() and writes into this same
    # directory. On a host carrying only data/raw -- the collector, where `--all` is natural -- the
    # directory does not exist and the run dies after every DNS probe it just spent.
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    res = audit([d for d in domains if d], use_content=args.content, content_map=cmap,
                ipmap=ipmap, list_only=list_only, own=own,
                gambling=load_gambling_map(), lure=load_lure_map())
    res.to_csv(OUT, index=False)

    order = ("historical_feed_match", "credential_form", "vietnamese_content", "vn_lexical",
             "vn_registry_gated", "list_only_source", "credential_form_only", "gambling_content", "vietnamese_content_only", "uncorroborated",
             "no_capture", "reputation_screened", "hosted_subdomain", "registry_wildcard")
    n = len(res)
    print(f"[i] scope: {scope} -> {n} registrable domains\n")
    for verdict in order:
        sub = res[res["verdict"] == verdict]
        if len(sub):
            print(f"  {verdict:<22} {len(sub):>4}  ({100 * len(sub) / n:.0f}%)")
    print()
    for verdict in order:
        sub = res[res["verdict"] == verdict]
        if len(sub):
            print(f"[{verdict}] {', '.join(sub['registered_domain'].head(40))}")
    wild = {s: sorted(ips) for s, ips in _WILDCARD_CACHE.items() if ips}
    if wild:
        print("[i] wildcarding suffixes (probe resolved): "
              + "; ".join(f".{s} -> {','.join(ips)}" for s, ips in sorted(wild.items())))
    print(f"\n[+] {OUT}")
    print("[!] 'uncorroborated' is not a phishing label. Any fit that treats it as one is "
          "measuring brand-token co-occurrence, not phishing.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
