#!/usr/bin/env python3
"""
make_infra_data_assets.py — the generated assets of the PhishVN-Infra data article (papers/P4b_infra_data).

WHAT THIS IS. A thin wrapper over the population builder the companion infrastructure study ships
(`make_infra_assets.build_population`) and the funnel/accrual CSVs `make_capture_funnel.py` writes. It
DESCRIBES the corpus: file table, per-source row counts, headline counts sentence, feature
availability per arm, the benign arm's certificate-age marginal, and a survivorship sentence from
the capture audit. Every number the article prints comes from here, so it refreshes with the data
until the deposit freezes.

WHAT THIS IS NOT. A results generator. It never imports `fit_main`, prints no model metric,
compares no arm with another: a Data in Brief article describes data, and the companion study is
the one that will test them after its registered trigger. `check_paper_claims.py --paper p4b`
re-derives every count from the CSVs and forbids evaluation vocabulary in the built PDF.

    python scripts/make_infra_data_assets.py

Reads  data/raw/host_infra/host_infra.csv, data/processed/infra/funnel.csv, accrual.csv,
       label_audit.csv and wildcard_probe.csv (both written by build_population),
       data/interim/content_map.csv, data/interim/gambling_map.csv, data/interim/lure_map.csv, data/raw/ct_benign{,_vn}/seen_domains.txt (where
       present), data/processed/dataset_url.csv (the URL corpus, for the overlap count).
Writes papers/P4b_infra_data/sections/{tab_files,tab_sources,gen_counts,gen_macros,
       tab_funnel,tab_verdicts,tab_timestamps,tab_availability,tab_benign_age,gen_perish}.tex
       and papers/P4b_infra_data/figures/{cert_age_by_arm,funnel_accrual_p4b}.pdf. The accrual
       panel is this article's own: observed admissions per detection day and their running total,
       with no trigger line, projection or calendar bound — those belong to the companion study's
       pre-specification, not to a description of a table.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import os
import re
import sys

import pandas as pd

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))
try:
    from _path import ROOT, add_script_dirs
    add_script_dirs()
except ImportError:  # flat public-mirror layout
    ROOT = os.path.dirname(_HERE)

from genfile import write_generated
from hostname import filter_capture_rows, looks_like_hostname
# The population rule is imported, never restated: the deposit must be exactly the population the
# companion study analyses, or the data article describes a different object from the one cited.
from make_infra_assets import (ARM_COLUMNS, COMPARATOR_ARM, FEATURES_CAT,
                            FEATURES_NUM, INFRA, VOIDED_TRIGGER, WATCHER_START, build_population,
                            most_complete)
from make_capture_funnel import accrual_rows, funnel_rows, write_csv
from audit_capture_labels import is_registry_wildcard, registrable
from watch_ct_brands import CLOUD_INTERNAL_SUFFIXES, CT_BRAND_OWNED, short_token_closed
from watch_urlscan_brands import is_official

SEC = os.path.join(ROOT, "papers", "P4b_infra_data", "sections")
FIG = os.path.join(ROOT, "papers", "P4b_infra_data", "figures")
PROC = os.path.join(ROOT, "data", "processed")
INTERIM = os.path.join(ROOT, "data", "interim")
FUNNEL_CSV = os.path.join(PROC, "infra", "funnel.csv")
ACCRUAL_CSV = os.path.join(PROC, "infra", "accrual.csv")
DATASET_CSV = os.path.join(PROC, "infra", "infra_dataset.csv")
# Written by build_population (the per-candidate verdict table, with the funnel stage that removed
# each) and by the audit's wildcard probe; both are inputs here, never recomputed.
LABEL_AUDIT_CSV = os.path.join(PROC, "infra", "label_audit.csv")
PROBE_CSV = os.path.join(PROC, "infra", "wildcard_probe.csv")
CONTENT_MAP_CSV = os.path.join(INTERIM, "content_map.csv")
GAMBLING_MAP_CSV = os.path.join(INTERIM, "gambling_map.csv")
LURE_MAP_CSV = os.path.join(INTERIM, "lure_map.csv")
VN_SUPP_CSV = os.path.join(ROOT, "data", "raw", "ct_benign_vn", "detections.csv")
P1_URL_CSV = os.path.join(PROC, "dataset_url.csv")
VN_SUPP_START = "2026-08-21"   # the amendment that registered the .vn supplement (PREREG)
VERDICTS = ("historical_feed_match", "credential_form", "vietnamese_content", "vn_lexical",
            "vn_registry_gated", "list_only_source", "generic_title_query", "credential_form_only", "gambling_content",
            "vietnamese_content_only", "uncorroborated",
            "no_capture",
            "reputation_screened", "hosted_subdomain", "registry_wildcard")
# Named, not sliced. `VERDICTS[:4]` put the admit set one careless insertion away from admitting
# whatever landed at index 4 -- which is now `vn_registry_gated`, a REMOVAL reason.
ADMIT_VERDICTS = frozenset({"historical_feed_match", "credential_form",
                            "vietnamese_content", "vn_lexical"})

SOURCE_LABEL = {
    "vn_phishing_live": ("phish", "public blocklist union, VN slice"),
    # Not a live poll like the row above it: the collector unions a GitHub mirror of the
    # ChongLuaDao list, whose urls.txt has not changed since 2024-05-16, with the rotating
    # sample the live page server-renders. Depth is a 2024 snapshot; only the sample is
    # current, and the two sit under one source name (verified 2026-09-23).
    "chongluadao_live": ("phish", "community blocklist, 2024 mirror + live sample"),
    "urlscan_brands": ("phish", "urlscan brand-token queries"),
    "ct_brands": ("phish", "CT brand-token polling"),
    "tinnhiem_benign": ("benign", "trust-registry comparator"),
    "ct_benign": ("benign", "CT-sampled, TLD- and age-matched"),
    "ct_benign_vn": ("benign", "CT-sampled \\texttt{.vn} supplement"),
}

# Timestamp conventions per source, as the collectors write them (verified 2026-08-21):
# watch_host_infra stamps captured_at with datetime.now(); the urlscan, blacklist, blocklist and
# comparator collectors stamp first_detected with the local clock; the two CT collectors write
# naive UTC; tls_* and whois_* carry +00:00. A source absent from this dict is a bug.
TZ_FIRST = {
    "vn_phishing_live": "naive local", "chongluadao_live": "naive local",
    "urlscan_brands": "naive local", "tinnhiem_benign": "naive local",
    "ct_brands": "naive UTC", "ct_benign": "naive UTC", "ct_benign_vn": "naive UTC",
}

# The deposit, as PLAN §3 fixes it: (path in the zip, local file or None, unit, contents). Row
# counts come from the local file; a source that has not written its first row prints 0.
VN_KIND_CSV = os.path.join(PROC, "infra", "vn_registrant_kind.csv")
SELF_INDUCED_CSV = os.path.join(PROC, "infra", "self_induced_hosts.csv")
DEPOSIT = [
    ("README.md", None, "", "Overview, composition counts, usage notes"),
    ("LICENSE", None, "", "CC BY 4.0 licence text"),
    ("CITATION.cff", None, "", "Machine-readable citation metadata"),
    ("MANIFEST.txt", None, "", "SHA-256 checksum and byte size of every file"),
    ("data/host_infra.csv", os.path.join(ROOT, INFRA), "rows",
     "Every capture row, all sources (25 columns)"),
    ("data/infra_dataset.csv", DATASET_CSV, "rows",
     "Conditioned candidates/controls and label policy (20 columns)"),
    ("data/hosted_stratum.csv", os.path.join(ROOT, "data", "processed", "infra",
                                             "hosted_stratum.csv"), "rows",
     "Provider-hosted lures, tenant-level fields only (12 columns)"),
    ("data/funnel.csv", FUNNEL_CSV, "rows", "Phishing-arm funnel: stage, surviving, removed"),
    ("data/accrual.csv", ACCRUAL_CSV, "rows", "Cumulative admitted domains by detection day"),
    ("data/label_audit.csv", LABEL_AUDIT_CSV, "rows",
     "Verdict, evidence flags, removal stage per candidate"),
    # The source-tier policy makes label error a measured quantity; these two files are the
    # measurement (per stratum, with intervals) and the adjudicated verdicts it applied.
    ("data/label_validation.csv", os.path.join(PROC, "infra", "label_validation.csv"), "rows",
     "Blinded two-annotator validation per stratum: agreement, mislabel rate, Wilson interval"),
    ("data/label_review.csv", os.path.join(PROC, "infra", "label_review.csv"), "rows",
     "Adjudicated verdicts applied to reviewed rows (label_status=reviewed)"),
    ("data/wildcard_probe.csv", PROBE_CSV, "rows",
     "Wildcard probe: suffix, probe name, date, answers"),
    ("data/live_resolve_cache.csv", os.path.join(PROC, "infra", "live_resolve_cache.csv"), "rows",
     "Per-candidate fallback DNS answers, lookup date and resolver"),
    # The abstract has always said this ships. It did not, and without it the label gate cannot
    # award content_confirmed, so a reader reproducing the population got 107 admitted domains
    # where the paper reports 215. Two boolean flags per domain, no page content.
    ("data/content_map.csv", CONTENT_MAP_CSV, "rows",
     "Rendered-page evidence per candidate: renders_vietnamese, credential_form"),
    # Same reason as the line above: without it the gate cannot remove gambling pages, and a
    # reader reproducing the population admits the casinos the build removed.
    ("data/gambling_map.csv", GAMBLING_MAP_CSV, "rows",
     "Gambling vocabulary per candidate page: gambling flag and the terms matched"),
    # Same reason again: without it a page admitted on Vietnamese text alone need not ask for
    # anything, and the reader re-admits what the build removed as vietnamese_content_only.
    ("data/lure_map.csv", LURE_MAP_CSV, "rows",
     "Whether a candidate's stored page asks for something: visible inputs, app link, terms"),
    # The validation outputs the paper prints tables from. Ours, computed from the files above,
    # so they carry no third-party terms; deposited because a table nobody can re-derive is a
    # claim, not a record. ip_asn.csv is deliberately NOT here: it caches a third-party routing
    # lookup, and enrich_ip_asn.py rebuilds it from the A records in host_infra.csv.
    ("data/capture_lag.csv", os.path.join(PROC, "infra", "capture_lag.csv"), "rows",
     "Detection-to-capture lag by arm, stratum and source"),
    ("data/validation.csv", os.path.join(PROC, "infra", "validation.csv"), "rows",
     "Field completeness, capture success chain, consistency checks"),
    ("data/hosting_class.csv", os.path.join(PROC, "infra", "hosting_class.csv"), "rows",
     "Per hostname: registered / platform-hosted / uncertain, and the rule that decided"),
    # Two lists a reader needs to apply what Experimental Design says, and cannot rebuild: one
    # rests on the project's own scan ledgers, the other on registrant records that name private
    # persons. Both ship as the conclusion without the evidence that cannot.
    ("data/self_induced_hosts.csv", SELF_INDUCED_CSV, "rows",
     "urlscan-channel hostnames reached through the project's own scans"),
    ("data/vn_registrant_kind.csv", VN_KIND_CSV, "rows",
     "Per \\texttt{.vn} domain: registrant is an organisation or an individual (no names)"),
    ("data/ct_benign_seen.txt", os.path.join(ROOT, "data", "raw", "ct_benign", "seen_domains.txt"),
     "lines", "Matched-arm sampler seen-set"),
    ("data/ct_benign_vn_seen.txt",
     os.path.join(ROOT, "data", "raw", "ct_benign_vn", "seen_domains.txt"), "lines",
     "\\texttt{.vn}-supplement sampler seen-set"),
    ("docs/datasheet.md", None, "", "Datasheet, incl.\\ the five artefacts and the amendment"),
    ("docs/schema.md", None, "", "Column dictionary for both CSV schemas"),
    ("docs/collection_protocol.md", None, "",
     "Collectors, cadence, age rotation, exclusions, gate"),
    ("docs/CHANGELOG.md", None, "", "Version history"),
]


def count_rows(path: str, unit: str) -> int | None:
    if not path or not os.path.exists(path):
        return None
    # host_infra.csv is the one file the deposit does not ship verbatim: rows written before
    # 2026-09-13 whose domain column cannot hold a hostname (a torn line, the 2026-07-20
    # backfill's URLs, a name split with a space) are dropped there, all of them with zero A
    # records. The table counts what the file will contain, not what is on this machine, or
    # make_release refuses to build on the disagreement.
    if os.path.abspath(path) == os.path.abspath(os.path.join(ROOT, INFRA)):
        return filter_capture_rows(path)[0]
    with open(path, encoding="utf-8", errors="ignore", newline="") as f:
        if unit == "rows":
            return sum(1 for _ in csv.reader(f)) - 1
        return sum(1 for ln in f if ln.strip())


def tex_path(p: str) -> str:
    return "\\texttt{" + p.replace("_", "\\_") + "}"


def fmt(n: int) -> str:
    return f"{n:,}".replace(",", "{,}")


def write_files_table() -> dict[str, int]:
    counts: dict[str, int] = {}
    out = io.StringIO()
    out.write("\\begin{table}[h]\n\\centering\\footnotesize\n\\setlength{\\tabcolsep}{4pt}\n"
              "\\caption{Repository structure: every file in "
              "\\nolinkurl{PhishVN-Infra_v1.0.0_open.zip}, with its size or row count at the "
              "build snapshot.}\n\\label{tab:files}\n"
              # Contents wraps: the deposit gained four files in 2026-09 and the widest
              # description then pushed the table 72pt past the margin.
              "\\begin{tabular}{@{}l l >{\\raggedright\\arraybackslash}p{0.46\\linewidth}@{}}\n"
              "\\toprule\nPath & Size/count & Contents \\\\\n"
              "\\midrule\n")
    for path, local, unit, what in DEPOSIT:
        n = count_rows(local, unit) if unit else None
        if not unit:
            size = "n/a"
        else:
            n = n or 0
            counts[path] = n
            size = f"{fmt(n)} {unit}"
        # Descriptions are prose typed by hand into DEPOSIT above, so an underscore in one
        # reaches LaTeX as a subscript and stops the build. Escaped here rather than in each
        # entry: whoever adds the next row should not have to remember.
        out.write(f"\\quad{tex_path(path)} & {size} & {what.replace('_', chr(92) + '_')} \\\\\n")
    out.write("\\bottomrule\n\\end{tabular}\n\\end{table}\n")
    write_generated(os.path.join(SEC, "tab_files.tex"), out.getvalue())
    return counts


# `first_detected` in ct_brands/detections.csv is naive UTC. The deploy of the prefix query
# (docs/decisions/ct-brands-prefix-query.md) and the day the feed's own filters went in
# (docs/decisions/ct-brands-brand-owned.md).
CT_PREFIX_FROM = "2026-09-18T16:45:00"
CT_FILTERS_FROM = "2026-09-19"


def ct_brands_regime_note() -> str:
    """The note under the sources table that says `ct_brands` is three collectors in one column.

    Permanent, unlike the dry-source note above it, and for that reason: that note explained the
    query change only while the source was near-empty, so it would have left the paper at the
    first build in which the new query had produced rows -- the build that needs it. The counts
    are read from the collector's own ledger and the filters are imported from the collector, so
    neither can drift from what ran."""
    n_old = n_new = n_stopped = None
    path = os.path.join(ROOT, "data", "raw", "ct_brands", "detections.csv")
    if os.path.exists(path):
        det = pd.read_csv(path, dtype=str).fillna("")
        new = det["first_detected"] >= CT_PREFIX_FROM
        n_old, n_new = int((~new).sum()), int(new.sum())
        n_stopped = sum(
            1 for d, b in zip(det["domain"], det["brand"])
            if is_official(d, set(CT_BRAND_OWNED)) or d.endswith(CLOUD_INTERNAL_SUFFIXES)
            or not short_token_closed(d, b))
    # the gate works on registered domains, so a tenant host in the set is outside its reach
    n_reg = sum(1 for n in CT_BRAND_OWNED if registrable(n) == n)
    tenant = ("" if n_reg == len(CT_BRAND_OWNED) else
              f". The other {len(CT_BRAND_OWNED) - n_reg} of the set are tenants' hosts on a shared "
              "platform, which a gate that works on registered domains cannot single out")
    old_n = f" ({fmt(n_old)} of the identities it has recorded)" if n_old is not None else ""
    new_n = f" ({fmt(n_new)} identities to this snapshot)" if n_new is not None else ""
    stopped = (f" {fmt(n_stopped)} of the {fmt(n_old + n_new)} identities on record would not be "
               "recorded under those rules; they were, and they stay." if n_stopped is not None else "")
    return (
        "\n\\noindent\\footnotesize\n"
        "\\textit{Note.} \\nolinkurl{ct_brands} was collected under three regimes, and no row is "
        "rewritten when a regime changes. Until 2026-09-18 16:45 UTC the collector asked "
        "\\nolinkurl{crt.sh} for a name pattern with a wildcard at both ends, which that service does "
        "not match against hostnames: it answers with an empty result, not an error, and what it did "
        f"return were organisation-name matches, mostly the brand's own hosts{old_n}. From then it "
        f"asks for names that begin with a brand token{new_n}; a lookalike whose name does not begin "
        "with the token is invisible to this source, and the first run under that query reported a "
        "seven-day window at once, so it is a backfill and not a rate. From "
        f"{CT_FILTERS_FROM} the collector also drops {len(CT_BRAND_OWNED)} names confirmed as the "
        "brand's own, hosts under \\nolinkurl{amazonaws.com}, and names in which a token of four "
        f"characters or fewer is followed by a letter.{stopped} The label gate screens the "
        f"{n_reg} brand-owned names that are registered domains, so none of those reaches the "
        "conditioned population" + tenant + ". From the same date the gate admits a domain that "
        "only this source reported on an independent list match and on nothing the page or the name "
        "says (removal verdict \\texttt{list\\_only\\_source}, Table~\\ref{tab:verdicts}), which is "
        "why the last column of this row is small or zero. A comparison of this source's yield "
        "across either date compares different collectors.\\normalsize\n")


def write_sources_table(df: pd.DataFrame, pop: pd.DataFrame) -> None:
    """Rows per source as collected, and what each contributes to the conditioned population."""
    out = io.StringIO()
    out.write("\\begin{table}[h]\n\\centering\\footnotesize\n"
              "\\caption{Sources in \\nolinkurl{host_infra.csv} at the build snapshot: capture "
              "rows, distinct hostnames, and the registrable domains each source contributes to "
              "the conditioned population.}\n\\label{tab:sources}\n"
              "\\begin{tabular}{@{}l l l r r r@{}}\n\\toprule\n"
              "Source & Label & Channel & Rows & Hostnames & Conditioned \\\\\n\\midrule\n")
    present = list(df["source"].value_counts().index)
    order = [s for s in SOURCE_LABEL if s in present] + sorted(set(present) - set(SOURCE_LABEL))
    for src in order:
        label, channel = SOURCE_LABEL.get(src, ("", "other"))
        sub = df[df["source"] == src]
        n_pop = int((pop["source"] == src).sum())
        out.write(f"{tex_path(src)} & {label or sub['label'].iloc[0]} & {channel} & "
                  f"{fmt(len(sub))} & {fmt(sub['domain'].nunique())} & {fmt(n_pop)} \\\\\n")
    out.write("\\midrule\nAll sources & & & "
              f"{fmt(len(df))} & {fmt(df['domain'].nunique())} & {fmt(len(pop))} \\\\\n"
              "\\bottomrule\n\\end{tabular}\n")
    # A near-empty row in a data descriptor invites exactly one question, so answer it in place.
    # The number is computed, not typed: whichever source is dry, and for how long, is read off the
    # data rather than asserted, so this note cannot go stale the way a hand-written date would.
    if len(df):
        last = (df.groupby("source")["captured_at"].max()
                  .sort_values())
        dry_src = last.index[0]
        dry_rows = int((df["source"] == dry_src).sum())
        if dry_rows < 0.001 * len(df):
            since = str(last.iloc[0])[:10]
            days = (pd.to_datetime(df["captured_at"].max()) - pd.to_datetime(last.iloc[0])).days
            # The last run's own summary line, not a remembered diagnosis. "HTTP 502" and
            # "fourteen unreachable" were hard-coded here and both went stale: crt.sh now answers
            # 404 from one host and 502 from another, and the failing-token count moved to 21 of
            # 34 while 13 tokens answered and genuinely found nothing. A note that asserts a
            # failure mode it is not reading is the hand-written date this comment warns about.
            # 2026-09-18: the line also carries an UNRESOLVED count, and this note ignored it, so
            # it printed "all 190 tokens answered" over a run in which 170 had come back as an
            # empty 200 -- and blamed a degraded upstream for what was the collector's own query
            # pattern (scripts/ct_brands_note.md). Both counts are read now, and
            # the cause is stated as the dated measurement it is.
            queried = failed = unresolved = new_cands = None
            log_path = os.path.join("data", "raw", dry_src, "watch.log")
            if os.path.exists(log_path):
                for line in open(log_path, encoding="utf-8", errors="replace"):
                    m = re.search(r"(\d+)/(\d+) tokens queried.*?-> (\d+) new candidate domains"
                                  r"(?:.*?\| (\d+) FAILED)?(?:.*?\| (\d+) UNRESOLVED)?", line)
                    if m:
                        queried, new_cands = int(m.group(2)), int(m.group(3))
                        failed = int(m.group(4)) if m.group(4) else 0
                        unresolved = int(m.group(5)) if m.group(5) else 0
            if queried:
                parts = []
                if unresolved:
                    parts.append(f"{unresolved} queries came back as an empty answer for a pattern "
                                 "that has never returned a certificate, which the collector books "
                                 "as unresolved rather than as absence")
                if failed:
                    parts.append(f"{failed} came back unreachable after retries")
                upstream = (f"it queried {queried} brand tokens" + ("; " if parts else "")
                            + "; ".join(parts)
                            + f"; and the run yielded \\texttt{{{new_cands} new candidate domains}}")
            else:
                upstream = ("its run log records no summary line, so the split between an "
                            "unreachable upstream and an empty answer cannot be stated here")
            out.write(
                "\n\\noindent\\footnotesize\n"
                f"\\textit{{Note.}} \\nolinkurl{{{dry_src}}} holds {fmt(dry_rows)} rows because it has "
                f"produced nothing since {since}, {days} days before this snapshot. The collector runs on "
                "schedule and exits cleanly"
                + ("; the cause was its own query, and is the first of the regimes described in the "
                   "next note" if dry_src == "ct_brands" else "")
                + f". On the most recent run in this snapshot {upstream}. The row is reported at its "
                "true value rather than dropped: a source that ran "
                "and found nothing is a different fact from one that was never run, and a data descriptor "
                "that silently omits the first is describing a corpus it does not have.\\normalsize\n")
    if "ct_brands" in present:
        out.write(ct_brands_regime_note())
    out.write("\\end{table}\n")
    write_generated(os.path.join(SEC, "tab_sources.tex"), out.getvalue())


def write_counts(df: pd.DataFrame, pop: pd.DataFrame, funnel: dict) -> dict:
    """The headline-count sentence. Every value is also written as a `% key=value` header line
    so the claims checker can compare each one against its own recomputation from the CSVs.
    Returns the keys, which write_macros turns into the prose macros the sections share."""
    fun = list(csv.DictReader(open(FUNNEL_CSV, newline="", encoding="utf-8")))
    live = int(fun[0]["surviving"])
    hosted = next(r for r in fun if r["stage"].startswith("less hosted"))
    wild = next(r for r in fun if r["stage"].startswith("less registry"))
    gate = next(r for r in fun if r["stage"] == "label gate")
    final = int(fun[-1]["surviving"])
    n_hosted, n_wild, n_gate = int(hosted["removed"]), int(wild["removed"]), int(gate["surviving"])
    wild_share = round(100 * n_wild / int(hosted["surviving"]))

    cap = pd.to_datetime(df["captured_at"], errors="coerce")
    first_cap, last_cap = cap.min().date(), cap.max().date()
    # Count the file the READER will hold, not the collector's log. The deposit ships
    # host_infra.csv without the rows whose domain column cannot be a hostname, so describing the
    # log here and the deposit in the file table put two different numbers on one file in one
    # paper -- which is the drift this repository exists to prevent, and the file table's guard
    # does not see this sentence.
    _hostname_ok = df["domain"].astype(str).str.strip().str.lower().map(looks_like_hostname)
    _df_shipped = df[_hostname_ok]
    n_rows, n_hosts = len(_df_shipped), int(_df_shipped["domain"].nunique())
    n_sources = int(df["source"].nunique())
    ph = pop[pop["arm"] == "phish"]
    be = pop[pop["arm"] == "benign"]
    cmp_ = pop[pop["arm"] == COMPARATOR_ARM]
    n_be, n_cmp = len(be), len(cmp_)
    ph_vn = int(ph["registered_domain"].astype(str).str.endswith(".vn").sum())
    be_vn = int(be["registered_domain"].astype(str).str.endswith(".vn").sum())
    assert final == len(ph) == funnel["phish_conditioned"]

    keys = {"rows": n_rows, "hosts": n_hosts, "sources": n_sources,
            "first_cap": first_cap.isoformat(), "last_cap": last_cap.isoformat(),
            "live": live, "hosted": n_hosted, "after_hosted": int(hosted["surviving"]),
            "wild": n_wild, "wild_share": wild_share,
            "wild_share_all": round(100 * n_wild / live),
            "gate": n_gate, "phish": final, "phish_vn": ph_vn,
            "benign": n_be, "benign_vn": be_vn, "comparator": n_cmp}
    header = "".join(f"% {k}={v}\n" for k, v in keys.items())
    body = (
        f"As of the build date (last capture {last_cap.isoformat()}), "
        f"\\texttt{{host\\_infra.csv}} holds {fmt(n_rows)} capture rows over {fmt(n_hosts)} "
        f"distinct hostnames from {n_sources} sources, captured between "
        f"{first_cap.isoformat()} and {last_cap.isoformat()}. In the live stratum (domains first "
        f"detected on or after {WATCHER_START.date().isoformat()}, the day the watcher started) "
        f"the phishing feeds contributed {fmt(live)} candidate registrable domains. Of these, "
        f"{n_hosted} were hosted subdomains; of the {fmt(int(hosted['surviving']))} left after "
        f"that screen, {fmt(n_wild)} ({wild_share}\\%) were registry-wildcard resolutions; "
        f"{n_gate} passed the label gate and "
        f"{final} of those resolved and served TLS at capture, {ph_vn} of them under "
        f"\\texttt{{.vn}}. The matched benign arm (\\texttt{{ct\\_benign}}) holds {fmt(n_be)} "
        f"conditioned registrable domains, {be_vn} of them under \\texttt{{.vn}}, and the "
        f"trust-registry comparator (\\texttt{{tinnhiem\\_benign}}) {n_cmp}; the two are never "
        f"pooled.\n")
    write_generated(os.path.join(SEC, "gen_counts.tex"), header + body)

    # The two strata that sit BESIDE the population, written as their own sentence so a reader
    # meets them where the counts are rather than in a limitation.
    import pandas as _pd
    hs = os.path.join(ROOT, "data", "processed", "infra", "hosted_stratum.csv")
    if os.path.exists(hs):
        _h = _pd.read_csv(hs)
        top = _h["provider"].value_counts()
        top_s = ", ".join(f"\\texttt{{{p.replace('_', chr(92) + '_')}}} ({n})"
                          for p, n in top.head(3).items())
        write_generated(os.path.join(SEC, "gen_strata.tex"),
                        f"% hosted={len(_h)} providers={_h['provider'].nunique()}\n"
                        f"% historical={funnel.get('phish_historical', 0)}\n"
                        f"Two groups of detections sit beside that population and are never "
                        f"pooled into it. {fmt(len(_h))} provider-hosted lures on "
                        f"{_h['provider'].nunique()} hosting suffixes, led by {top_s}, are "
                        f"reported in \\nolinkurl{{hosted_stratum.csv}} with tenant-level fields "
                        f"only: the registration a name like these would contribute belongs to "
                        f"the hosting provider, not to whoever placed the lure, so the "
                        f"certificate, TTL and CNAME observed on the host are carried and the "
                        f"nameserver, MX and WHOIS columns are not. "
                        f"{funnel.get('phish_historical', 0)} further registrable domains reached "
                        f"the live window from a feed that publishes a historical denylist "
                        f"rather than live detections; they are recorded in "
                        f"\\nolinkurl{{host_infra.csv}} under their own \\texttt{{source}} and "
                        f"are outside the live stratum.\n")
    print(f"[i] counts: rows {n_rows:,}, live {live:,} -> gate {n_gate} -> conditioned {final} "
          f"(.vn {ph_vn}); benign {n_be} (.vn {be_vn}); comparator {n_cmp}")
    return keys


def write_macros(keys: dict, extra: dict[str, str]) -> dict[str, str]:
    """Prose macros shared by every section (names are a contract with the section authors and
    with check_p4b, which requires every macro defined here to be used). Numbers carry thin-space
    thousands separators, dates are ISO, shares are bare percents. No rate and no projection: the
    article reports observed accrual and leaves forecasting to the companion study."""
    supp = count_rows(VN_SUPP_CSV, "rows") or 0
    mapped = count_rows(CONTENT_MAP_CSV, "rows") or 0
    vn_share = round(100 * keys["phish_vn"] / max(keys["phish"], 1))
    macros = {
        "PbBuildDate": keys["last_cap"], "PbWindowStart": keys["first_cap"],
        "PbWindowEnd": keys["last_cap"], "PbRawRows": fmt(keys["rows"]),
        "PbCandidates": fmt(keys["live"]), "PbHosted": fmt(keys["hosted"]),
        "PbAfterHosted": fmt(keys["after_hosted"]),
        "PbWildcard": fmt(keys["wild"]), "PbWildcardShare": str(keys["wild_share"]),
        "PbWildcardShareOfAll": str(keys["wild_share_all"]),
        "PbGateKept": fmt(keys["gate"]), "PbGateRemoved": fmt(keys["after_hosted"]
                                                              - keys["wild"] - keys["gate"]),
        "PbAdmitted": fmt(keys["phish"]),
        "PbTriggerN": fmt(VOIDED_TRIGGER), "PbVnPhish": fmt(keys["phish_vn"]),
        "PbVnPhishShare": str(vn_share), "PbBenignCT": fmt(keys["benign"]),
        "PbBenignCTvn": fmt(keys["benign_vn"]), "PbBenignVnSupp": fmt(supp),
        "PbVnSuppStart": VN_SUPP_START,
        "PbComparator": fmt(keys["comparator"]), "PbContentMapped": fmt(mapped),
    }
    macros.update(extra)
    body = "% generated by scripts/make_infra_data_assets.py; do not edit\n" + "".join(
        f"\\newcommand{{\\{k}}}{{{v}}}\n" for k, v in macros.items())
    write_generated(os.path.join(SEC, "gen_macros.tex"), body)
    return macros


def p1_overlap(df: pd.DataFrame, pop: pd.DataFrame) -> dict[str, str]:
    """Registrable domains the capture table shares with the PhishVN URL corpus, raw and
    per conditioned arm. The comparator overlaps by design (it re-measures that corpus' trust-registry
    benign source); the phishing arm is expected to be disjoint because the live stratum begins
    after that corpus was frozen. Both are counted, not assumed."""
    if not os.path.exists(P1_URL_CSV):
        return {}
    u = pd.read_csv(P1_URL_CSV, low_memory=False, usecols=["domain", "channel"])
    p1 = set(u.loc[u["channel"] == "url", "domain"].dropna().astype(str).map(registrable)) - {""}
    raw = set(df["domain"].astype(str).map(registrable)) - {""}
    out = {"PbPOneDomains": fmt(len(p1)), "PbPOneOverlapRaw": fmt(len(p1 & raw))}
    for arm, name in (("phish", "Phish"), ("benign", "Benign"), (COMPARATOR_ARM, "Comparator")):
        out[f"PbPOneOverlap{name}"] = fmt(len(p1 & set(pop.loc[pop["arm"] == arm,
                                                                 "registered_domain"])))
    print("[i] URL-corpus overlap: " + ", ".join(f"{k}={v}" for k, v in out.items()))
    return out


def whois_gap(df: pd.DataFrame, pop: pd.DataFrame) -> dict[str, str]:
    """How far a registry's publication policy alone moves the single bit "has any WHOIS field".
    VNNIC publishes neither WHOIS nor RDAP, so the bit is empty for every `.vn` domain whatever
    it is; outside `.vn` it is usually present. Background states the size of that gap, and it
    has to be measured rather than asserted: an arm whose `.vn` share differs from the other's
    differs on this bit before any property of the domains is considered. Descriptive shares,
    not a separability score -- this is a data article."""
    cols = [c for c in ("whois_created", "whois_expires", "whois_updated", "registrar",
                        "whois_age_days") if c in df.columns]
    if not cols or pop.empty:
        return {}
    has = df.groupby("registered_domain")[cols].apply(lambda g: g.notna().any().any())
    p = pop.assign(any_whois=pop["registered_domain"].map(has).fillna(False),
                   is_vn=pop["registered_domain"].astype(str).str.endswith(".vn"))
    vn = p[p["is_vn"]]
    out = {"PbWhoisVnDomains": fmt(len(vn)),
           "PbWhoisVnPresent": fmt(int(vn["any_whois"].sum()))}
    for arm, name in (("benign", "Benign"), ("phish", "Phish")):
        sub = p[(p["arm"] == arm) & ~p["is_vn"]]
        out[f"PbWhoisNonVn{name}"] = str(round(100 * sub["any_whois"].mean())) if len(sub) else "0"
    print("[i] WHOIS gap: " + ", ".join(f"{k}={v}" for k, v in out.items()))
    return out


def vn_registrants() -> dict[str, str]:
    """Who registered the `.vn` candidates the gate judged, as counts.

    The gate removes a `.vn` name unless an independent list reports it, on the premise that the
    registry's paperwork makes a real business the likelier registrant. That was an argument; this
    is the measurement, from a registrar's API. The lookup tool and its ledger stay in the
    development repository, because the ledger holds private individuals' names; this reads only
    the name-free kind file the tool writes, and where that file is absent (a clone of the public
    code) the sentence prints dashes rather than a number nobody there can trace."""
    keys = ("PbVnRegCand", "PbVnRegKnown", "PbVnRegOrg", "PbVnRegOrgShare", "PbVnRegIndiv",
            "PbVnRegAdmitted", "PbVnRegAdmittedIndiv", "PbVnRegDate")
    if not (os.path.exists(VN_KIND_CSV) and os.path.exists(LABEL_AUDIT_CSV)):
        print("[!] vn_registrant_kind.csv absent: the registrant sentence prints dashes")
        return dict.fromkeys(keys, "--")
    aud = pd.read_csv(LABEL_AUDIT_CSV, dtype=str).fillna("")
    kind = pd.read_csv(VN_KIND_CSV, dtype=str).fillna("")
    vn = aud[aud["registered_domain"].str.endswith(".vn")].merge(
        kind, left_on="registered_domain", right_on="domain", how="left").fillna("")
    known = vn[vn["registrant_kind"].isin(["organisation", "individual"])]
    org = int((known["registrant_kind"] == "organisation").sum())
    adm = known[known["training_eligible"] == "1"]
    out = {"PbVnRegCand": fmt(len(vn)), "PbVnRegKnown": fmt(len(known)), "PbVnRegOrg": fmt(org),
           "PbVnRegOrgShare": str(round(100 * org / len(known))) if len(known) else "0",
           "PbVnRegIndiv": fmt(len(known) - org), "PbVnRegAdmitted": fmt(len(adm)),
           "PbVnRegAdmittedIndiv": fmt(int((adm["registrant_kind"] == "individual").sum())),
           "PbVnRegDate": max(kind["queried_at"].str[:10]) if len(kind) else "--"}
    print("[i] .vn registrants: " + ", ".join(f"{k}={v}" for k, v in out.items()))
    return out


def self_induced(df: pd.DataFrame, pop: pd.DataFrame) -> dict[str, str]:
    """How much of the urlscan channel was the project's own scans coming back.

    The search runs with the project's key and urlscan returns a key's own unlisted scans to it,
    so a scan another of the project's tools had submitted could be "found" as a detection. The
    collector discards such hits by provenance from the day that was noticed; this counts the
    identities recorded before it, from the list the collector writes with --report-self-induced
    (hostnames and scan ids only). Absent that file the sentence prints dashes."""
    keys = ("PbEchoIdent", "PbEchoTotal", "PbEchoShare", "PbEchoPrepended", "PbEchoInRaw",
            "PbEchoConditioned", "PbEchoFirst")
    if not os.path.exists(SELF_INDUCED_CSV):
        print("[!] self_induced_hosts.csv absent: the own-scan sentence prints dashes")
        return dict.fromkeys(keys, "--")
    si = pd.read_csv(SELF_INDUCED_CSV, dtype=str).fillna("")
    names = set(si["domain"])
    det = os.path.join(ROOT, "data", "raw", "urlscan_brands", "detections.csv")
    if not os.path.exists(det):
        print("[!] urlscan_brands/detections.csv absent: the own-scan sentence prints dashes")
        return dict.fromkeys(keys, "--")
    total = len(pd.read_csv(det, dtype=str, usecols=["domain"]))
    raw = df[(df["source"] == "urlscan_brands") & df["domain"].isin(names)]
    cond = pop[(pop["arm"] == "phish") & pop["domain"].isin(names)]
    out = {"PbEchoIdent": fmt(len(si)), "PbEchoTotal": fmt(total),
           "PbEchoShare": f"{100 * len(si) / total:.1f}" if total else "0",
           "PbEchoPrepended": fmt(int((si["prepended_label"] == "1").sum())),
           "PbEchoInRaw": fmt(int(raw["domain"].nunique())),
           "PbEchoConditioned": fmt(int(cond["domain"].nunique())),
           "PbEchoFirst": min(si["first_detected"].str[:10]) if len(si) else "--"}
    print("[i] own scans: " + ", ".join(f"{k}={v}" for k, v in out.items()))
    return out


def write_funnel_table() -> None:
    """The phishing-arm funnel, one row per stage, straight from funnel.csv."""
    fun = list(csv.DictReader(open(FUNNEL_CSV, newline="", encoding="utf-8")))
    out = io.StringIO()
    out.write("\\begin{table}[h]\\centering\\footnotesize\n"
              "\\caption{The phishing-arm funnel (\\nolinkurl{funnel.csv}) at the build snapshot: "
              "live-stratum registrable domains surviving each stage, in the order applied, and "
              "the number each stage removed.}\n\\label{tab:funnel}\n"
              "\\begin{tabular}{@{}l r r l@{}}\\toprule\n"
              "Stage & Surviving & Removed & Note \\\\ \\midrule\n")
    for r in fun:
        removed = fmt(int(r["removed"])) if r["removed"] else "--"
        out.write(f"{r['stage']} & {fmt(int(r['surviving']))} & {removed} & {r['note']} \\\\\n")
    out.write("\\bottomrule\\end{tabular}\\end{table}\n")
    write_generated(os.path.join(SEC, "tab_funnel.tex"), out.getvalue())


def write_verdicts_table(df: pd.DataFrame) -> None:
    """Per-source x verdict counts of the live-stratum phishing candidates, from the audit table
    build_population wrote. A registrable domain is attributed to the source that detected it
    first (earliest first_detected; ties broken by source name), so the rows add to the
    candidate count. Descriptive: it shows what each feed's rows become under the gate, it
    evaluates no feed."""
    aud = pd.read_csv(LABEL_AUDIT_CSV)
    ph = df[(df["label"] == "phish")].copy()
    ph["registered_domain"] = ph["domain"].map(registrable)
    ph["fd"] = pd.to_datetime(ph["first_detected"], errors="coerce")
    ph = ph[ph["fd"] >= WATCHER_START].sort_values(["fd", "source"])
    first_src = ph.drop_duplicates("registered_domain").set_index("registered_domain")["source"]
    aud["source"] = aud["registered_domain"].map(first_src).fillna("unknown")
    srcs = [s for s in SOURCE_LABEL if s in set(aud["source"])] + sorted(
        set(aud["source"]) - set(SOURCE_LABEL))
    cols = [v for v in VERDICTS if (aud["verdict"] == v).any()]
    # VERDICTS lists the admitting classes first; an absent class drops its column, so the
    # caption counts the admitting columns actually printed rather than asserting "four".
    n_admit = sum(1 for v in cols if v in ADMIT_VERDICTS)
    n_word = {1: "one", 2: "two", 3: "three", 4: "four"}.get(n_admit, str(n_admit))
    out = io.StringIO()
    out.write("\\begin{table}[h]\\centering\\footnotesize\n\\setlength{\\tabcolsep}{3.5pt}\n"
              "\\caption{Label-gate verdicts of the live-stratum phishing candidates "
              f"(\\nolinkurl{{label_audit.csv}}) by first-detecting source; the first {n_word} "
              "classes admit, the rest are removed and counted.}\n\\label{tab:verdicts}\n"
              "\\begin{tabular}{@{}l" + "r" * (len(cols) + 1) + "@{}}\\toprule\n"
              "Source & " + " & ".join("\\rotatebox{90}{\\texttt{" + v.replace("_", "\\_")
                                      + "}}" for v in cols) + " & total \\\\ \\midrule\n")
    for src in srcs:
        sub = aud[aud["source"] == src]
        cells = [fmt(int((sub["verdict"] == v).sum())) for v in cols]
        out.write(tex_path(src) + " & " + " & ".join(cells) + f" & {fmt(len(sub))} \\\\\n")
    out.write("\\midrule\nall & " + " & ".join(fmt(int((aud["verdict"] == v).sum()))
                                                 for v in cols)
              + f" & {fmt(len(aud))} \\\\\n\\bottomrule\\end{{tabular}}\\end{{table}}\n")
    write_generated(os.path.join(SEC, "tab_verdicts.tex"), out.getvalue())
    assert len(aud) == aud["verdict"].isin(VERDICTS).sum()


def write_timestamps_table(df: pd.DataFrame) -> None:
    """Which zone each timestamp column is written in, per source, from TZ_FIRST: the one table a
    user needs before subtracting any two columns. Every source in the capture must be listed."""
    present = [s for s in SOURCE_LABEL if s in set(df["source"])]
    missing = set(df["source"]) - set(TZ_FIRST)
    assert not missing, f"TZ_FIRST lacks {missing}"
    out = io.StringIO()
    out.write("\\begin{table}[h]\\centering\\footnotesize\n"
              "\\caption{Timestamp conventions of \\nolinkurl{host_infra.csv} by source; "
              "``naive'' means no offset is written, ``local'' is the collector's clock "
              "(Asia/Ho\\_Chi\\_Minh, UTC+7).}\n\\label{tab:timestamps}\n"
              "\\setlength{\\tabcolsep}{4pt}\\begin{tabular}{@{}l l l l l@{}}\\toprule\n"
              "Source & \\texttt{first\\_detected} & \\texttt{captured\\_at} & "
              "\\texttt{tls\\_not\\_before/after} & \\texttt{whois\\_*} \\\\ \\midrule\n")
    for src in present:
        out.write(f"{tex_path(src)} & {TZ_FIRST[src]} & naive local & UTC, offset written & "
                  "UTC, offset written \\\\\n")
    out.write("\\bottomrule\\end{tabular}\\end{table}\n")
    write_generated(os.path.join(SEC, "tab_timestamps.tex"), out.getvalue())


def write_availability(pop: pd.DataFrame) -> None:
    """Same logic as make_infra_assets.write_monitoring's availability table, captioned for a data
    user rather than for a pre-specification."""
    out = io.StringIO()
    out.write("\\begin{table}[h]\\centering\\footnotesize\n"
              "\\caption{Share of conditioned registrable domains, per arm, with each derived "
              "field of \\nolinkurl{infra_dataset.csv} populated.}\n"
              "\\label{tab:availability}\n"
              "\\begin{tabular}{lccc}\\toprule\n"
              "Field & " + " & ".join(h for _, h in ARM_COLUMNS) + " \\\\ \\midrule\n")
    for feat in FEATURES_NUM + FEATURES_CAT:
        row = []
        for arm, _ in ARM_COLUMNS:
            sub = pop[pop["arm"] == arm][feat]
            ok = sub.notna() & (sub.astype(str).str.strip() != "")
            row.append(f"{100 * ok.mean():.0f}\\%" if len(sub) else "--")
        out.write("\\texttt{" + feat.replace("_", "\\_") + "} & " + " & ".join(row) + " \\\\\n")
    out.write("\\bottomrule\\end{tabular}\\end{table}\n")
    write_generated(os.path.join(SEC, "tab_availability.tex"), out.getvalue())


def write_benign_age(pop: pd.DataFrame) -> None:
    be_age = pop[(pop["arm"] == "benign")][["captured_at", "cert_age_days"]].dropna()
    # Three regimes, not two. 2026-08-16: the cron went hourly, so `hour % 4` could finally visit all
    # four targets. 2026-08-24: those four turned out to sit inside ONE quartile of the phishing arm's
    # certificate age, starving three matching cells, so the rotation widened to six. A reader
    # matching on certificate age has to know which window a row came from.
    fix, widen = pd.Timestamp("2026-08-16"), pd.Timestamp("2026-08-24")
    rows = []
    for label, sub in (("collected before 2026-08-16 (target age pinned at 1\\,d)",
                        be_age[be_age["captured_at"] < fix]),
                       ("2026-08-16 to 2026-08-23 (rotation over 1/3/7/14\\,d)",
                        be_age[(be_age["captured_at"] >= fix)
                               & (be_age["captured_at"] < widen)]),
                       ("collected 2026-08-24 or later (rotation over 0.4/5/0.8/25/45/75\\,d)",
                        be_age[be_age["captured_at"] >= widen])):
        if len(sub):
            q = sub["cert_age_days"].quantile([0.25, 0.5, 0.75])
            rows.append(f"{label} & {fmt(len(sub))} & {q[0.25]:.1f} & {q[0.5]:.1f} & "
                        f"{q[0.75]:.1f} \\\\")
        else:
            rows.append(f"{label} & 0 & -- & -- & -- \\\\")
    write_generated(
        os.path.join(SEC, "tab_benign_age.tex"),
        "\\begin{table}[h]\\centering\\footnotesize\n"
        "\\caption{Certificate age at capture in the conditioned \\nolinkurl{ct_benign} arm "
        "(rows with a certificate), across the three regimes of the sampler's age rotation: "
        "pinned, repaired, then widened; quartiles in days.}\n"
        "\\label{tab:benignage}\n"
        "\\begin{tabular}{lcccc}\\toprule\n"
        "Collection window & $n$ & Q1 & median & Q3 \\\\ \\midrule\n"
        + "\n".join(rows) + "\n\\bottomrule\\end{tabular}\\end{table}\n")


def write_perish(df: pd.DataFrame) -> None:
    """Resolvability at capture per stratum, on the phishing arm, counted in HOSTS (one record
    per hostname, the most complete attempt) and with registry-wildcard hosts left out: a
    wildcard name resolves whether or not anyone registered it, so counting it would credit the
    registry's parking answer to the campaign. Descriptive, single-arm, no outcome."""
    ph = df[df["label"] == "phish"].copy()
    ph["fd"] = pd.to_datetime(ph["first_detected"], errors="coerce")
    ph = ph.dropna(subset=["fd"])
    best = ph.groupby("domain", group_keys=False)[ph.columns].apply(most_complete)
    best["stratum"] = (best["fd"] >= WATCHER_START).map({True: "live", False: "backfill"})
    ips = best["a_records"].fillna("").astype(str).map(
        lambda s: frozenset(x.strip() for x in s.split(";") if x.strip()))
    regs = best["domain"].map(registrable)
    wild = pd.Series([bool(i) and is_registry_wildcard(r, i) for r, i in zip(regs, ips)],
                     index=best.index)
    best, ips = best[~wild], ips[~wild]
    n_wild = int(wild.sum())
    agg = {}
    for stratum in ("live", "backfill"):
        m = best["stratum"] == stratum
        agg[stratum] = (int(m.sum()), int(ips[m].astype(bool).sum()))
    live, back = agg["live"], agg["backfill"]
    body = (f"On the phishing arm at the build snapshot, counting hostnames once each (most "
            f"complete attempt) and leaving out the {fmt(n_wild)} registry-wildcard hosts, "
            f"{100 * live[1] / max(live[0], 1):.1f}\\% of the {fmt(live[0])} live-stratum hosts "
            f"answered with an A record when enriched, against "
            f"{100 * back[1] / max(back[0], 1):.1f}\\% of the {fmt(back[0])} backfill hosts "
            f"(detected before the watcher started and reached days later)%\n")
    write_generated(os.path.join(SEC, "gen_perish.tex"), body)
    print(f"[i] perishability (hosts, wildcards out): live {live[1]}/{live[0]}, "
          f"backfill {back[1]}/{back[0]}, wildcard hosts {n_wild}")


def write_cert_age_figure(pop: pd.DataFrame) -> None:
    """Certificate age at capture per arm, as three empirical cumulative curves on a log axis.

    One panel, one variable, three files' worth of rows; nothing is fitted and no arm is scored
    against another. The log axis is forced by the comparator: a standing registry list carries
    certificates months to years old beside two arms sampled at days, and a linear axis would
    flatten both sampled arms into the first bin. Curves are direct-labelled at their right end
    (figstyle rule: colour is never the sole encoding), with the arm's n so the figure states
    its own support."""
    from figstyle import apply, BLUE, GRAY, ORANGE
    plt = apply()
    import numpy as np

    series = (("phish", "phishing", ORANGE),
              ("benign", "ct_benign", BLUE),
              (COMPARATOR_ARM, "tinnhiem_benign", GRAY))
    fig, ax = plt.subplots(figsize=(5.2, 3.0))
    for arm, name, colour in series:
        x = pd.to_numeric(pop.loc[pop["arm"] == arm, "cert_age_days"], errors="coerce").dropna()
        x = x[x > 0].sort_values().to_numpy()
        if not len(x):
            continue
        y = np.arange(1, len(x) + 1) / len(x)
        ax.step(x, y, where="post", color=colour, lw=1.6, zorder=3)
        # Direct labels stacked in the empty top-left corner: the curves converge at the top
        # right, so a label at each line's end sat on the other two lines.
        k = [a for a, _, _ in series].index(arm)
        ax.text(0.03, 0.96 - 0.075 * k, f"{name} (n = {len(x):,})", transform=ax.transAxes,
                fontsize=7.5, color=colour, ha="left", va="top")
    ax.set_xscale("log")
    ax.set_xlim(left=max(ax.get_xlim()[0], 0.02))
    ax.set_ylim(0, 1.02)
    ax.set_xlabel("certificate age at capture, days (log axis)")
    ax.set_ylabel("share of the arm at or below this age")
    ax.grid(axis="both", alpha=0.6)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    os.makedirs(FIG, exist_ok=True)
    out = os.path.join(FIG, "cert_age_by_arm.pdf")
    fig.savefig(out)
    plt.close(fig)
    print(f"[+] figure written: {os.path.relpath(out, ROOT)}")


def write_funnel_accrual_figure() -> None:
    """This article's own two-panel figure. Left: the funnel of funnel.csv, as the companion
    draws it (same stages, same colouring of the artefact stage). Right: OBSERVED accrual only,
    admitted conditioned phishing registrable domains per detection day as bars and their running
    total as a line, read from accrual.csv. No trigger line, no projection, no calendar bound:
    a data article reports what was collected, not when a study expects to start."""
    from figstyle import apply, BLUE, INK, ORANGE
    plt = apply()
    fun = [{"stage": r["stage"], "surviving": int(r["surviving"]),
            "removed": int(r["removed"]) if r["removed"] else ""}
           for r in csv.DictReader(open(FUNNEL_CSV, newline="", encoding="utf-8"))]
    acc = [(dt.date.fromisoformat(r["date"]), int(r["cumulative"]))
           for r in csv.DictReader(open(ACCRUAL_CSV, newline="", encoding="utf-8"))]

    fig, (ax, ax2) = plt.subplots(1, 2, figsize=(7.5, 3.2),
                                  gridspec_kw={"width_ratios": [1.15, 1]})
    ypos = list(range(len(fun)))[::-1]
    for y, r in zip(ypos, fun):
        artefact = r["stage"].startswith("less registry")
        ax.barh(y, r["surviving"], height=0.55, zorder=3,
                color=ORANGE if artefact else BLUE, alpha=0.95 if artefact else 0.55)
        ax.annotate(f"{r['surviving']:,}", (r["surviving"], y), textcoords="offset points",
                    xytext=(5, -3), fontsize=8, color=INK)
        if r["removed"] != "":
            ax.annotate(f"$-${r['removed']:,}", (r["surviving"], y), textcoords="offset points",
                        xytext=(5, 6), fontsize=7, color=ORANGE if artefact else INK)
    ax.set_yticks(ypos, [r["stage"] for r in fun], fontsize=8)
    ax.set_xlim(0, max(r["surviving"] for r in fun) * 1.3)
    ax.set_xlabel("registrable domains surviving the stage")
    ax.set_title("the phishing-arm funnel", fontsize=8.5)
    ax.grid(axis="x", alpha=0.6)

    # Per-day admissions on every calendar day of the window: a day without a row in
    # accrual.csv is a day on which no admitted domain was first detected.
    days = [acc[0][0] + dt.timedelta(days=i) for i in range((acc[-1][0] - acc[0][0]).days + 1)]
    cum = dict(acc)
    running, prev, daily, series = 0, 0, [], []
    for d in days:
        running = cum.get(d, running)
        daily.append(running - prev)
        series.append(running)
        prev = running
    ax2.bar(days, daily, width=0.8, color=BLUE, alpha=0.55, zorder=3)
    ax2.set_ylabel("admitted per detection day")
    # The year moves here when the ticks lose it to the short day-month format, so the panel
    # still says which year it covers without a reader going to the prose.
    ax2.set_xlabel(f"detection date ({acc[0][0].year})")
    ax3 = ax2.twinx()
    ax3.plot(days, series, "-", color=INK, lw=1.4, zorder=4)
    ax3.set_ylabel("running total")
    ax3.set_ylim(0, max(series) * 1.35)
    ax2.set_ylim(0, max(daily) * 1.35)
    # Direct labels (figstyle rule: colour is never the sole encoding): the bar label sits over
    # the tallest early bar, the line label at the line's end.
    ax2.annotate("admitted that day", (days[daily.index(max(daily))], max(daily)),
                 textcoords="offset points", xytext=(6, 4), fontsize=7, color=BLUE, ha="left")
    ax3.annotate("running total", (days[-1], series[-1]), textcoords="offset points",
                 xytext=(-2, 6), fontsize=7, color=INK, ha="right")
    ax2.set_title("observed accrual", fontsize=8.5)
    ax2.grid(axis="y", alpha=0.6)
    # Matplotlib's automatic date ticks put ten full ISO dates on a 3.2in panel and, rotated,
    # they overprinted each other end to end (2026-09-02). Weekly ticks in day-month form: six
    # short labels instead of ten long ones, and the axis title still says what the unit is.
    import matplotlib.dates as mdates
    ax2.xaxis.set_major_locator(mdates.DayLocator(interval=7))
    ax2.xaxis.set_major_formatter(mdates.DateFormatter("%d %b"))
    for lab in ax2.get_xticklabels():
        lab.set_rotation(30)
        lab.set_ha("right")
    for a in (ax, ax2):
        a.spines[["top", "right"]].set_visible(False)
    ax3.spines[["top"]].set_visible(False)
    fig.tight_layout()
    os.makedirs(FIG, exist_ok=True)
    out = os.path.join(FIG, "funnel_accrual_p4b.pdf")
    fig.savefig(out)
    plt.close(fig)
    stale = os.path.join(FIG, "funnel_accrual.pdf")
    if os.path.exists(stale):
        os.remove(stale)   # the companion's burn-down figure must not linger in this article
    print(f"[+] figure written: {os.path.relpath(out, ROOT)}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.parse_args()
    os.chdir(ROOT)   # make_infra_assets addresses its inputs relative to the repository root
    for p in (INFRA, FUNNEL_CSV, ACCRUAL_CSV):
        if not os.path.exists(p):
            print(f"[!] {p} absent; sync the collector and run make_capture_funnel.py first",
                  file=sys.stderr)
            return 1
    df = pd.read_csv(INFRA, low_memory=False)
    pop, funnel = build_population()   # also writes label_audit.csv and wildcard_probe.csv
    # The funnel and accrual CSVs are rewritten from THIS population with the companion's own
    # functions: the wildcard screen live-resolves a candidate that never recorded an address, so two
    # builds minutes apart can differ by a domain, and every number here must come from one build.
    write_csv(FUNNEL_CSV, funnel_rows(funnel))
    write_csv(ACCRUAL_CSV, accrual_rows(pop))
    os.makedirs(SEC, exist_ok=True)
    write_files_table()
    write_sources_table(df, pop)
    keys = write_counts(df, pop, funnel)
    write_perish(df)
    extra = p1_overlap(df, pop)
    extra.update(whois_gap(df, pop))
    extra.update(vn_registrants())
    extra.update(self_induced(df, pop))
    macros = write_macros(keys, extra)
    print("[i] macros: " + ", ".join(f"{k}={v}" for k, v in macros.items()))
    write_funnel_table()
    write_verdicts_table(df)
    write_timestamps_table(df)
    write_availability(pop)
    write_benign_age(pop)
    write_cert_age_figure(pop)
    write_funnel_accrual_figure()
    print(f"[+] assets -> {os.path.relpath(SEC, ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
