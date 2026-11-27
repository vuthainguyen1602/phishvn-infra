# CT brand watcher: twelve brand-owned names and two noise rules, 2026-09-19

**Applies to:** `scripts/watch_ct_brands.py` (`CT_BRAND_OWNED`, `CLOUD_INTERNAL_SUFFIXES`, `short_token_closed()`), source
`ct_brands` in `data/raw/ct_brands/` and wherever that source name is carried downstream.

## What changed, and when

On 2026-09-19 the author read all 103 rows the source had produced (8 from the both-ends query
before 2026-09-18, 95 from the prefix query's first night, see `ct-brands-prefix-query.md`) and
confirmed eight registered domains as belonging to the brand they name:

`viettel.io`, `viettelcloud.vn`, `viettelstore.vn`, `viettelmedia.vn`, `vnptcloud.vn`,
`ahamove.com`, `bidv.com.mm`, `ebanking-vietinbank.de` (and every host under them).

From the deploy of this change the watcher no longer reports a host on or under those domains.

## Why here and not in the shared whitelist

`load_official()` in `watch_urlscan_brands.py` also filters `urlscan_brands`, a source whose filter
is fixed by a registration made before this finding. A finding made on the CT side should not move
it, so the set is local to this feed. It is a `frozenset` that readers import; nothing copies it.
The label gate (`audit_capture_labels.py`, `load_allowlists()`) imports it from 2026-09-19: before
that, `ahamove.com` stood in the gate's output as content-corroborated phishing, because the
operator's own site renders Vietnamese. The gate matches registered domains, so the one tenant
host in the set (`vinpearltravel.cloudhms.io`) is not screened there.

## What this does to the data

- **Nothing collected is rewritten.** Nine rows in `detections.csv` sit on or under these domains
  (`xs2apsd2.ebanking-vietinbank.de` is the ninth). Six predate the query change. They stay, and
  whatever reads the file applies `CT_BRAND_OWNED` at read time.
- A reseller's subdomain that carries a brand name on somebody else's domain
  (`viettelmedia.dangkymang.vn`, `viettelmedia.4g5g.vn`) is not brand-owned and stays a candidate.

## Two more, the same day, on measured evidence

Of the seven hosts first left open, the author settled two after a check of DNS, registration
records, certificate history and landing pages (2026-09-19, about 09:30 +07):

- `viettelcloud.com.vn`: the same two addresses as `viettelcloud.vn` (171.244.232.16/17, netname
  VIETTEL-VN), the same name servers (`ns7/ns8.viettelidc.com.vn`), certificates since 2017.
- `vinpearltravel.cloudhms.io`: the registrant of `cloudhms.io` is VINHMS SOFTWARE PRODUCTION AND
  TRADING JOINT STOCK COMPANY (VN, registered 2019). Only this host is listed. `cloudhms.io` is a
  multi-tenant platform, and another tenant's name there is not the brand's.

Both rows stay in `detections.csv` like the other nine.

## An eleventh, on the registry's record

`tpbankgroup.com.vn` was left open in the morning because the `.vn` registrant cannot be read from
the command line. The author read the registry's WHOIS that afternoon: registrant Ngân Hàng
Thương Mại Cổ Phần Tiên Phong, registrar P.A Việt Nam, registered 2008-04-01, expiring 2031-04-01,
delegated to `a1-195.akam.net` and `a8-65.akam.net`, which are two of the name servers the
morning's DNS measurement had returned. It joins the set. The name had no address and no page
when it was reported, so it was never captured and never reached the label gate's admitted
classes.

## The registry's record for the `.vn` names (added 2026-09-19, afternoon)

The `.vn` decisions above were first made on indirect evidence (shared addresses and name
servers, certificate history). From the afternoon of 2026-09-19 a registrar's API answers the
registrant question directly. The lookup tool and its ledger are kept in the development
repository and not shipped, because the ledger also holds private individuals' names. Every
`.vn` name in the set has an organisational registrant that is the brand, and, with the one
exception described under the table, its listed name servers are the ones DNS uses:

| Name | Registrant | Registered |
|---|---|---|
| `viettelcloud.vn`, `viettelcloud.com.vn` | Tổng Công ty Giải pháp Doanh nghiệp Viettel | 2017-05-31 |
| `viettelstore.vn` | Công ty TNHH NN MTV Thương mại và Xuất nhập khẩu Viettel | 2011-08-25 |
| `viettelmedia.vn` | Công ty TNHH MTV Truyền thông Viettel | 2016-12-13 |
| `vnptcloud.vn` | Trung tâm Điện toán Đám mây VNPT | 2026-03-31 |
| `vnptplatform.vn` | Trung tâm Điện toán Đám mây VNPT | 2024-07-31 |
| `tpbankgroup.com.vn` | Ngân hàng TMCP Tiên Phong | 2008-04-01 |

The same lookup shows `vnptplatform.vn`, one of the hosts left open, registered to the same VNPT
centre as `vnptcloud.vn` (2024-07-31). Its record is the one case where the listed name servers
and live DNS disagree, and the disagreement is the zone's own: it publishes its NS targets as
`ns1.` and `ns2.`, without the domain. The author added it to the set the same afternoon, as
the twelfth name; the short-token rule had already kept the collector from reporting it, so the
entry matters for the label gate and for a reader applying the set to earlier rows.

## Left open on purpose

Three hosts remain undecided candidates and are not filtered by this set. What was
measured about each is kept in the development repository, not here: it describes third parties'
infrastructure, and a candidate is not a finding.

## Two noise rules, decided the same day

Both are consequences of asking by prefix, so both live in `watch_ct_brands.py` and neither
touches `token_at_boundary()`, which `urlscan_brands` shares. Deployed 2026-09-19, after the
brand-owned set, the same morning.

- **(a) Cloud-internal hostnames.** A host under `amazonaws.com` is dropped. Managed cache and
  database endpoints get machine-made names, and some begin with four characters that spell a
  token (`bidvqipiy....cache.amazonaws.com`). 3 of the first 103 rows.
- **(b) A token of four characters or fewer must end at a boundary** (`short_token_closed()`):
  followed by a non-letter, or ending its label. Five tokens are that short: `bidv`, `ghtk`,
  `gplx`, `utc2`, `vnpt`. Replayed over the first 103 rows it drops 22: 17 English names under
  `bidv` (`bidvest*` x7, `bidverse*` x3, `bidvault`, `bidverity`, `bidvesting`, `bidvets`,
  `bidvex`, `bidvia`, `bidvincer`), one machine-made `gplx...crosspaysolutions.app`, and four
  under `vnpt`: `vnptcloud.vn` (brand-owned anyway), `vnptplatform.vn` (brand-owned too, above), and
  `vnptmytv.com` and `vnptwifi24h.com`, which read like resellers. Those last two are the stated
  cost. It keeps 12, among them `bidv-kiemtra.pages.dev`, `bidv2026.ato.vn`,
  `bidv.herokaupp.com`, `vnpt365.workers.dev`, `gplx-gialai.workers.dev`.
- **Not filtered: `chatgpt.site` / `chatgpt-team.site`** (12 rows). It is a hosted-subdomain
  platform like `pages.dev`; dropping it by name would be a judgement about content made without
  looking at content. A hit is a candidate and the capture decides.

As with the brand-owned set, the 25 rows these rules would have stopped stay in
`detections.csv`; a reader that wants the source as it is now collected applies
`CLOUD_INTERNAL_SUFFIXES` and `short_token_closed()` to the `domain` and `brand` columns. So the
source has a third regime boundary on 2026-09-19 for the five short tokens only. Longer tokens
that collide with English (`payoodle.com`, `abbankingsley98.workers.dev`,
`homecreditlenders.com`) are not covered by either rule and remain in the yield.


## 2026-10-02: a thirteenth name

`agribankhatinh2.com.vn`: registrant on the registrar-API record is Agribank's Ha Tinh II branch
(registered 2025-09-26). The record lists `ns1/ns2.matbao.vn` and live DNS answers
`ns1/ns2.matbao.com`: one provider, Mat Bao, which is also the registrar and hosts the address
(103.138.88.29). The page served a 404 when the author opened it. Added by the author the same day.


## 2026-10-03: three more names, the fourteenth to sixteenth

Flagged by `check_brand_registrants.py` (its fourth pass, run 2026-10-02 04:30 UTC) and
confirmed by the author on 2026-10-03.

- `viettelstudy.vn`: registrant Tổng Công ty Giải pháp Doanh nghiệp Viettel (a branch of the
  Viettel group); registered 2013-01-29 at GMO-Z.com RUNSYSTEM; the record's `ns4/5/6.tenten.vn`
  match live DNS. Reported with the token `viettel` on 2026-09-20.
- `viettelprinting.com.vn` and `viettelprinting.vn`: one registrant, Công ty TNHH Nhà nước MTV
  Thương mại và Xuất nhập khẩu Viettel (the trading company that also holds `viettelstore.vn`);
  both registered 2009-11-18 at GMO-Z.com RUNSYSTEM; the record's `ns/ns1/ns2.viettelidc.com.vn`
  match live DNS, and both resolve to the same two Viettel IDC addresses. Reported with the token
  `viettel` on 2026-09-22.

## 2026-10-08: a seventeenth name

- `mobifonevinhlong.vn`: registrant MOBIFONE VĨNH LONG – Chi nhánh Tổng Công ty Viễn thông
  MobiFone; registered 2025-12-09 at P.A Việt Nam; the record's `guss/sunny.ns.cloudflare.com`
  match live DNS. Reported with the token `mobifone` on 2026-10-07 (23:05 local), flagged by the
  brand-registrant check at 23:30 UTC the same day, and confirmed by the author on 2026-10-08. It
  reached the revisit cohort's `ct_brands` stratum and the cloaking cohort's exploratory stratum,
  outside both confirmatory populations; the registrations record it.

## 2026-10-11: an eighteenth name

- `vnpt-money.vn`: registrant Tập Đoàn Bưu Chính Viễn Thông Việt Nam (VNPT Group); registered
  2022-01-27 at Mắt Bão; the record's `julian/liz.ns.cloudflare.com` match live DNS, and the name
  answered no A record at admission. Reported with the token `vnpt` on 2026-10-10, flagged by the
  brand-registrant check at 01:30 UTC the same day, and confirmed by the author on 2026-10-11. It
  reached the revisit cohort's `ct_brands` stratum and the cloaking cohort's exploratory stratum,
  outside both confirmatory populations; the registrations record it.

## 2026-10-23: a nineteenth name

- `mobifoneinvoice.vn`: registrant Trung tâm Công nghệ Thông tin MobiFone – Chi nhánh Tổng Công
  ty Viễn thông MobiFone; registered 2020-05-13 at P.A Việt Nam; the record's
  `ns1/ns2.pavietnam.vn` and `nsbak.pavietnam.net` match live DNS, and the name resolves to
  137.59.46.49 on MobiFone's own network (AS131429). Reported with the token `mobifone` on
  2026-10-22 (05:05 local), flagged by the brand-registrant check at 05:30 UTC the same day, and
  confirmed by the author on 2026-10-23. It reached the revisit cohort's `ct_brands` stratum and
  the cloaking cohort's exploratory stratum, outside both confirmatory populations; the
  registrations record it.

## 2026-11-01: four more names, released on 2026-10-31

All four reached `detections.csv` in the release of already-ingested certificates on 2026-10-31
(deviation record of 2026-11-01 in both registrations), were flagged by the brand-registrant check
on 2026-10-31 (09:30 and 11:30 UTC), and were confirmed by the author on 2026-11-01. Each reached
the revisit cohort's `ct_brands` stratum and the cloaking cohort's exploratory stratum, outside
both confirmatory populations.

- `vietlott.com.vn`: registrant Công ty TNHH MTV Xổ số Điện toán Việt Nam (Vietlott); registered
  2013-02-20 at P.A Việt Nam; name servers match live DNS (Cloudflare). Token `vietlott`.
- `viettel-ca.vn`: registrant Tổng Công ty Viễn thông Viettel, a branch of Viettel Group; served
  by Viettel's own name servers (`dns1/dns2.vietel.com.vn`) and resolving to 171.244.232.17 on
  Viettel's AS7552. The check marked its NS as a mismatch only because they differ from
  `viettel.com.vn`'s. Token `viettel`.
- `viettelnghean.com.vn`: registrant Viettel Nghệ An, a branch of Viettel Group; name servers
  match live DNS (`dotvndns`). Token `viettel`.
- `vietteltphcmshop.vn`: registrant Viettel Thành phố Hồ Chí Minh, a branch of Viettel Group;
  name servers match live DNS (`dotvndns`). Token `viettel`.

## 2026-11-27: AEON MALL Binh Duong Canary

Found by a WHOIS / passive-DNS age check of the conditioned phishing arm (registered long before
detection), not by the brand-registrant check; confirmed by the author the same day.

- `aeonmall-binhduongcanary.com.vn`: registrant RCT Systems Japan, Inc. (registered 2014-04-04,
  the same day as the English-language twin `aeonmall-binhduongcanary-en.com`); name servers match
  live DNS (Cloudflare `clark`/`rachel`, the pair AEON MALL's other Vietnamese sites use). Token
  `aeonmall`. Exploratory stratum of the cloaking cohort and the revisit cohort, admitted
  2026-10-07/08.
