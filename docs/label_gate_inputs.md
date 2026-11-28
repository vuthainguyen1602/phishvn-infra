> **Review preparation, 9 September 2026:** The previous outcome study was discontinued. The
> trigger-based release plan below is historical, not a satisfied release gate.
> The core archive preserves the manuscript snapshot. A separate live-label
> supplement carries source-derived labels; neither archive claims completed human
> validation. Final release version and reviewer access remain pending.

> **Label policy: source tiers, version 3.0.0 (15 September 2026):** see [label_policy_v3.md](label_policy_v3.md). `label` is the source's assertion with a `label_status` for its evidence; label error is measured on a blinded sample (`label_validation.csv`). The stricter 8 September experiment is archived in [label_policy_v2.md](label_policy_v2.md).
> The counts and screen terminology below document the historical v1 snapshot;
> reputation and heuristic signals are not verified outcome labels.

# What the label gate reads besides the capture log

`audit_capture_labels.audit()` decides which phishing candidates are admitted, and it consults
five inputs that are not part of the capture. Only some of them can be redistributed, so this file
records what each one was, precisely enough that a reader can obtain the same input rather than
take our word for the result.

It exists because the reproduction does not otherwise land on the published number. Placing the
deposited `host_infra.csv` and `content_map.csv` and running `make population` admits 224
candidates; the published figure is 215. Every one of the remaining nine is an exclusion the gate
could not make because one of the inputs below was absent. Measured, not inferred: with the Tranco
sample restored the same build admits 210, and the feed allowlists move it back up.

## Tranco ranking

Used to exclude established sites: a registrable domain that ranks is a real site with traffic,
and phishing domains are days old and unranked.

- Downloaded 2026-07-16 from `https://tranco-list.eu/top-1m.csv.zip`, which serves that day's
  list.
- The list that day is **GQ4LK**, permanently available at
  `https://tranco-list.eu/download/GQ4LK/1000000` (created 2026-07-16T22:00Z; providers crux,
  farsight, majestic, radar, umbrella; daily list, PLD filter on).
- Our stored copy overlaps GQ4LK on 79,766 of its 79,999 domains (99.7%), with a median rank
  difference of 387, which is the drift of an adjacent daily list. The identification is therefore
  strong but not exact: the fetcher recorded no list ID at the time, which it should have, since
  Tranco publishes permanent list IDs for this purpose and its own documentation asks callers to
  cite the one they used.

**Not redistributed, and not by oversight.** Tranco is composed from five providers under
different terms, including the Chrome UX Report under CC BY-SA 4.0. A share-alike component cannot
be relicensed into this deposit's CC BY 4.0, so the list is cited rather than shipped. Fetch it
from the permanent link above.

**`data/external/tranco_top100k.csv` is misnamed.** It holds 79,999 rows whose ranks run to
999,996: a stratified sample across rank bands drawn by `fetch_tranco.stratified_sample` with
seed 42, not the top 100,000. The gate therefore excludes ranked domains only where the sample
happens to cover them, which is a property of the exclusion worth stating and is why restoring the
file moves the admitted count by more than a handful.

## Tin Nhiem Mang trusted-org registry

`data/raw/tinnhiem_org/*.csv`, and `data/processed/brand_tokens.json` derived from it by
`build_brand_tokens.py` (1,798 tokens). Feeds one clause of the allowlist, used only to exclude
and never to confirm.

It changes nothing here, and that was measured rather than assumed: building the population with
this file present and absent admits 224 candidates either way. The allowlist's other clauses
already exclude everything it would have. So its absence from the deposit costs a reader nothing,
and no permission needs seeking to publish a national registry's certification list inside a
research deposit. The collector that fetches it ships, so anyone wanting the file can rebuild it
at source.

## Feed allowlists and seen-domain sets

`watch_urlscan_brands.load_official()` and `data/raw/chongluadao_live/seen_domains.txt`. Derived
from the feeds the corpus already names and rebuilt by the collectors that ship with it.

## The source of the report (since 2026-09-19)

The gate also reads which source reported a domain, for one purpose: a domain that only
`ct_brands` reported is admitted on an independent list match and on nothing else
(`LIST_ONLY_SOURCES` in `audit_capture_labels.py`; removal verdict `list_only_source`). The
reason and the count are in `label_policy_v3.md`. The source is the `source` column of
`host_infra.csv`, so the rule can be re-applied from the deposit alone.

Since 2026-11-28 (FREEZE_PLAN Amendment 10) the gate also reads which urlscan query found a
domain: a domain that only the generic title query `title:bank` found, and no other source
reported, is admitted on an independent list match and on nothing else (`GENERIC_TITLE_QUERIES`;
removal verdict `generic_title_query`). The query sits in the collector's urlscan ledger, which is
not deposited; `label_audit.csv` records the verdict for every candidate it applied to.

## What this means for a reader

The deposited files reproduce the capture log, the conditioned population's schema, the funnel and
the audit verdicts exactly. They reproduce the admitted count to within the exclusions above.
A reader who wants the published 215 needs the Tranco list from its permanent link and the
registry the collectors rebuild; a reader who only wants to re-derive the infrastructure features
needs neither.
