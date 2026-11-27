# Data

The corpus is **not stored in this Git repository**. Version 1.0.0 will be archived on Mendeley
Data under CC BY 4.0 (DOI pending; see `README.md`, "Deposit").

The collectors write to `data/raw/<source>/` relative to the repository root; the population
build reads `data/raw/host_infra/host_infra.csv` and writes `data/processed/`. To reproduce the
deposit's derived tables, place FOUR of the deposited files and run `make population`:

    data/host_infra.csv    ->  data/raw/host_infra/host_infra.csv
    data/content_map.csv   ->  data/interim/content_map.csv
    data/gambling_map.csv  ->  data/interim/gambling_map.csv
    data/lure_map.csv      ->  data/interim/lure_map.csv

The last three are easy to skip and the result is quietly wrong: without the content map the label
gate cannot award `content_confirmed`, so every candidate whose only positive evidence is that it
renders Vietnamese drops out and the admitted count falls by about half; without the gambling map
it cannot remove gambling pages; without the lure map it admits Vietnamese pages that ask for
nothing. The build says so when any of them is missing rather than failing, because the other
arms are still correct without them.
