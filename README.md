<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">vgi-mft</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-mft/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-mft/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-mft/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-mft?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/mft/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-mft</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

Parse the NTFS **`$MFT`** (Master File Table) into a forensic filesystem
timeline — directly in DuckDB SQL, at fleet scale, with **zero egress**.

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/mft/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'mft' AS mft (
  TYPE vgi,
  LOCATION 'github-auto://Query-farm/vgi-mft'
);

-- The headline forensic timeline: one row per FILE record with its
-- reconstructed path and deleted flag.
SET VARIABLE mft_sample = (
  SELECT content FROM read_blob(
    'https://raw.githubusercontent.com/Query-farm/vgi-mft/v0.2.0/data/sample.mft'
  )
);
SELECT entry, full_path, is_deleted FROM mft.main.read_mft(
  getvariable('mft_sample')
);

-- Hunt for timestomped records — the SI-vs-FN heuristic exposed as a plain
-- WHERE clause.
SET VARIABLE mft_sample = (
  SELECT content FROM read_blob(
    'https://raw.githubusercontent.com/Query-farm/vgi-mft/v0.2.0/data/sample.mft'
  )
);
SELECT full_path FROM mft.main.read_mft(
  getvariable('mft_sample')
) WHERE is_timestomp_suspect;

-- Surface every alternate data stream (a classic malware hiding spot) via
-- streams mode.
SET VARIABLE mft_sample = (
  SELECT content FROM read_blob(
    'https://raw.githubusercontent.com/Query-farm/vgi-mft/v0.2.0/data/sample.mft'
  )
);
SELECT full_path, ads_name FROM mft.main.read_mft(
  getvariable('mft_sample'),
  mode := 'streams'
) WHERE ads_name IS NOT NULL;
```

## Documentation

- **[Orchard: vgi-mft](https://query.farm/products/orchard/connectors/mft/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/mft/#catalog): the full list of functions and tables with their arguments and columns.
- [Executed notebooks](notebooks/README.md): worked analyses using the published worker.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## Development

```sh
make check   # everything CI runs: lint, unit tests, SQL tests, metadata lint
```

## License

MIT, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
