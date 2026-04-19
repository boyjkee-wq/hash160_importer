# hash160_importer

Minimal Windows tool for converting supported crypto address lists from text files into a deduplicated binary `hash160` dataset.

## What it does

The program is built for a simple double-click workflow:

1. Run the `.exe`
2. It creates a `DATABASE` folder and `readme.txt`
3. Put your input files into `DATABASE`
4. Run the `.exe` again
5. Review the file scan, disk space estimate, and worker count
6. Confirm with `yes/no` or `y/n`
7. Get the result in `db/DATABASE.hash160.bin`

## Supported input file types

- `.txt`
- `.csv`
- `.tsv`
- `.log`
- `.list`
- `.lst`
- `.dat`

## Supported address formats

- EVM-compatible addresses: `0x` + 40 hex
- Base58Check-compatible 20-byte payload addresses
- BTC/LTC bech32 20-byte witness addresses (`bc1q`, `ltc1q`)
- BCH/eCash cashaddr 20-byte payload addresses
- XRP classic addresses with 20-byte account id

## Output

The output file is a raw binary file containing consecutive 20-byte records:

- `db/DATABASE.hash160.bin`

The workflow is split into two stages:

1. Multiprocess conversion into temporary shard files
2. Multiprocess final dedup into the output `.bin`

SQLite is not used.

## Build

Requirements:

- Python 3
- PyInstaller

Build the `.exe` with:

```bat
build_release.bat
```

The compiled file will be placed in:

- `release/hash160_importer.exe`

## GitHub Releases

Recommended release artifact:

- `hash160_importer.exe`

The `.exe` creates its working folders next to itself on first launch.
