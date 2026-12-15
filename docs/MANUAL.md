# CHRONO-LEDGER — Operator & CLI Manual

## Building & Testing
Requires a C++20 compiler (`g++` 11+ or `clang++` 14+) and GNU `make`. Zero external libraries are required.

```bash
make          # Compiles optimized CLI binary to bin/cled
make test     # Executes NIST SHA-256, Merkle proof, and tamper-detection tests
make clean    # Removes compiled binaries and local data artifacts
```

## CLI Commands

| Command | Arguments | Description |
| :--- | :--- | :--- |
| `./bin/cled` | *(none)* | Runs the built-in studio accounting demo and generates sample `.cled` / `.csv` files. |
| `./bin/cled record` | `<rev\|exp\|pay> <asset> <party> <amount> <tx_ref>` | Appends a hash-chained revenue, expense, or payout entry to `data/studio_ledger.cled`. |
| `./bin/cled balance` | *(none)* | Prints gross revenue, expenses, payouts, net balance per asset, and current Merkle root. |
| `./bin/cled prove` | `<entry_id>` | Generates and verifies an $O(\log N)$ Merkle inclusion proof for a specific entry. |
| `./bin/cled verify` | *(none)* | Audits the entire binary journal from genesis to verify zero tampering. |
| `./bin/cled export-csv` | `<filepath.csv>` | Exports the verified ledger into a clean CSV accounting statement. |

