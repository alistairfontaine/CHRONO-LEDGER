# CHRONO-LEDGER — System Architecture Specification

## 1. Fixed-Point Micro-Unit Arithmetic
Floating-point numbers (`double`/`float`) introduce binary rounding drift in financial accounting. `CHRONO-LEDGER` stores all stablecoin balances and ledger entries as signed 64-bit integer micro-units (`int64_t`), where `1.000000` token equals `1,000,000` micro-units—guaranteeing exact arithmetic across `USDC`, `USDT`, and other 6-decimal stablecoins.

## 2. Domain-Separated Hash Chain & Binary Merkle Tree
To prevent second-preimage attacks where an internal Merkle node could be confused with a transaction leaf:
- **Leaf Hashing (`0x00` Prefix):** Each `LedgerEntry` is hashed with a `0x00` domain prefix over its `prev_hash`, sequence `id`, `timestamp`, `amount_micros`, `type`, `asset`, `counterparty`, `memo`, and on-chain `tx_ref`.
- **Internal Node Hashing (`0x01` Prefix):** Parent nodes in `MerkleTree` hash `0x01 || left_digest || right_digest`. Odd leaf counts duplicate the trailing leaf hash deterministically.

## 3. Custom `.cled` Binary Format & Tamper Detection
Binary journal files begin with a 14-byte header (`magic = 0x434C4544` `"CLED"`, `version = 1`, `uint64_t entry_count`) followed by packed little-endian entry records. On `load_binary()`, `verify_chain()` walks every entry from genesis (`id = 1`, `prev_hash = 0^256`) and rejects the entire file if even a single bit has been altered.

