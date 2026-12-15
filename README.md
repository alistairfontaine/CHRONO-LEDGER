# CHRONO-LEDGER — Zero-Dependency C++20 Cryptographic Stablecoin & Merkle Audit Engine

<p align="center">
  <img src="assets/logo.png" alt="CHRONO-LEDGER"></p>


**CHRONO-LEDGER** is a bare-metal, zero-dependency C++20 offline-first accounting journal and cryptographic audit engine built for freelancers, digital studios, and cross-border operators transacting in stablecoins (`USDC`, `USDT`). It combines exact 64-bit micro-unit arithmetic, a FIPS 180-4 SHA-256 hash chain, domain-separated binary Merkle inclusion proofs, custom `.cled` tamper-evident binary persistence, and CSV statement export.

## Core Architecture & Features
- **FIPS 180-4 SHA-256 & Constant-Time Verification:** Pure C++20 256-bit cryptographic hash engine with constant-time digest equality checks.
- **Domain-Separated Binary Merkle Tree:** Generates and verifies $O(\log N)$ inclusion proofs (`0x00` leaf prefix, `0x01` internal node prefix) so individual client payments can be independently audited without exposing the full ledger.
- **Exact Fixed-Point Micro-Unit Math:** Eliminates floating-point rounding drift using `int64_t` micro-unit precision (`1.000000 = 1,000,000`).
- **Tamper-Evident `.cled` Binary Storage & CSV Export:** Validates full hash-chain continuity on load and exports audit-ready CSV statements.

## Quick Start
```bash
make
make test
./bin/cled
```

## Documentation
- [System Architecture Specification](docs/ARCHITECTURE.md)
- [Operator & CLI Manual](docs/MANUAL.md)
- [Development Roadmap](docs/ROADMAP.md)

## License
MIT License — Copyright (c) 2026 Alistair Fontaine

