> **This repository has moved.** MoonBlokz is developed in one repository now: [moonblokz/moonblokz](https://github.com/moonblokz/moonblokz). The content of this one is in [`crates/moonblokz-blockchain`](https://github.com/moonblokz/moonblokz/tree/main/crates/moonblokz-blockchain), with its history. This copy is archived and no longer changes.

# moonblokz-blockchain

Authoritative MoonBlokz blockchain interpretation crate.

- `no_std`, no-alloc Rust library.
- Owns chain truth: intake, classification, lifecycle, branch selection, chain-switch, transactions, balances, creator selection, bounded retention.
- Designed for RP2040-LoRa-class microcontrollers; the same crate build runs on the std host simulator.
- Scaffold; story-by-story implementation tracked in `_bmad-output/implementation-artifacts/sprint-status.yaml`.
