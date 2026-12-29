# Examples

- Run `cargo run --locked --example offline` in the sdk directory to display the signing address and digest of a deterministic sample transaction.
- Import `offline.mts` in an application that has `@hacash/sdk` installed. The host supplies the signing callback, and the example returns a single-signature transaction body that has passed signature verification.
- `operations.rs` exports the Rust operation table for the packaging scripts.
