# Synthetic Delivery Receipt Compatibility Fixtures

All files in this directory are **100% synthetic test fixtures** for the Card 11
Signed Delivery Receipt specification (`docs/DELIVERY_RECEIPT_SPEC.md`).

- **Public keys only:** `trusted_signer.pub` and `untrusted_signer.pub` hold
  disposable synthetic Ed25519 **public** keys (raw 32-byte base64).
  No private keys are stored in this repository.
- **Zero real data:** All case IDs (`case_syn_02`), domains (`example.invalid`),
  client/reviewer placeholders, reports, and ProofPack archives are synthetic.
- **Expected outcomes:** See `expected_outcomes.json` for machine-readable
  expected verifier outcomes across all 13 fixture directories.
