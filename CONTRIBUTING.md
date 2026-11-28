# Contributing

1. `make verify` must pass: fmt-check, clippy with warnings denied, the
   tests, the smoke test.
2. Fixtures are synthetic: field names may follow the API's contract,
   every value is invented, and none is copied from a real answer.
3. No personal data anywhere: code, docs, commit messages, pull requests,
   issues. `tests/no_personal_data.rs` enforces the shapes; review the rest.
4. A new read comes with its request and traps in `docs/api.md`.
5. Squash merges only, with an approval and green CI.
