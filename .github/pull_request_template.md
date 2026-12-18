## What and why

<!-- The change, the reason for it, and the issue it closes (Closes #...). -->

## Checklist

- [ ] `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`, and `cargo test --locked` pass.
- [ ] Unit or integration tests under `tests/` cover the changed behavior.
- [ ] Version in `Cargo.toml` and `Cargo.lock` is bumped if the tool's behavior changed.
- [ ] Any schema changes in `docs/schemas.md` (`rf.manifest/1`, `rf.run/1`, `rf.finding/1`) remain backward compatible within their major version.
- [ ] No private files, personal paths, or secrets in code, fixtures, tests, or this description.
