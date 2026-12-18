# Contributing to prov

Thanks for helping. The project is pre-1.0, so open an issue before starting anything larger
than a focused fix so we can agree on the approach first.

## Set up

You need Rust 1.88 or later (`rustup` installs the stable toolchain).

```sh
git clone https://github.com/syz51/prov
cd prov
cargo test --locked
```

Try building and verifying a manifest in a temporary directory without modifying your checkout:

```sh
prov_bin="$PWD/target/debug/prov"
cargo build --bin prov
(
  tmp="$(mktemp -d)"
  mkdir -p "$tmp/data"
  printf 'x,y\n1,2\n' > "$tmp/data/sample.csv"
  "$prov_bin" manifest build "$tmp/data" -o "$tmp/data.manifest.jsonl"
  "$prov_bin" manifest verify "$tmp/data.manifest.jsonl"
  rm -rf "$tmp"
)
```

## Before you push

Run the checks in [README.md](README.md#development):

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

CI runs these checks on stable Rust and runs `cargo test --locked` on the MSRV (`1.88.0`) on
every pull request.

## Conventions

- Keep `prov` deterministic, offline, and free of LLM calls.
- Preserve the accuracy rule: anything `prov` cannot verify must be reported as unchecked or
  an error, never as passing.
- Add unit or integration tests under `tests/` for every behavior change or bug fix.
- Every pull request that changes the tool's behaviour raises the version in `Cargo.toml` and
  `Cargo.lock`.
- Changes to `rf.manifest/1`, `rf.run/1`, and `rf.finding/1` must stay backward compatible
  within their major version (see [docs/schemas.md](docs/schemas.md)).
