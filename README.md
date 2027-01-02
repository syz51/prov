# prov

Provenance for research artifacts and experiment runs: SHA-256 content manifests, duplicate detection, recorded experiment runs, scratch/in-place reruns with numeric-tolerance comparison, and file-to-run lineage. `prov` makes results reproducible and shows whether their inputs are unchanged.

```text
error file-changed train.csv: content changed: sha256 81bf9fa83c6f listed, 50a463965037 on disk (8 bytes)
info  verify-summary data.manifest.jsonl: 1 records under /path/to/data: 0 ok, 1 changed, 0 missing, 0 moved, 0 unchecked, 0 unreadable; 0 new
```

**Accuracy rule:** a check passes only on evidence. Files pass when their SHA-256 matches; symlinks when their target matches; a rerun output passes as `output-identical` when its SHA-256 matches or, with `--compare`, as `output-equal-within-tolerance` when every value matches within the tolerance you gave. Anything `prov` could not check (a foreign manifest without a hash, an unstored stream, a baseline that has drifted, an output the rerun did not rewrite) is reported as unchecked or as an error, never as passing.

## Install

Download a prebuilt binary (Linux `x86_64`/`aarch64`, macOS Apple Silicon/Intel) and verify `SHA256SUMS` from [GitHub Releases](https://github.com/syz51/prov/releases), or install from source with Rust 1.88 or later:

```sh
cargo install --git https://github.com/syz51/prov --locked
```

From a local clone:

```sh
cargo install --path . --locked
```

> **Warning:** `prov` on `crates.io` is an unrelated crate — do not run `cargo install prov`.

## Quickstart

Hash a dataset tree, verify it later, record an experiment run, and reproduce it in a scratch copy:

```sh
prov manifest build data/ --exclude '*.tmp' -o data.manifest.jsonl
prov manifest verify data.manifest.jsonl

prov run --in data/train.csv --in scripts/train.py --out results/metrics.json --name train \
  -- uv run --no-project --with numpy==2.3.4 python scripts/train.py
prov run rerun .research/runs/<timestamp>-train.json --compare --rtol 1e-6
prov lineage .research/runs
```

## Running in CI

```yaml
- name: Verify data manifest
  run: |
    version="0.1.9"
    archive="prov-${version}-x86_64-unknown-linux-gnu.tar.gz"
    mkdir -p "$RUNNER_TEMP/prov"
    curl -fsSL -o "$RUNNER_TEMP/prov/${archive}" "https://github.com/syz51/prov/releases/download/v${version}/${archive}"
    curl -fsSL -o "$RUNNER_TEMP/prov/SHA256SUMS" "https://github.com/syz51/prov/releases/download/v${version}/SHA256SUMS"
    (cd "$RUNNER_TEMP/prov" && sha256sum --check --ignore-missing SHA256SUMS && tar -xzf "${archive}")
    "$RUNNER_TEMP/prov/prov-${version}-x86_64-unknown-linux-gnu/prov" manifest verify data.manifest.jsonl --root data
```

## Commands

All checkers emit [`rf.finding/1`](docs/schemas.md#findings) records (human-readable text by default, JSON Lines with `--format jsonl`) and exit `0` when no finding has severity `error`, `1` when one does, or `2` for usage or I/O failure (`prov run` propagates the command's exit status). Any command accepts `--config <research.toml>`. Full options, rules, state directory, redaction, and comparison semantics live in [docs/commands.md](docs/commands.md).

| Command | Summary |
| --- | --- |
| `prov manifest build <dir> [-o FILE]` | Hash every regular file (and record symlinks) into a sorted `rf.manifest/1` JSONL file |
| `prov manifest verify <manifest> [--root DIR]` | Verify files against a manifest: changed, missing, moved, unreadable, and new files |
| `prov manifest diff <a> <b>` | Compare two manifests by path and SHA-256 (`diff-changed`, `diff-removed`, `diff-added`, `diff-moved`) |
| `prov manifest import <json>` | Verify a foreign JSON/JSONL manifest in place and optionally convert it to `rf.manifest/1` |
| `prov dupes <dir>` | Group byte-identical files and report reclaimable bytes (never deletes or links) |
| `prov run [options] -- <command>…` | Record `argv`, allowlisted env, git state, tool versions, input/output hashes, and streams (`rf.run/1`) |
| `prov run verify <record> [--root DIR]` | Re-hash a run record's inputs, outputs, stored streams, and executable to detect drift |
| `prov run rerun <record> [--compare]` | Rerun in a scratch copy (or `--in-place`) and compare outputs byte-wise or by JSON/JSONL/CSV/TSV value |
| `prov lineage <runs-dir> [--format text\|dot]` | Show which runs produced and consumed each versioned file (text or Graphviz DOT) |

## Limits

- Identity is SHA-256 equality; files are not compared byte by byte after a hash match.
- `dupes` reports logical bytes. Copy-on-write clones (APFS `cp -c`, reflinks) already share blocks and are not detected, so the disk space actually freed can be smaller.
- `manifest verify` follows a symlink in place of a listed file and checks its target's content.
- A file modified while being hashed is detected only when its size changes.
- Argument redaction is heuristic: a secret without a known credential format, passed as a plain positional argument, after an option without a secret word in its name, or after a bare or lookup `KEY` option without a secret shape, is recorded as given. In the other direction, a hex digest or commit SHA after a bare `--key` is secret-shaped, so it is redacted and that run cannot be rerun.
- Run records hold absolute paths (`cwd`, `program`, `git.toplevel`) and the recorded environment; keep the state directory out of public repositories if that matters.
- After a `prov run` command exits, `prov` drains stdout and stderr for up to 1 second; if a background process keeps either pipe open past that limit, `prov` stops draining, records `streams-open`, and keeps only output written before the limit.
- Reruns isolate only declared inputs and outputs; a command can still read or write anything it names by absolute path.

## Documentation

- [docs/commands.md](docs/commands.md) — full command reference, rule tables, state directory, secret redaction, rerun isolation, and structural comparison
- [docs/schemas.md](docs/schemas.md) — `rf.manifest/1`, `rf.run/1`, `rf.finding/1` schemas and versioning policy
- [CONTRIBUTING.md](CONTRIBUTING.md) — local setup, test checks, and contribution conventions
- [SECURITY.md](SECURITY.md) — vulnerability reporting and security scope

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

Every pull request that changes the tool's behaviour raises the version in `Cargo.toml` and `Cargo.lock`. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Licence

Licensed under either the [MIT licence](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
