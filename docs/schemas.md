# Schemas and Versioning

Every record carries `schema`. Readers reject an unknown major version and ignore unknown
fields. Timestamps are UTC RFC 3339. Hashes are lower-case hexadecimal SHA-256. Unknown
values are `null`.

## `rf.manifest/1` (JSON Lines)

One header record, then one record per file or symlink sorted by `path`, then one summary
record.

```json
{"schema":"rf.manifest/1","type":"header","root":"/abs/path/data","created_at":"2026-11-07T03:00:00.123456Z","tool":"prov","tool_version":"0.1.0","hash":"sha256","includes":[],"excludes":["*.tmp"],"complete":true}
{"schema":"rf.manifest/1","type":"file","path":"sub/c.txt","bytes":12,"sha256":"…","mtime":"2026-11-06T10:00:00Z"}
{"schema":"rf.manifest/1","type":"symlink","path":"latest","target":"runs/42"}
{"schema":"rf.manifest/1","type":"summary","files":1,"symlinks":1,"bytes":12,"errors":[]}
```

| Field | Record | Meaning |
| --- | --- | --- |
| `root` | header | directory `path` is relative to; `null` when unknown |
| `includes`, `excludes` | header | globs used by the build; verification reuses them to find new files |
| `complete` | header | `true` when every admitted file under `root` is listed (built by `prov`); `false` for imports |
| `special` | header | optional `[{path, reason}]`: sockets, FIFOs, devices not recorded |
| `source` | header | imports only: `{path, sha256, arrays: [{records, path_field, hash_field, with_path, without_path}]}`, one entry per pairing used; `records` is the pointer pattern |
| `path` | file, symlink | relative, `/`-separated |
| `bytes`, `sha256` | file | `null` when the source manifest did not give them |
| `mtime` | file | optional |
| `origin` | file | optional: JSON pointer of the entry in an imported manifest (`/files/3`) |
| `origin_fields` | file | optional: the entry's path and hash field names (`["path", "sha256"]`) |
| `target` | symlink | link target as stored |
| `files`, `symlinks`, `bytes` | summary | counts used to detect truncation |
| `errors` | summary | `[{path, reason}]` for paths that exist but were not recorded |

## `rf.run/1` (one JSON document per run)

```json
{
  "schema": "rf.run/1",
  "id": "20261107T030000.123Z-train",
  "status": "complete",
  "name": "train",
  "tool": "prov", "tool_version": "0.1.5",
  "argv": ["uv", "run", "--no-project", "--with", "numpy==2.3.4", "python", "train.py"],
  "argv_redacted": [],
  "cwd": "/abs/path/project",
  "started_at": "2026-11-07T03:00:00.123456Z", "ended_at": "2026-11-07T03:01:10.5Z", "duration_ms": 70377,
  "exit": {"success": true, "code": 0, "signal": null},
  "env": {"PATH": "…", "UV_CACHE_DIR": "…"},
  "env_redacted": ["UV_PUBLISH_TOKEN"],
  "env_allowlist": ["PATH", "…"],
  "git": {"status": "ok", "toplevel": "…", "head": "…", "branch": "main", "dirty": true,
          "dirty_paths": [{"status": " M", "path": "train.py"}], "dirty_sha256": "…", "state_dir_excluded": true},
  "tools": {"uv": "uv 0.9.0", "git": "git version 2.50.0", "python": "Python 3.13.5"},
  "program": {"path": "/abs/bin/uv", "bytes": 123, "sha256": "…"},
  "inputs": [{"path": "data", "state": {"kind": "dir", "bytes": 10, "sha256": "…", "files": [{"type": "file", "path": "a.csv", "bytes": 10, "sha256": "…"}]}, "modified_by_run": false, "after": null}],
  "outputs": [{"path": "metrics.json", "before": {"kind": "missing"}, "state": {"kind": "file", "bytes": 52, "sha256": "…"}}],
  "stdout": {"bytes": 1200, "sha256": "…", "path": "20261107T030000.123Z-train.stdout"},
  "stderr": {"bytes": 0, "sha256": "…", "path": "20261107T030000.123Z-train.stderr"},
  "findings": [],
  "rerun_of": null
}
```

| Field | Meaning |
| --- | --- |
| `id` | record file stem: UTC start time to the millisecond, then the name; `-2`, `-3` … on collision |
| `status` | `complete` (since 0.1.2); absent in older records, which read as complete. A placeholder holds `"incomplete"` and no run fields; readers refuse it and any other value |
| `cwd` | absolute working directory; relative `inputs`/`outputs` paths resolve against it |
| `git.status` | `ok`, `none` (not a work tree), `unavailable` (no git), `skipped` (`--no-git`) or `error`, with `reason` when not `ok`; `head` is `null` before the first commit, `branch` when detached |
| `tools` | first line of each tool's version output; `null` when the tool could not be run |
| `program` | the resolved executable `argv[0]`; `null` when not found on `PATH` |
| `argv_redacted` | indices of `argv` entries that were redacted as secrets |
| snapshot `kind` | `file` (`bytes`, `sha256`), `dir` (`bytes`, `sha256`, `files`, optional `excluded`), `missing`, `unreadable` (`error`) |
| dir `excluded` | paths relative to the directory left out of the snapshot (the state directory, declared outputs); `run verify` leaves them out again |
| dir `sha256` | SHA-256 of one line per entry in path order: `F <sha256> <bytes> <path>\n` for files, `L <target> <path>\n` for symlinks |
| `inputs[].after` | post-run state when the run changed the input, else `null` |
| `outputs[].before` | state before the run |
| `stdout.path`, `stderr.path` | stored stream relative to the record's directory; `null` with `--no-streams` |
| `findings` | `rf.finding/1` records produced while recording |
| `rerun_of` | id of the record this run reran |

Records are validated when read: every SHA-256 must be 64 lowercase hex digits, or the
command exits `2`.

## Findings

`prov` emits `rf.finding/1` records as defined in the research-factory
[shared interfaces](https://github.com/syz51/research-factory/blob/main/docs/interfaces.md),
with `tool: "prov"`. Each record is one JSON object per line:

```json
{"schema":"rf.finding/1","tool":"prov","rule":"file-changed","severity":"error","subject":"sub/c.txt","message":"content changed: …","evidence":[{"path":"data.manifest.jsonl","locator":"/files/3 (path, sha256)"}],"data":{"expected":{"bytes":12,"sha256":"…"},"actual":{"bytes":13,"sha256":"…"}},"at":"2026-11-07T03:00:00Z"}
```

| Field | Meaning |
| --- | --- |
| `rule` | stable kebab-case rule id, listed in [docs/commands.md](commands.md) |
| `severity` | `error`, `warn` or `info`; any `error` makes the exit status `1` |
| `subject` | a path relative to the manifest root, a record id, or a manifest path |
| `message` | human-readable explanation |
| `evidence` | `[{path, locator}]`, possibly empty, pointing into the manifest being checked (for imports, the entry's JSON pointer and fields) |
| `data` | optional rule-specific structured detail |
| `at` | UTC RFC 3339 time the finding was made |

## Versioning

Every pull request that changes the tool's behaviour raises the version in `Cargo.toml` and
`Cargo.lock`.
