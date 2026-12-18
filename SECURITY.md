# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub:
[open a security advisory](https://github.com/syz51/prov/security/advisories/new).
Please do not open a public issue, pull request or discussion for them.

Include what an attacker can do, the affected command or input, the version or commit
(`prov --version`), and minimal steps to reproduce. Leave out private files or secrets;
synthetic examples are enough.

This is a one-maintainer project. Expect an acknowledgement within a week, and a fix or a
plan once the report is confirmed. You will be credited in the advisory unless you ask not
to be.

## Supported versions

Only the latest release, and `main`, get fixes while the project is pre-1.0.

## Scope

`prov` hashes local files and trees, reads `research.toml` and foreign JSON/JSONL manifests,
executes user-specified commands (`prov run` and `prov run rerun`), and writes manifests,
run records, and captured streams into the local state directory with no network access of
its own. Issues involving path or symlink traversal during manifest verification/import or
scratch/in-place reruns, secret-redaction bypasses in `env` or `argv` recording,
hash-verification or rerun-isolation bypasses, atomic write/placeholder cleanup flaws, or
unbounded memory/CPU blowups on crafted manifests or records are in scope.
