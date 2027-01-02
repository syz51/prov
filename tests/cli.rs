//! End-to-end tests through the `prov` binary on synthetic fixtures.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn prov(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_prov"))
        .args(args)
        .current_dir(cwd)
        .env("PROV_TEST_TOKEN", "do-not-record")
        .env("UV_PUBLISH_PASSWORD", "do-not-record")
        .env("UV_CACHE_DIR", "/cache")
        .output()
        .expect("run prov")
}

fn findings(out: &Output) -> Vec<Value> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("bad line {l:?}: {e}")))
        .collect()
}

fn rules(f: &[Value]) -> Vec<(String, String)> {
    f.iter()
        .filter(|x| x["rule"] != "verify-summary" && x["rule"] != "diff-summary")
        .map(|x| {
            (
                x["rule"].as_str().unwrap().to_owned(),
                x["subject"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn summary<'a>(f: &'a [Value], rule: &str) -> &'a Value {
    &f.iter().find(|x| x["rule"] == rule).expect(rule)["data"]
}

fn write(path: &Path, data: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}

/// A small tree: a.txt, b.bin, sub/c.txt, sub/d.txt (same bytes as a.txt).
fn tree(root: &Path) {
    write(&root.join("a.txt"), b"alpha\n");
    write(&root.join("b.bin"), &[0u8, 1, 2, 3, 4, 5, 6, 7]);
    write(&root.join("sub/c.txt"), b"gamma gamma\n");
    write(&root.join("sub/d.txt"), b"alpha\n");
}

fn build(dir: &Path, root: &Path, name: &str) -> PathBuf {
    let m = dir.join(name);
    let out = prov(
        dir,
        &[
            "manifest",
            "build",
            root.to_str().unwrap(),
            "-o",
            m.to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    m
}

fn verify(dir: &Path, m: &Path) -> Output {
    prov(
        dir,
        &[
            "manifest",
            "verify",
            m.to_str().unwrap(),
            "--format",
            "jsonl",
        ],
    )
}

#[test]
fn build_is_deterministic_and_verifies_clean() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("data");
    tree(&root);
    let m = build(t.path(), &root, "m.jsonl");
    let lines: Vec<Value> = fs::read_to_string(&m)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines[0]["type"], "header");
    assert_eq!(lines[0]["schema"], "rf.manifest/1");
    let paths: Vec<&str> = lines[1..5]
        .iter()
        .map(|l| l["path"].as_str().unwrap())
        .collect();
    assert_eq!(paths, ["a.txt", "b.bin", "sub/c.txt", "sub/d.txt"]);
    assert_eq!(lines[1]["sha256"], prov::hash::sha256_bytes(b"alpha\n"));
    assert_eq!(lines[1]["bytes"], 6);
    assert_eq!(lines[5]["type"], "summary");
    assert_eq!(lines[5]["files"], 4);
    assert_eq!(lines[5]["bytes"], 6 + 8 + 12 + 6);

    let out = verify(t.path(), &m);
    assert_eq!(out.status.code(), Some(0));
    let f = findings(&out);
    assert!(rules(&f).is_empty(), "{f:?}");
    assert_eq!(summary(&f, "verify-summary")["ok"], 4);

    // Same tree without mtimes gives identical records.
    let m1 = t.path().join("n1.jsonl");
    let m2 = t.path().join("n2.jsonl");
    for m in [&m1, &m2] {
        let o = prov(
            t.path(),
            &[
                "manifest",
                "build",
                root.to_str().unwrap(),
                "--no-mtime",
                "-o",
                m.to_str().unwrap(),
            ],
        );
        assert!(o.status.success());
    }
    let body = |p: &Path| {
        fs::read_to_string(p)
            .unwrap()
            .lines()
            .skip(1)
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(body(&m1), body(&m2));
}

#[test]
fn sha256_matches_reference_value() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("d");
    write(&root.join("abc"), b"abc");
    let m = build(t.path(), &root, "m.jsonl");
    let text = fs::read_to_string(m).unwrap();
    assert!(text.contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
}

#[test]
fn verify_detects_changed_truncated_missing_new_and_moved() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("data");
    tree(&root);
    write(&root.join("e.txt"), b"epsilon\n");
    let m = build(t.path(), &root, "m.jsonl");

    // Same size, different content.
    write(&root.join("b.bin"), &[0u8, 1, 2, 3, 4, 5, 6, 8]);
    // Truncated.
    write(&root.join("sub/c.txt"), b"gamma");
    // Missing.
    fs::remove_file(root.join("a.txt")).unwrap();
    // Renamed.
    fs::rename(root.join("e.txt"), root.join("sub/e-renamed.txt")).unwrap();
    // New.
    write(&root.join("new.txt"), b"new\n");

    let out = verify(t.path(), &m);
    assert_eq!(out.status.code(), Some(1));
    let f = findings(&out);
    let mut r = rules(&f);
    r.sort();
    assert_eq!(
        r,
        [
            ("file-changed".into(), "b.bin".into()),
            ("file-changed".into(), "sub/c.txt".into()),
            ("file-missing".into(), "a.txt".into()),
            ("file-moved".into(), "e.txt".into()),
            ("file-new".into(), "new.txt".into()),
        ]
    );
    let changed = f.iter().find(|x| x["subject"] == "b.bin").unwrap();
    assert_eq!(changed["data"]["actual"]["bytes"], 8);
    let moved = f.iter().find(|x| x["rule"] == "file-moved").unwrap();
    assert_eq!(moved["data"]["to"], "sub/e-renamed.txt");
    let s = summary(&f, "verify-summary");
    assert_eq!(
        (
            s["ok"].as_u64(),
            s["changed"].as_u64(),
            s["missing"].as_u64()
        ),
        (Some(1), Some(2), Some(1))
    );
    assert_eq!((s["moved"].as_u64(), s["new"].as_u64()), (Some(1), Some(1)));
}

#[test]
fn truncated_manifest_is_detected() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("data");
    tree(&root);
    let m = build(t.path(), &root, "m.jsonl");
    let text = fs::read_to_string(&m).unwrap();
    let cut: Vec<&str> = text.lines().take(3).collect();
    fs::write(&m, cut.join("\n") + "\n").unwrap();
    let out = verify(t.path(), &m);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        rules(&findings(&out))
            .iter()
            .any(|(r, _)| r == "manifest-truncated")
    );
}

#[test]
fn excludes_and_output_inside_root() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("data");
    tree(&root);
    write(&root.join("cache/x.tmp"), b"x");
    write(&root.join("sub/cache/keep.txt"), b"y");
    let m = root.join("manifest.jsonl");
    let out = prov(
        t.path(),
        &[
            "manifest",
            "build",
            "data",
            "--exclude",
            "/cache",
            "-o",
            m.to_str().unwrap(),
        ],
    );
    assert!(out.status.success());
    let text = fs::read_to_string(&m).unwrap();
    assert!(!text.contains("\"cache/x.tmp\""));
    assert!(text.contains("\"sub/cache/keep.txt\""));
    assert!(!text.contains("\"path\":\"manifest.jsonl\""));
    // The excluded directory and the manifest itself are not reported as new.
    let out = verify(t.path(), &m);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn diff_reports_changes_and_moves() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("data");
    tree(&root);
    let a = build(t.path(), &root, "a.jsonl");
    write(&root.join("b.bin"), b"changed!");
    fs::rename(root.join("sub/c.txt"), root.join("c-moved.txt")).unwrap();
    fs::remove_file(root.join("a.txt")).unwrap();
    write(&root.join("z.txt"), b"zeta");
    let b = build(t.path(), &root, "b.jsonl");
    let out = prov(
        t.path(),
        &[
            "manifest",
            "diff",
            a.to_str().unwrap(),
            b.to_str().unwrap(),
            "--format",
            "jsonl",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let mut r = rules(&findings(&out));
    r.sort();
    assert_eq!(
        r,
        [
            ("diff-added".into(), "z.txt".into()),
            ("diff-changed".into(), "b.bin".into()),
            ("diff-moved".into(), "sub/c.txt".into()),
            ("diff-removed".into(), "a.txt".into()),
        ]
    );
}

#[test]
fn import_foreign_manifest() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("sources");
    write(&root.join("papers/p1.pdf"), b"%PDF-1 one");
    write(&root.join("papers/p2.pdf"), b"%PDF-1 two");
    write(&root.join("text/p1.txt"), b"one");
    let sha = |b: &[u8]| prov::hash::sha256_bytes(b);
    let doc = serde_json::json!({
        "snapshot_date": "2026-01-01",
        "files": [
            {"reference": 1, "path": "papers/p1.pdf", "bytes": 10, "sha256": sha(b"%PDF-1 one")},
            {"reference": 2, "path": "papers/p2.pdf", "bytes": 10, "sha256": sha(b"%PDF-1 XXX")},
            {"reference": 1, "path": "text/p1.txt", "bytes": 3, "sha256": null},
            {"reference": 3, "path": "papers/gone.pdf", "bytes": 5, "sha256": sha(b"gone!")},
            {"reference": 4, "path": null, "sha256": null, "error": "download failed"}
        ]
    });
    let json = root.join("source-manifest.json");
    fs::write(&json, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    let out_m = t.path().join("imported.jsonl");
    let out = prov(
        t.path(),
        &[
            "manifest",
            "import",
            json.to_str().unwrap(),
            "-o",
            out_m.to_str().unwrap(),
            "--format",
            "jsonl",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let f = findings(&out);
    let mut r = rules(&f);
    r.retain(|(x, _)| x != "import-mapping" && x != "new-files-unchecked");
    r.sort();
    assert_eq!(r.len(), 4, "{r:?}");
    assert_eq!(r[0], ("file-changed".into(), "papers/p2.pdf".into()));
    assert_eq!(r[1], ("file-missing".into(), "papers/gone.pdf".into()));
    assert_eq!(r[2], ("hash-unchecked".into(), "text/p1.txt".into()));
    assert_eq!(r[3].0, "record-without-path");
    let missing = f.iter().find(|x| x["rule"] == "file-missing").unwrap();
    assert_eq!(missing["evidence"][0]["locator"], "/files/3 (path, sha256)");
    let s = summary(&f, "verify-summary");
    assert_eq!(s["ok"], 1);
    assert_eq!(s["new_files_checked"], false);

    // The converted manifest verifies the same way, with --root.
    let out = prov(
        t.path(),
        &[
            "manifest",
            "verify",
            out_m.to_str().unwrap(),
            "--root",
            root.to_str().unwrap(),
            "--format",
            "jsonl",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(summary(&findings(&out), "verify-summary")["changed"], 1);
}

#[test]
fn import_rejects_conflicting_duplicates_and_needs_records() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("a"), b"a");
    let h = prov::hash::sha256_bytes(b"a");
    let doc = serde_json::json!({"sources": [
        {"file": "a", "sha256": h},
        {"file": "a", "sha256": prov::hash::sha256_bytes(b"b")}
    ]});
    let json = t.path().join("m.json");
    fs::write(&json, doc.to_string()).unwrap();
    let out = prov(
        t.path(),
        &["manifest", "import", "m.json", "--format", "jsonl"],
    );
    let f = findings(&out);
    assert!(
        rules(&f)
            .iter()
            .any(|(r, s)| r == "manifest-conflict" && s == "a")
    );
    assert_eq!(summary(&f, "verify-summary")["ok"], 1);

    fs::write(&json, r#"{"list": [{"name": "x"}]}"#).unwrap();
    let out = prov(t.path(), &["manifest", "import", "m.json"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn dupes_groups_identical_files() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("d");
    write(&root.join("x/a.pdf"), b"same bytes here");
    write(&root.join("y/a-copy.pdf"), b"same bytes here");
    write(&root.join("z/a-again.pdf"), b"same bytes here");
    write(&root.join("other.pdf"), b"same size  here"); // same size, different bytes
    write(&root.join("note.txt"), b"same bytes here");
    write(&root.join("empty1"), b"");
    write(&root.join("empty2"), b"");
    let out = prov(
        t.path(),
        &["dupes", "d", "--include", "*.pdf", "--format", "jsonl"],
    );
    assert_eq!(out.status.code(), Some(0));
    let f = findings(&out);
    let groups: Vec<&Value> = f
        .iter()
        .filter(|x| x["rule"] == "duplicate-group")
        .collect();
    assert_eq!(groups.len(), 1);
    assert_eq!(
        groups[0]["data"]["paths"],
        serde_json::json!(["x/a.pdf", "y/a-copy.pdf", "z/a-again.pdf"])
    );
    assert_eq!(groups[0]["data"]["reclaimable_bytes"], 30);
    let s = summary(&f, "dupes-summary");
    assert_eq!(s["scanned_files"], 4);
    assert_eq!(s["reclaimable_bytes"], 30);
    // Without the filter the .txt joins the group; empty files are ignored.
    let out = prov(t.path(), &["dupes", "d", "--format", "jsonl"]);
    let s = summary(&findings(&out), "dupes-summary").clone();
    assert_eq!(s["groups"], 1);
    assert_eq!(s["reclaimable_bytes"], 45);
    // Size floor.
    let out = prov(
        t.path(),
        &["dupes", "d", "--min-size", "1KB", "--format", "jsonl"],
    );
    assert_eq!(
        summary(&findings(&out), "dupes-summary")["scanned_files"],
        0
    );
    // Nothing was deleted.
    assert!(root.join("y/a-copy.pdf").exists());
}

#[cfg(unix)]
#[test]
fn dupes_counts_hard_links_once() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("d");
    write(&root.join("a"), b"0123456789");
    fs::hard_link(root.join("a"), root.join("b")).unwrap();
    write(&root.join("c"), b"0123456789");
    let out = prov(t.path(), &["dupes", "d", "--format", "jsonl"]);
    let f = findings(&out);
    let g = &f.iter().find(|x| x["rule"] == "duplicate-group").unwrap()["data"];
    assert_eq!(g["distinct"], 2);
    assert_eq!(g["reclaimable_bytes"], 10);
}

fn record(state: &Path) -> (PathBuf, Value) {
    let runs = state.join("runs");
    let mut recs: Vec<PathBuf> = fs::read_dir(&runs)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    recs.sort();
    let p = recs.pop().unwrap();
    let v = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    (p, v)
}

#[cfg(unix)]
#[test]
fn run_records_inputs_outputs_streams_and_filters_secrets() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    write(&d.join("in/data.csv"), b"x\n1\n2\n");
    let out = prov(
        d,
        &[
            "run",
            "--in",
            "in/data.csv",
            "--out",
            "out.txt",
            "--name",
            "count",
            "--env",
            "PROV_*",
            "--env",
            "UV_*",
            "--state-dir",
            "state",
            "--no-git",
            "--",
            "sh",
            "-c",
            "wc -l < in/data.csv > out.txt; echo done; echo warn >&2",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "done\n");
    let (path, rec) = record(&d.join("state"));
    assert!(
        path.file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .ends_with("-count.json")
    );
    assert_eq!(rec["schema"], "rf.run/1");
    assert_eq!(rec["argv"][0], "sh");
    assert_eq!(rec["exit"]["code"], 0);
    assert_eq!(rec["inputs"][0]["state"]["kind"], "file");
    assert_eq!(rec["inputs"][0]["modified_by_run"], false);
    assert_eq!(rec["outputs"][0]["before"]["kind"], "missing");
    assert_eq!(
        rec["outputs"][0]["state"]["sha256"],
        prov::hash::sha256_bytes(&fs::read(d.join("out.txt")).unwrap())
    );
    assert_eq!(rec["stdout"]["bytes"], 5);
    assert_eq!(rec["stdout"]["sha256"], prov::hash::sha256_bytes(b"done\n"));
    let stored = path
        .parent()
        .unwrap()
        .join(rec["stdout"]["path"].as_str().unwrap());
    assert_eq!(fs::read(stored).unwrap(), b"done\n");
    assert_eq!(rec["stderr"]["bytes"], 5);
    // Secrets: names with TOKEN/PASSWORD are dropped even when allowlisted; values never stored.
    assert_eq!(rec["env"]["UV_CACHE_DIR"], "/cache");
    assert!(rec["env"].get("PROV_TEST_TOKEN").is_none());
    assert!(rec["env"].get("UV_PUBLISH_PASSWORD").is_none());
    let redacted: Vec<&str> = rec["env_redacted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(redacted.contains(&"PROV_TEST_TOKEN") && redacted.contains(&"UV_PUBLISH_PASSWORD"));
    assert!(!fs::read_to_string(&path).unwrap().contains("do-not-record"));

    // Verify: clean, then drift.
    let v = prov(
        d,
        &["run", "verify", path.to_str().unwrap(), "--format", "jsonl"],
    );
    assert_eq!(
        v.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&v.stdout)
    );
    write(&d.join("out.txt"), b"tampered\n");
    let v = prov(
        d,
        &["run", "verify", path.to_str().unwrap(), "--format", "jsonl"],
    );
    assert_eq!(v.status.code(), Some(1));
    assert!(rules(&findings(&v)).contains(&("output-drift".into(), "out.txt".into())));
}

#[cfg(unix)]
#[test]
fn run_flags_inputs_modified_by_the_run_and_propagates_failure() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    write(&d.join("data/a.txt"), b"a\n");
    let out = prov(
        d,
        &[
            "run",
            "--in",
            "data",
            "--state-dir",
            "s",
            "--no-git",
            "--no-streams",
            "--",
            "sh",
            "-c",
            "echo b > data/b.txt",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let (_, rec) = record(&d.join("s"));
    assert_eq!(rec["inputs"][0]["modified_by_run"], true);
    assert_eq!(rec["inputs"][0]["state"]["kind"], "dir");
    assert_eq!(
        rec["inputs"][0]["after"]["files"].as_array().unwrap().len(),
        2
    );
    assert_eq!(rec["findings"][0]["rule"], "input-modified");
    assert!(rec["stdout"]["path"].is_null());

    let out = prov(
        d,
        &[
            "run",
            "--state-dir",
            "s",
            "--no-git",
            "--",
            "sh",
            "-c",
            "exit 3",
        ],
    );
    assert_eq!(out.status.code(), Some(3));
    let out = prov(
        d,
        &["run", "--in", "nope", "--state-dir", "s", "--", "true"],
    );
    assert_eq!(out.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn rerun_compares_with_tolerance() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    // The script's output depends on a file outside the declared inputs, so a rerun can drift.
    write(&d.join("noise"), b"0.0001");
    write(
        &d.join("make.sh"),
        b"n=$(cat \"$NOISE\"); printf '{\"loss\": 0.5%s, \"name\": \"m\"}' \"${n#0.}\" > out/m.json\nprintf 'step,loss\\n1,0.25%s\\n' \"${n#0.}\" > out/m.csv\n",
    );
    fs::create_dir_all(d.join("out")).unwrap();
    let noise = d.join("noise");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_prov"))
            .args(args)
            .current_dir(d)
            .env("NOISE", &noise)
            .output()
            .unwrap()
    };
    let out = run(&[
        "run",
        "--in",
        "make.sh",
        "--out",
        "out/m.json",
        "--out",
        "out/m.csv",
        "--env",
        "NOISE",
        "--state-dir",
        "s",
        "--no-git",
        "--",
        "sh",
        "make.sh",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (rec_path, rec) = record(&d.join("s"));
    assert_eq!(rec["env"]["NOISE"], noise.to_str().unwrap());
    let rec_path = rec_path.to_str().unwrap().to_owned();

    // Identical rerun in a scratch copy.
    let out = run(&[
        "run",
        "rerun",
        &rec_path,
        "--compare",
        "--state-dir",
        "s",
        "--quiet",
        "--format",
        "jsonl",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let f = findings(&out);
    assert_eq!(
        f.iter().filter(|x| x["rule"] == "output-identical").count(),
        2
    );

    // Perturb the numbers: values differ exactly, but match within rtol 1e-3.
    fs::write(&noise, b"0.0002").unwrap();
    let out = run(&[
        "run",
        "rerun",
        &rec_path,
        "--compare",
        "--state-dir",
        "s",
        "--quiet",
        "--format",
        "jsonl",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let f = findings(&out);
    let json_diff = f
        .iter()
        .find(|x| x["rule"] == "output-values-differ" && x["subject"] == "out/m.json")
        .unwrap();
    assert_eq!(json_diff["data"]["differences"][0]["location"], "/loss");
    let csv_diff = f
        .iter()
        .find(|x| x["rule"] == "output-values-differ" && x["subject"] == "out/m.csv")
        .unwrap();
    assert_eq!(
        csv_diff["data"]["differences"][0]["location"],
        "row 2, column 2 (loss)"
    );

    let out = run(&[
        "run",
        "rerun",
        &rec_path,
        "--compare",
        "--rtol",
        "1e-3",
        "--state-dir",
        "s",
        "--quiet",
        "--format",
        "jsonl",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        findings(&out)
            .iter()
            .filter(|x| x["rule"] == "output-equal-within-tolerance")
            .count(),
        2
    );

    // Without --compare a byte difference is an error even when values are close.
    let out = run(&[
        "run",
        "rerun",
        &rec_path,
        "--state-dir",
        "s",
        "--quiet",
        "--format",
        "jsonl",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        findings(&out)
            .iter()
            .any(|x| x["rule"] == "output-bytes-differ")
    );

    // In place: originals are overwritten, compared against the saved baseline.
    let out = run(&[
        "run",
        "rerun",
        &rec_path,
        "--in-place",
        "--compare",
        "--rtol",
        "1e-3",
        "--state-dir",
        "s",
        "--quiet",
        "--format",
        "jsonl",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        fs::read_to_string(d.join("out/m.json"))
            .unwrap()
            .contains("0.50002")
    );

    // Lineage sees the original and the reruns.
    let out = run(&["lineage", "s/runs"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("rerun of"), "{text}");
    let out = run(&["lineage", "s/runs", "--format", "dot"]);
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("digraph lineage"));
}

#[cfg(unix)]
#[test]
fn lineage_links_producers_and_consumers() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    write(&d.join("raw.txt"), b"3\n1\n2\n");
    let go = |args: &[&str]| {
        let o = prov(d, args);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    };
    go(&[
        "run",
        "--in",
        "raw.txt",
        "--out",
        "sorted.txt",
        "--name",
        "sort",
        "--state-dir",
        "s",
        "--no-git",
        "--",
        "sh",
        "-c",
        "sort raw.txt > sorted.txt",
    ]);
    go(&[
        "run",
        "--in",
        "sorted.txt",
        "--out",
        "top.txt",
        "--name",
        "top",
        "--state-dir",
        "s",
        "--no-git",
        "--",
        "sh",
        "-c",
        "head -1 sorted.txt > top.txt",
    ]);
    let out = prov(d, &["lineage", "s/runs"]);
    let text = String::from_utf8_lossy(&out.stdout);
    let sort_id = text
        .lines()
        .find(|l| l.starts_with("run ") && l.contains("-sort"))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_owned();
    let top_id = text
        .lines()
        .find(|l| l.starts_with("run ") && l.contains("-top"))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_owned();
    assert!(text.contains(&format!("-> consumed by {top_id}")), "{text}");
    assert!(
        text.contains(&format!("<- produced by {sort_id}")),
        "{text}"
    );
    assert!(text.contains("raw.txt") && text.contains("(no recorded producer)"));
}

#[test]
fn import_nested_and_prefixed_records_and_finds_root() {
    let t = tempfile::tempdir().unwrap();
    let project = t.path().join("project");
    write(&project.join("docs/a.pdf"), b"pdf a");
    write(&project.join("docs/a.txt"), b"text a");
    write(&project.join("code/run.py"), b"print(1)");
    let sha = |b: &[u8]| prov::hash::sha256_bytes(b);
    // Paths relative to the project root, in a manifest two levels below it.
    let doc = serde_json::json!({
        "code_path": "code/run.py", "code_sha256": sha(b"print(1)"),
        "sources": [
            {"key": "a", "artifacts": [
                {"path": "docs/a.pdf", "sha256": sha(b"pdf a"), "text_path": "docs/a.txt", "text_sha256": sha(b"text a")}
            ], "raw_line_sha256": sha(b"line")},
            {"key": "b", "hash": "da39a3ee5e6b4b0d3255bfef95601890afd80709", "path": "docs/sha1-only"}
        ]
    });
    let json = project.join("notes/session/sources.json");
    write(&json, doc.to_string().as_bytes());
    let j = json.to_str().unwrap();

    let out = prov(t.path(), &["manifest", "import", j, "--format", "jsonl"]);
    assert_eq!(out.status.code(), Some(1));
    let f = findings(&out);
    let hint = f
        .iter()
        .find(|x| x["rule"] == "root-hint")
        .expect("root hint");
    assert!(
        hint["message"]
            .as_str()
            .unwrap()
            .contains("3 of 3 paths exist")
    );
    assert_eq!(summary(&f, "verify-summary")["missing"], 3);

    let out = prov(
        t.path(),
        &["manifest", "import", j, "--find-root", "--format", "jsonl"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let f = findings(&out);
    assert_eq!(summary(&f, "verify-summary")["ok"], 3);
    let orphan = f.iter().find(|x| x["rule"] == "hash-without-path").unwrap();
    assert!(
        orphan["message"]
            .as_str()
            .unwrap()
            .contains("raw_line_sha256")
    );
    let mappings: Vec<&str> = f
        .iter()
        .filter(|x| x["rule"] == "import-mapping")
        .map(|x| x["data"]["records"].as_str().unwrap())
        .collect();
    assert_eq!(
        mappings,
        ["/", "/sources/*/artifacts/*", "/sources/*/artifacts/*"]
    );

    // Explicit selection with a wildcard pointer.
    let out = prov(
        t.path(),
        &[
            "manifest",
            "import",
            j,
            "--records",
            "/sources/*/artifacts",
            "--root",
            project.to_str().unwrap(),
            "--format",
            "jsonl",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(summary(&findings(&out), "verify-summary")["ok"], 2);
}

#[cfg(unix)]
#[test]
fn run_records_git_state_without_the_state_dir() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let git = |args: &[&str]| {
        let o = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .current_dir(d)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).trim().to_owned()
    };
    git(&["init", "-q"]);
    write(&d.join("tracked.txt"), b"v1\n");
    git(&["add", "tracked.txt"]);
    git(&["commit", "-q", "-m", "init"]);
    let head = git(&["rev-parse", "HEAD"]);
    write(&d.join("tracked.txt"), b"v2\n");
    let out = prov(d, &["run", "--state-dir", ".research", "--", "true"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // A second run must not see the first run's record as a dirty path.
    let out = prov(d, &["run", "--state-dir", ".research", "--", "true"]);
    assert!(out.status.success());
    let (_, rec) = record(&d.join(".research"));
    let g = &rec["git"];
    assert_eq!(g["status"], "ok");
    assert_eq!(g["head"], head.as_str());
    assert_eq!(g["dirty"], true);
    assert_eq!(
        g["dirty_paths"],
        serde_json::json!([{"status": " M", "path": "tracked.txt"}])
    );
    assert_eq!(g["dirty_sha256"].as_str().unwrap().len(), 64);
}

fn prov_with(cwd: &Path, env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_prov"));
    cmd.args(args).current_dir(cwd);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run prov")
}

fn has(f: &[Value], rule: &str, subject: &str) -> bool {
    f.iter()
        .any(|x| x["rule"] == rule && x["subject"] == subject)
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Records `sh -c <script>` with the given declared paths in state dir `s`.
fn record_sh(d: &Path, env: &[(&str, &str)], paths: &[&str], script: &str) -> String {
    let mut args = vec!["run"];
    args.extend_from_slice(paths);
    args.extend_from_slice(&["--state-dir", "s", "--no-git", "--", "sh", "-c", script]);
    let out = prov_with(d, env, &args);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    record(&d.join("s")).0.to_str().unwrap().to_owned()
}

fn rerun(d: &Path, env: &[(&str, &str)], rec: &str, extra: &[&str]) -> (Output, Vec<Value>) {
    let mut args = vec!["run", "rerun", rec, "--state-dir", "s", "--quiet"];
    args.extend_from_slice(extra);
    args.extend_from_slice(&["--format", "jsonl"]);
    let out = prov_with(d, env, &args);
    let f = findings(&out);
    (out, f)
}

#[cfg(unix)]
#[test]
fn rerun_in_place_clears_outputs_before_running() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    write(&d.join("a.txt"), b"alpha\n");
    write(
        &d.join("mk.sh"),
        b"[ -n \"$SKIP\" ] || { cp a.txt out.txt; mkdir -p dir; cp a.txt dir/x; }\n",
    );
    let rec = record_sh(
        d,
        &[],
        &["--in", "a.txt", "--out", "out.txt", "--out", "dir"],
        "sh mk.sh",
    );
    // A stale file in the output directory must not survive into the comparison.
    write(&d.join("dir/stale"), b"old\n");
    let (out, f) = rerun(d, &[("SKIP", "1")], &rec, &["--in-place"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(has(&f, "output-missing", "out.txt"), "{f:?}");
    assert!(has(&f, "output-missing", "dir"), "{f:?}");
    assert!(!f.iter().any(|x| x["rule"] == "output-identical"));
    assert!(!d.join("out.txt").exists() && !d.join("dir").exists());
    // The originals were moved to the baseline, not lost.
    let work = PathBuf::from(summary(&f, "rerun-summary")["record"].as_str().unwrap());
    assert!(work.exists());

    // A rerun that writes them again compares clean, and the stale file is gone.
    let (out, f) = rerun(d, &[], &rec, &["--in-place"]);
    assert_eq!(out.status.code(), Some(0), "{f:?}");
    assert!(has(&f, "output-identical", "out.txt"));
    assert!(has(&f, "output-identical", "dir/x"));
    assert!(!d.join("dir/stale").exists());
}

#[cfg(unix)]
#[test]
fn rerun_reports_outputs_it_did_not_rewrite() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    write(&d.join("dir/config.txt"), b"cfg\n");
    // The output directory holds a declared input, so it cannot be cleared.
    let rec = record_sh(
        d,
        &[],
        &["--in", "dir/config.txt", "--out", "dir"],
        "[ -n \"$SKIP\" ] || echo result > dir/result.txt",
    );
    let (out, f) = rerun(d, &[("SKIP", "1")], &rec, &["--in-place"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(has(&f, "output-not-cleared", "dir"), "{f:?}");
    assert!(has(&f, "output-not-rewritten", "dir"), "{f:?}");
    assert!(!f.iter().any(|x| x["rule"] == "output-identical"), "{f:?}");
    assert_eq!(fs::read(d.join("dir/config.txt")).unwrap(), b"cfg\n");
}

#[cfg(unix)]
#[test]
fn scratch_rerun_of_the_whole_directory() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    write(&d.join("a.txt"), b"alpha\n");
    // `--in .` holds the state dir and therefore the scratch dir: it must be left out of the
    // snapshot (no input-modified) and of the copy (no endless recursion).
    let rec = record_sh(
        d,
        &[],
        &["--in", ".", "--out", "out.txt"],
        "[ -n \"$SKIP\" ] || cp a.txt out.txt",
    );
    let (_, v) = record(&d.join("s"));
    assert!(v["findings"].as_array().unwrap().is_empty(), "{v}");
    assert_eq!(
        v["inputs"][0]["state"]["excluded"],
        serde_json::json!(["out.txt", "s"])
    );
    let (out, f) = rerun(d, &[], &rec, &[]);
    assert_eq!(out.status.code(), Some(0), "{f:?}");
    assert!(has(&f, "output-identical", "out.txt"));
    // out.txt came along in the copy of `.`; it is cleared, so a run that skips it fails.
    let (out, f) = rerun(d, &[("SKIP", "1")], &rec, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(has(&f, "output-missing", "out.txt"), "{f:?}");
    // Verify re-applies the exclusion, so later runs do not show as drift.
    let v = prov(d, &["run", "verify", &rec, "--format", "jsonl"]);
    let vf = findings(&v);
    assert!(!vf.iter().any(|x| x["rule"] == "input-drift"), "{vf:?}");
}

#[cfg(unix)]
#[test]
fn run_in_current_directory_excludes_the_state_dir() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    write(&d.join("a.txt"), b"alpha\n");
    let out = prov(d, &["run", "--in", ".", "--no-git", "--", "true"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let (_, v) = record(&d.join(".research"));
    assert_eq!(v["inputs"][0]["modified_by_run"], false);
    assert_eq!(
        v["inputs"][0]["state"]["excluded"],
        serde_json::json!([".research"])
    );
}

#[cfg(unix)]
#[test]
fn rerun_compares_stdout_and_stderr() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let rec = record_sh(
        d,
        &[("V", "0.91")],
        &["--env", "V"],
        "echo accuracy=$V; echo note=$V >&2",
    );
    let (out, f) = rerun(d, &[("V", "0.91")], &rec, &["--compare"]);
    assert_eq!(out.status.code(), Some(0), "{f:?}");
    assert_eq!(
        f.iter().filter(|x| x["rule"] == "stream-identical").count(),
        2
    );
    let (out, f) = rerun(d, &[("V", "0.42")], &rec, &["--compare"]);
    assert_eq!(out.status.code(), Some(1));
    let so = f.iter().find(|x| x["rule"] == "stdout-differs").unwrap();
    assert_eq!(so["severity"], "error");
    let se = f.iter().find(|x| x["rule"] == "stderr-differs").unwrap();
    assert_eq!(se["severity"], "warn");
    assert_eq!(summary(&f, "rerun-summary")["streams_differ"], 2);
}

#[cfg(unix)]
#[test]
fn rerun_reports_the_rerun_records_own_findings() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    write(&d.join("data.txt"), b"1\n");
    let rec = record_sh(
        d,
        &[],
        &["--in", "data.txt"],
        "[ -z \"$X\" ] || echo 2 >> data.txt",
    );
    let (out, f) = rerun(d, &[("X", "1")], &rec, &[]);
    assert_eq!(out.status.code(), Some(1));
    let m = f.iter().find(|x| x["rule"] == "input-modified").unwrap();
    assert_eq!(m["severity"], "error");
}

#[cfg(unix)]
#[test]
fn run_redacts_secrets_in_argv() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let out = prov(
        d,
        &[
            "run",
            "--state-dir",
            "s",
            "--no-git",
            "--",
            "echo",
            "https://user:pw-0451@example.invalid/x",
            "--token=tok-0451",
            "--password",
            "pass-0451",
            "API_KEY=key-0451",
            "--api-key",
            "short-0451",
            "--keyframes",
            "12",
            "plain",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let (path, v) = record(&d.join("s"));
    let text = fs::read_to_string(&path).unwrap();
    assert!(!text.contains("0451"), "{text}");
    assert_eq!(v["argv"][1], "https://REDACTED@example.invalid/x");
    assert_eq!(v["argv"][2], "--token=REDACTED");
    assert_eq!(v["argv"][4], "REDACTED");
    assert_eq!(v["argv"][5], "API_KEY=REDACTED");
    assert_eq!(v["argv"][7], "REDACTED");
    assert_eq!(
        v["argv"][9], "12",
        "options match secret words whole, so --keyframes keeps its value"
    );
    assert_eq!(v["argv_redacted"], serde_json::json!([1, 2, 4, 5, 7]));
    let out = prov(
        d,
        &["run", "rerun", path.to_str().unwrap(), "--state-dir", "s"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("cannot be rerun"));
}

#[cfg(unix)]
#[test]
fn run_keeps_a_plain_key_value_and_stays_rerunnable() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let out = prov(
        d,
        &[
            "run",
            "--state-dir",
            "s",
            "--no-git",
            "--",
            "echo",
            "card",
            "--key",
            "60",
            "--force",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let (path, v) = record(&d.join("s"));
    assert_eq!(
        v["argv"],
        serde_json::json!(["echo", "card", "--key", "60", "--force"])
    );
    assert_eq!(v["argv_redacted"], serde_json::json!([]));
    let out = prov(
        d,
        &["run", "rerun", path.to_str().unwrap(), "--state-dir", "s"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

#[test]
fn import_hash_match_wins_over_size_fields() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    write(&d.join("a.txt"), b"alpha\n");
    let h = prov::hash::sha256_bytes(b"alpha\n");
    // `size` and `length` are not byte counts; `bytes` is, but a matching hash still wins.
    let j = format!(
        r#"[{{"path": "a.txt", "sha256": "{h}", "size": 999, "length": 3}},
            {{"file": "a.txt", "hash": "{h}", "bytes": 7}}]"#
    );
    write(&d.join("m.json"), j.as_bytes());
    let out = prov(d, &["manifest", "import", "m.json", "--format", "jsonl"]);
    let f = findings(&out);
    assert_eq!(out.status.code(), Some(0), "{f:?}");
    assert_eq!(summary(&f, "verify-summary")["ok"], 1);
    assert_eq!(summary(&f, "verify-summary")["changed"], 0);
    // Only one record (same path, same hash); the size came from the second object.
    assert!(has(&f, "bytes-mismatch", "a.txt"), "{f:?}");
    // --bytes-field alone is honoured for generically paired objects.
    let j = format!(r#"[{{"path": "a.txt", "sha256": "{h}", "n": 999}}]"#);
    write(&d.join("n.json"), j.as_bytes());
    let out = prov(
        d,
        &[
            "manifest",
            "import",
            "n.json",
            "--bytes-field",
            "n",
            "--format",
            "jsonl",
        ],
    );
    let f = findings(&out);
    assert_eq!(out.status.code(), Some(0), "{f:?}");
    assert!(has(&f, "bytes-mismatch", "a.txt"), "{f:?}");
}

#[test]
fn import_root_is_stored_absolute() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    write(&d.join("data/a.txt"), b"alpha\n");
    let h = prov::hash::sha256_bytes(b"alpha\n");
    write(
        &d.join("m.json"),
        format!(r#"[{{"path": "a.txt", "sha256": "{h}"}}]"#).as_bytes(),
    );
    let out = prov(
        d,
        &[
            "manifest", "import", "m.json", "--root", "data", "-o", "m.jsonl",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    fs::create_dir_all(d.join("elsewhere")).unwrap();
    let out = prov(
        &d.join("elsewhere"),
        &["manifest", "verify", "../m.jsonl", "--format", "jsonl"],
    );
    let f = findings(&out);
    assert_eq!(out.status.code(), Some(0), "{f:?}");
    assert_eq!(summary(&f, "verify-summary")["ok"], 1);
}

#[test]
fn import_output_is_sorted_with_summary_and_pointer_origins() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let h = |s: &str| prov::hash::sha256_bytes(s.as_bytes());
    for n in ["b", "a", "c"] {
        write(&d.join(n), n.as_bytes());
    }
    let j = format!(
        r#"{{"files": [{{"path": "b", "sha256": "{}"}}, {{"path": "a", "sha256": "{}"}}, {{"path": "c", "sha256": "{}"}}]}}"#,
        h("b"),
        h("a"),
        h("c")
    );
    write(&d.join("m.json"), j.as_bytes());
    let out = prov(d, &["manifest", "import", "m.json", "-o", "m.jsonl"]);
    assert_eq!(out.status.code(), Some(0));
    let lines: Vec<Value> = fs::read_to_string(d.join("m.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let paths: Vec<&str> = lines[1..4]
        .iter()
        .map(|l| l["path"].as_str().unwrap())
        .collect();
    assert_eq!(paths, ["a", "b", "c"]);
    assert_eq!(lines[1]["origin"], "/files/1");
    assert_eq!(
        lines[1]["origin_fields"],
        serde_json::json!(["path", "sha256"])
    );
    assert_eq!(lines[4]["type"], "summary");
    assert_eq!(lines[4]["files"], 3);
    // The summary makes truncation detectable.
    let cut: Vec<String> = lines
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != 2)
        .map(|(_, l)| l.to_string())
        .collect();
    write(&d.join("cut.jsonl"), (cut.join("\n") + "\n").as_bytes());
    let out = prov(d, &["manifest", "verify", "cut.jsonl", "--format", "jsonl"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        rules(&findings(&out))
            .iter()
            .any(|(r, _)| r == "manifest-truncated")
    );
}

#[test]
fn import_explicit_fields_report_entries_without_paths() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    write(&d.join("a"), b"a");
    let h = prov::hash::sha256_bytes(b"a");
    let j = format!(r#"[{{"p": "a", "h": "{h}"}}, {{"h": "{h}"}}, {{"p": null, "h": "{h}"}}]"#);
    write(&d.join("m.json"), j.as_bytes());
    let out = prov(
        d,
        &[
            "manifest",
            "import",
            "m.json",
            "--path-field",
            "p",
            "--hash-field",
            "h",
            "--format",
            "jsonl",
        ],
    );
    let f = findings(&out);
    assert_eq!(out.status.code(), Some(0), "{f:?}");
    assert_eq!(summary(&f, "hash-without-path")["/*/h"], 1);
    assert_eq!(
        summary(&f, "record-without-path")["pointers"],
        serde_json::json!(["/2"])
    );
}

#[test]
fn import_pointer_fields_index_arrays_and_records_must_be_pointers() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    write(&d.join("a"), b"a");
    let h = prov::hash::sha256_bytes(b"a");
    let j = format!(r#"{{"items": [{{"files": [{{"p": "a"}}], "h": {{"v": "{h}"}}}}]}}"#);
    write(&d.join("m.json"), j.as_bytes());
    let args = [
        "manifest",
        "import",
        "m.json",
        "--path-field",
        "/files/0/p",
        "--hash-field",
        "/h/v",
    ];
    let mut ok = args.to_vec();
    ok.extend(["--records", "/items", "--format", "jsonl"]);
    let out = prov(d, &ok);
    let f = findings(&out);
    assert_eq!(out.status.code(), Some(0), "{f:?}");
    assert_eq!(summary(&f, "verify-summary")["ok"], 1);
    let mut bad = args.to_vec();
    bad.extend(["--records", "items"]);
    let out = prov(d, &bad);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("not a JSON pointer"));
}

#[test]
fn manifest_build_failure_keeps_the_existing_output() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    write(&d.join("m.jsonl"), b"previous\n");
    let out = prov(d, &["manifest", "build", "missing-dir", "-o", "m.jsonl"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(fs::read(d.join("m.jsonl")).unwrap(), b"previous\n");
    let leftovers: Vec<_> = fs::read_dir(d)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".partial"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "expected no .partial files after failed build: {leftovers:?}"
    );
    // A rename failure (output path is an existing directory) also cleans up its staging file.
    tree(&d.join("r"));
    fs::create_dir(d.join("out_dir")).unwrap();
    write(&d.join("out_dir/keep.txt"), b"stay");
    let out = prov(d, &["manifest", "build", "r", "-o", "out_dir"]);
    assert_eq!(out.status.code(), Some(2));
    let leftovers: Vec<_> = fs::read_dir(d)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".partial"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "expected no .partial files after rename failure: {leftovers:?}"
    );
    // A successful build inside the root excludes its own, legacy, and concurrent staging files.
    write(&d.join("r/m.jsonl.partial"), b"legacy staging");
    write(&d.join("r/m.jsonl.99999.0.partial"), b"concurrent staging");
    let out = prov(d, &["manifest", "build", "r", "-o", "r/m.jsonl"]);
    assert_eq!(out.status.code(), Some(0));
    let text = fs::read_to_string(d.join("r/m.jsonl")).unwrap();
    assert!(!text.contains("\"path\":\"m.jsonl"), "{text}");
    let out = verify(d, &d.join("r/m.jsonl"));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn build_include_and_exclude_directories() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    tree(&d.join("r"));
    let out = prov(
        d,
        &["manifest", "build", "r", "--include", "sub", "--no-mtime"],
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("\"path\":\"sub/c.txt") && !text.contains("\"path\":\"a.txt"),
        "{text}"
    );
    let out = prov(
        d,
        &["manifest", "build", "r", "--exclude", "sub/", "--no-mtime"],
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        !text.contains("\"path\":\"sub/") && text.contains("\"path\":\"a.txt"),
        "{text}"
    );
}

#[cfg(unix)]
#[test]
fn rerun_with_jsonl_keeps_stdout_for_findings() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let rec = record_sh(d, &[], &[], "echo hello-from-command");
    let out = prov(
        d,
        &[
            "run",
            "rerun",
            &rec,
            "--state-dir",
            "s",
            "--format",
            "jsonl",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let f = findings(&out); // panics on any non-JSON line
    assert!(!f.is_empty());
    assert!(stderr(&out).contains("hello-from-command"));
}

#[cfg(unix)]
#[test]
fn malformed_record_hashes_exit_2() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    write(&d.join("a"), b"a");
    let rec = record_sh(d, &[], &["--in", "a"], "true");
    let mut v: Value = serde_json::from_slice(&fs::read(&rec).unwrap()).unwrap();
    v["inputs"][0]["state"]["sha256"] = "ééé".into();
    fs::write(&rec, serde_json::to_vec(&v).unwrap()).unwrap();
    for args in [
        vec!["run", "verify", &rec],
        vec!["run", "rerun", &rec, "--state-dir", "s"],
    ] {
        let out = prov(d, &args);
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
        assert!(stderr(&out).contains("not 64 lowercase hex digits"));
    }
}

#[cfg(unix)]
#[test]
fn rerun_scratch_dir_name_is_sanitized() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let rec = record_sh(d, &[], &[], "true");
    let mut v: Value = serde_json::from_slice(&fs::read(&rec).unwrap()).unwrap();
    v["id"] = "../../../../escape".into();
    fs::write(&rec, serde_json::to_vec(&v).unwrap()).unwrap();
    let (out, f) = rerun(d, &[], &rec, &[]);
    assert_eq!(out.status.code(), Some(0), "{f:?}");
    let cwd = PathBuf::from(summary(&f, "rerun-summary")["cwd"].as_str().unwrap());
    let reruns = d.join("s/reruns").canonicalize().unwrap();
    assert_eq!(cwd.parent().unwrap(), reruns);
    assert!(!d.join("escape").exists() && !t.path().parent().unwrap().join("escape").exists());
}

#[cfg(unix)]
#[test]
fn rerun_compares_each_directory_file_against_its_own_baseline() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let script = "mkdir -p out; printf '{\"v\": 1.%s}' \"$N\" > out/a.json; echo fixed > out/b.txt";
    let rec = record_sh(d, &[("N", "0001")], &["--out", "out", "--env", "N"], script);
    // One file of the original output drifts; the other must still be compared by value.
    write(&d.join("out/b.txt"), b"edited\n");
    let (out, f) = rerun(d, &[("N", "0002")], &rec, &["--compare", "--rtol", "1e-3"]);
    assert_eq!(out.status.code(), Some(0), "{f:?}");
    assert!(
        has(&f, "output-equal-within-tolerance", "out/a.json"),
        "{f:?}"
    );
    assert!(has(&f, "output-identical", "out/b.txt"), "{f:?}");
}

#[test]
fn diff_treats_unrecorded_paths_as_unchecked() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    tree(&d.join("r"));
    let a = build(d, &d.join("r"), "a.jsonl");
    // b: the same tree, but a.txt could not be read when b was built.
    let mut lines: Vec<Value> = fs::read_to_string(&a)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .filter(|l: &Value| l["path"] != "a.txt")
        .collect();
    let s = lines.last_mut().unwrap();
    s["files"] = (s["files"].as_u64().unwrap() - 1).into();
    s["errors"] = serde_json::json!([{"path": "a.txt", "reason": "permission denied"}]);
    let b: Vec<String> = lines.iter().map(Value::to_string).collect();
    write(&d.join("b.jsonl"), (b.join("\n") + "\n").as_bytes());
    let out = prov(
        d,
        &[
            "manifest", "diff", "a.jsonl", "b.jsonl", "--format", "jsonl",
        ],
    );
    let f = findings(&out);
    assert_eq!(out.status.code(), Some(0), "{f:?}");
    assert!(has(&f, "diff-unchecked", "a.txt"), "{f:?}");
    assert!(!has(&f, "diff-removed", "a.txt"));
}

#[cfg(unix)]
#[test]
fn interrupts_reach_the_command_and_the_record_is_still_written() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    // The command interrupts prov itself, as Ctrl-C would; prov must survive and record.
    let out = prov(
        d,
        &[
            "run",
            "--state-dir",
            "s",
            "--no-git",
            "--",
            "sh",
            "-c",
            "kill -INT $PPID; sleep 0.2; echo after",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let (_, v) = record(&d.join("s"));
    assert_eq!(v["exit"]["code"], 0);
}

#[cfg(unix)]
#[test]
fn the_command_starts_with_the_interrupt_dispositions_prov_started_with() {
    use std::os::unix::process::CommandExt;
    const SELF_SIGNAL_ENV: &str = "PROV_TEST_RAISE_SIGNAL";
    if let Ok(sig) = std::env::var(SELF_SIGNAL_ENV) {
        let sig: libc::c_int = sig.parse().expect("signal number");
        // SAFETY: `raise` delivers `sig` to this process using the disposition inherited from
        // `prov` (terminating immediately on SIG_DFL, or returning 0 on SIG_IGN).
        assert_eq!(unsafe { libc::raise(sig) }, 0, "raise({sig}) failed");
        return;
    }

    // prov catches interrupt and quit signals itself; the command must not inherit that. Re-exec
    // this test binary directly instead of going through `/bin/sh`, because shells such as GNU
    // bash ignore SIGQUIT for themselves even in non-interactive `sh -c` invocations. The child
    // raises the signal on itself: it dies when prov started with the default disposition and
    // survives when prov started with the signal ignored, as under `nohup`.
    let self_exe = std::env::current_exe().expect("test binary path");
    for (sig, name) in [(libc::SIGINT, "INT"), (libc::SIGQUIT, "QUIT")] {
        for (disposition, code, signal) in [
            (libc::SIG_DFL, Some(128 + sig), Some(sig)),
            (libc::SIG_IGN, Some(0), None),
        ] {
            let t = tempfile::tempdir().unwrap();
            let d = t.path();
            let mut command = Command::new(env!("CARGO_BIN_EXE_prov"));
            command
                .current_dir(d)
                .env(SELF_SIGNAL_ENV, sig.to_string())
                .args(["run", "--state-dir", "s", "--no-git", "--"])
                .arg(&self_exe)
                .args([
                    "--exact",
                    "the_command_starts_with_the_interrupt_dispositions_prov_started_with",
                    "--test-threads=1",
                ]);
            // SAFETY: `setrlimit` and `signal` are async-signal-safe and the closure does nothing
            // else. No core file for SIGQUIT.
            unsafe {
                command.pre_exec(move || {
                    let zero = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: 0,
                    };
                    libc::setrlimit(libc::RLIMIT_CORE, &zero);
                    libc::signal(sig, disposition);
                    Ok(())
                });
            }
            let out = command.output().expect("run prov");
            assert_eq!(out.status.code(), code, "SIG{name}: {}", stderr(&out));
            let (_, v) = record(&d.join("s"));
            assert_eq!(
                v["exit"]["signal"].as_i64(),
                signal.map(i64::from),
                "SIG{name}"
            );
        }
    }
}

/// Called with prov's pid and `runs/` while prov is paused.
#[cfg(all(unix, debug_assertions))]
type DuringPause<'a> = &'a dyn Fn(libc::pid_t, &Path);

/// Runs `prov run -- sh -c 'touch ran'` in `d`, paused after it creates the placeholder record
/// and before it writes it. Calls `during_pause` with prov's pid and `runs/` during the pause, if
/// given. With `fail_write`, prov may write no file content (RLIMIT_FSIZE 0, SIGXFSZ ignored),
/// so the placeholder write fails. Returns prov's output and the files left in `runs/`.
#[cfg(all(unix, debug_assertions))]
fn run_paused(
    d: &Path,
    during_pause: Option<DuringPause>,
    fail_write: bool,
) -> (Output, Vec<PathBuf>) {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let go = d.join("go");
    if during_pause.is_none() {
        fs::write(&go, "").unwrap();
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_prov"));
    command
        .current_dir(d)
        .env("PROV_TEST_PAUSE_UNTIL", &go)
        .args([
            "run",
            "--state-dir",
            "s",
            "--no-git",
            "--",
            "sh",
            "-c",
            "touch ran",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // SAFETY: `setrlimit` and `signal` are async-signal-safe and the closure does nothing
    // else. No core file for SIGQUIT.
    unsafe {
        command.pre_exec(move || {
            let zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            libc::setrlimit(libc::RLIMIT_CORE, &zero);
            if fail_write {
                libc::setrlimit(libc::RLIMIT_FSIZE, &zero);
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            }
            Ok(())
        });
    }
    let child = command.spawn().expect("run prov");
    let runs = d.join("s/runs");
    if let Some(during_pause) = during_pause {
        // prov pauses once the placeholder record exists.
        let deadline = Instant::now() + Duration::from_secs(30);
        while fs::read_dir(&runs).map_or(true, |mut r| r.next().is_none()) {
            assert!(Instant::now() < deadline, "no placeholder record");
            std::thread::sleep(Duration::from_millis(10));
        }
        during_pause(child.id() as libc::pid_t, &runs);
        // Let a signal land before prov goes on.
        std::thread::sleep(Duration::from_millis(100));
        fs::write(&go, "").unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(!d.join("ran").exists(), "the command ran");
    let left = fs::read_dir(&runs)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    (out, left)
}

/// Sends `sig` to the paused prov.
#[cfg(all(unix, debug_assertions))]
fn send(sig: i32) -> impl Fn(libc::pid_t, &Path) {
    move |pid, _| {
        // SAFETY: plain FFI call with a live child's pid.
        assert_eq!(unsafe { libc::kill(pid, sig) }, 0);
    }
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn a_signal_before_the_command_starts_stops_it_and_leaves_no_record() {
    use std::os::unix::process::ExitStatusExt;
    for sig in [libc::SIGINT, libc::SIGQUIT] {
        let t = tempfile::tempdir().unwrap();
        let (out, left) = run_paused(t.path(), Some(&send(sig)), false);
        assert_eq!(out.status.signal(), Some(sig), "{:?}", out.status);
        assert!(left.is_empty(), "{left:?}");
    }
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn a_failed_placeholder_write_leaves_no_record() {
    let t = tempfile::tempdir().unwrap();
    let (out, left) = run_paused(t.path(), None, true);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("cannot write"), "{}", stderr(&out));
    assert!(left.is_empty(), "{left:?}");
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn a_signal_before_a_failed_placeholder_write_still_ends_prov() {
    use std::os::unix::process::ExitStatusExt;
    let t = tempfile::tempdir().unwrap();
    let (out, left) = run_paused(t.path(), Some(&send(libc::SIGINT)), true);
    assert_eq!(out.status.signal(), Some(libc::SIGINT), "{}", stderr(&out));
    assert!(left.is_empty(), "{left:?}");
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn a_placeholder_prov_cannot_remove_is_named_in_the_error() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: plain FFI call.
    if unsafe { libc::geteuid() } == 0 {
        return; // root may remove files from a read-only directory
    }
    let t = tempfile::tempdir().unwrap();
    let lock = |_, runs: &Path| {
        fs::set_permissions(runs, fs::Permissions::from_mode(0o555)).unwrap();
    };
    let (out, left) = run_paused(t.path(), Some(&lock), true);
    fs::set_permissions(t.path().join("s/runs"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("cannot remove"), "{}", stderr(&out));
    assert!(stderr(&out).contains("cannot write"), "{}", stderr(&out));
    assert_eq!(left.len(), 1, "{left:?}");
}

#[cfg(unix)]
#[test]
fn a_placeholder_prov_cannot_create_leaves_no_record() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: plain FFI call.
    if unsafe { libc::geteuid() } == 0 {
        return; // root may create files in a read-only directory
    }
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let runs = d.join("s/runs");
    fs::create_dir_all(&runs).unwrap();
    fs::set_permissions(&runs, fs::Permissions::from_mode(0o555)).unwrap();
    let out = prov(
        d,
        &[
            "run",
            "--state-dir",
            "s",
            "--no-git",
            "--",
            "sh",
            "-c",
            "touch ran",
        ],
    );
    fs::set_permissions(&runs, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("cannot create"), "{}", stderr(&out));
    assert!(!d.join("ran").exists(), "the command ran");
    assert_eq!(fs::read_dir(&runs).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn killed_run_leaves_an_incomplete_marker() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let out = prov(
        d,
        &[
            "run",
            "--state-dir",
            "s",
            "--no-git",
            "--",
            "sh",
            "-c",
            "kill -KILL $PPID; sleep 0.2",
        ],
    );
    assert_eq!(out.status.code(), None);
    let (path, v) = record(&d.join("s"));
    assert_eq!(v["status"], "incomplete");
    let out = prov(d, &["run", "verify", path.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("incomplete record"));
    // Lineage skips it, on stderr only.
    let out = prov(d, &["lineage", "s/runs"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("skipped"));
    assert!(stderr(&out).contains("incomplete record"));
}

#[cfg(unix)]
#[test]
fn rerun_compares_the_exit_signal() {
    use std::os::unix::process::CommandExt;
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    // Daemons and `nohup` ignore SIGHUP across exec; restore default dispositions for the
    // signals this test sends to itself so the shell dies on them in every environment.
    let run_with_sig = |sig: &str, args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_prov"));
        cmd.args(args).current_dir(d).env("SIG", sig);
        // SAFETY: `signal` is async-signal-safe and the closure does nothing else.
        unsafe {
            cmd.pre_exec(|| {
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
                libc::signal(libc::SIGHUP, libc::SIG_DFL);
                Ok(())
            });
        }
        cmd.output().expect("run prov")
    };
    let out = run_with_sig(
        "TERM",
        &[
            "run",
            "--state-dir",
            "s",
            "--no-git",
            "--",
            "sh",
            "-c",
            "kill -$SIG $$",
        ],
    );
    assert_eq!(out.status.code(), Some(128 + 15));
    let rec = record(&d.join("s")).0.to_str().unwrap().to_owned();
    let rerun_args = [
        "run",
        "rerun",
        &rec,
        "--state-dir",
        "s",
        "--quiet",
        "--format",
        "jsonl",
    ];
    let f = findings(&run_with_sig("TERM", &rerun_args));
    assert!(
        !f.iter().any(|x| x["rule"] == "exit-status-differs"),
        "{f:?}"
    );
    let out = run_with_sig("HUP", &rerun_args);
    let f = findings(&out);
    assert_eq!(out.status.code(), Some(1));
    let e = f
        .iter()
        .find(|x| x["rule"] == "exit-status-differs")
        .unwrap();
    assert_eq!(e["message"], "recorded exit signal 15, rerun exit signal 1");
}

#[cfg(unix)]
#[test]
fn failure_after_the_command_started_exits_125() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    // The command removes the runs directory, so the record cannot be written. Unlike a
    // permission change, this also fails for root.
    let out = prov(
        d,
        &[
            "run",
            "--state-dir",
            "s",
            "--no-git",
            "--no-streams",
            "--",
            "rm",
            "-r",
            "s/runs",
        ],
    );
    assert_eq!(out.status.code(), Some(125), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("the command ran"), "{err}");
    assert!(err.contains("\"schema\": \"rf.run/1\""), "{err}");
    assert!(!d.join("s/runs").exists());
}

#[test]
fn run_record_names_its_status_and_old_records_still_load() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let out = prov(
        d,
        &[
            "run",
            "--state-dir",
            "s",
            "--no-git",
            "--",
            "sh",
            "-c",
            "true",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let (path, v) = record(&d.join("s"));
    assert_eq!(v["status"], "complete");
    let p = path.to_str().unwrap();
    let verify = |v: &serde_json::Value| {
        std::fs::write(&path, serde_json::to_vec(v).unwrap()).unwrap();
        prov(d, &["run", "verify", p])
    };

    // A record written before prov 0.1.2 has no status and still reads as complete.
    let mut old = v.clone();
    old.as_object_mut().unwrap().remove("status");
    assert_eq!(verify(&old).status.code(), Some(0));

    // A placeholder cannot pass as a filled record, even with every run field present.
    let mut half = v.clone();
    half["status"] = "incomplete".into();
    let out = verify(&half);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("incomplete record"));

    // An unknown status is refused rather than read as complete.
    let mut odd = v.clone();
    odd["status"] = "filled".into();
    let out = verify(&odd);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("invalid rf.run/1 record"));
}

#[cfg(unix)]
struct KillPidFile(PathBuf);

#[cfg(unix)]
impl Drop for KillPidFile {
    fn drop(&mut self) {
        if let Ok(text) = fs::read_to_string(&self.0)
            && let Ok(pid) = text.trim().parse::<libc::pid_t>()
            && pid > 0
        {
            // SAFETY: best-effort cleanup of a test grandchild spawned by this test.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn run_bounds_drain_when_grandchild_holds_streams_open() {
    use std::time::{Duration, Instant};

    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let _cleanup = KillPidFile(d.join("gc.pid"));

    let start = Instant::now();
    let out = prov(
        d,
        &[
            "run",
            "--state-dir",
            "s",
            "--no-git",
            "--",
            "sh",
            "-c",
            "sleep 30 & echo $! > gc.pid; echo out-before-limit; echo err-before-limit >&2",
        ],
    );
    let elapsed = start.elapsed();

    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        elapsed < Duration::from_secs(5),
        "prov waited {elapsed:?} for a backgrounded grandchild"
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "out-before-limit\n",
        "child stdout must still reach the terminal"
    );
    let err = stderr(&out);
    assert!(
        err.contains("err-before-limit\n"),
        "child stderr must still reach the terminal: {err}"
    );
    assert!(err.contains("streams-open"), "{err}");

    let (rec_path, v) = record(&d.join("s"));
    let f = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "streams-open")
        .unwrap_or_else(|| panic!("expected streams-open finding in {v}"));
    assert_eq!(f["severity"], "warn");
    assert_eq!(f["subject"], v["id"]);
    assert_eq!(
        f["data"]["streams"],
        serde_json::json!(["stdout", "stderr"])
    );
    assert_eq!(
        f["data"]["limit_ms"],
        prov::run::STREAM_DRAIN_LIMIT.as_millis() as u64
    );

    let runs_dir = d.join("s/runs");
    let out_file = runs_dir.join(v["stdout"]["path"].as_str().unwrap());
    let err_file = runs_dir.join(v["stderr"]["path"].as_str().unwrap());
    assert_eq!(fs::read(&out_file).unwrap(), b"out-before-limit\n");
    assert_eq!(fs::read(&err_file).unwrap(), b"err-before-limit\n");
    assert_eq!(v["stdout"]["bytes"], b"out-before-limit\n".len() as u64);
    assert_eq!(
        v["stdout"]["sha256"],
        prov::hash::sha256_bytes(b"out-before-limit\n")
    );
    assert_eq!(v["stderr"]["bytes"], b"err-before-limit\n".len() as u64);
    assert_eq!(
        v["stderr"]["sha256"],
        prov::hash::sha256_bytes(b"err-before-limit\n")
    );

    let verify_out = prov(d, &["run", "verify", rec_path.to_str().unwrap()]);
    assert_eq!(verify_out.status.code(), Some(0), "{}", stderr(&verify_out));
}

#[cfg(unix)]
#[test]
fn run_bounds_drain_when_grandchild_holds_only_stdout_open() {
    use std::time::{Duration, Instant};

    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let _cleanup = KillPidFile(d.join("gc.pid"));

    let start = Instant::now();
    let out = prov(
        d,
        &[
            "run",
            "--state-dir",
            "s",
            "--no-git",
            "--",
            "sh",
            "-c",
            "sleep 30 2>/dev/null & echo $! > gc.pid; echo out-only; echo err-closed >&2",
        ],
    );
    let elapsed = start.elapsed();

    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        elapsed < Duration::from_secs(5),
        "prov waited {elapsed:?} for a backgrounded grandchild"
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "out-only\n");
    assert!(stderr(&out).contains("err-closed\n"), "{}", stderr(&out));

    let (_, v) = record(&d.join("s"));
    let f = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "streams-open")
        .unwrap_or_else(|| panic!("expected streams-open finding in {v}"));
    assert_eq!(f["data"]["streams"], serde_json::json!(["stdout"]));

    let runs_dir = d.join("s/runs");
    assert_eq!(
        fs::read(runs_dir.join(v["stdout"]["path"].as_str().unwrap())).unwrap(),
        b"out-only\n"
    );
    assert_eq!(
        fs::read(runs_dir.join(v["stderr"]["path"].as_str().unwrap())).unwrap(),
        b"err-closed\n"
    );
}

#[cfg(unix)]
#[test]
fn run_bounds_drain_when_grandchild_keeps_writing() {
    use std::time::{Duration, Instant};

    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let _cleanup = KillPidFile(d.join("gc.pid"));

    let start = Instant::now();
    let out = prov(
        d,
        &[
            "run",
            "--state-dir",
            "s",
            "--no-git",
            "--",
            "sh",
            "-c",
            "echo start; (while :; do echo noise; sleep 0.05; done) 2>/dev/null & echo $! > gc.pid",
        ],
    );
    let elapsed = start.elapsed();

    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        elapsed < Duration::from_secs(5),
        "prov waited {elapsed:?} for a noisy backgrounded grandchild"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("start\n"),
        "expected stdout to start with child output"
    );

    let (rec_path, v) = record(&d.join("s"));
    let f = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "streams-open")
        .unwrap_or_else(|| panic!("expected streams-open finding in {v}"));
    assert_eq!(f["data"]["streams"], serde_json::json!(["stdout"]));

    let runs_dir = d.join("s/runs");
    let stored = fs::read(runs_dir.join(v["stdout"]["path"].as_str().unwrap())).unwrap();
    assert!(stored.starts_with(b"start\n"));
    assert_eq!(v["stdout"]["bytes"], stored.len() as u64);
    assert_eq!(v["stdout"]["sha256"], prov::hash::sha256_bytes(&stored));

    let verify_out = prov(d, &["run", "verify", rec_path.to_str().unwrap()]);
    assert_eq!(verify_out.status.code(), Some(0), "{}", stderr(&verify_out));
}

#[test]
fn import_reports_path_without_hash_and_non_string_explicit_hash() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    write(&d.join("a.txt"), b"a");
    write(&d.join("b.txt"), b"b");
    let h = prov::hash::sha256_bytes(b"a");

    // Explicit fields: path-only entry gets record-without-hash; non-string hash gets invalid-hash.
    let explicit =
        format!(r#"[{{"p": "a.txt", "h": "{h}"}}, {{"p": "b.txt"}}, {{"p": "b.txt", "h": 123}}]"#);
    write(&d.join("explicit.json"), explicit.as_bytes());
    let out = prov(
        d,
        &[
            "manifest",
            "import",
            "explicit.json",
            "--path-field",
            "p",
            "--hash-field",
            "h",
            "--format",
            "jsonl",
        ],
    );
    let f = findings(&out);
    assert_eq!(out.status.code(), Some(1), "{f:?}");
    assert_eq!(
        summary(&f, "record-without-hash")["pointers"],
        serde_json::json!(["/1"])
    );
    assert!(
        f.iter().any(|x| x["rule"] == "invalid-hash"),
        "expected invalid-hash for non-string explicit hash: {f:?}"
    );

    // Default fields: path-only sibling in same record array gets record-without-hash.
    let default_json = format!(r#"[{{"path": "a.txt", "sha256": "{h}"}}, {{"path": "b.txt"}}]"#);
    write(&d.join("default.json"), default_json.as_bytes());
    let out = prov(
        d,
        &["manifest", "import", "default.json", "--format", "jsonl"],
    );
    let f = findings(&out);
    assert_eq!(out.status.code(), Some(0), "{f:?}");
    assert_eq!(
        summary(&f, "record-without-hash")["pointers"],
        serde_json::json!(["/1"])
    );

    // Default fields: hashed object with multiple PATH_KEYS aliases does NOT trigger
    // record-without-hash, and an unhashed object with multiple aliases triggers it once.
    let aliases_json = format!(
        r#"[{{"path": "a.txt", "file": "a.txt", "sha256": "{h}"}}, {{"path": "b.txt", "file": "b.txt"}}]"#
    );
    write(&d.join("aliases.json"), aliases_json.as_bytes());
    let out = prov(
        d,
        &["manifest", "import", "aliases.json", "--format", "jsonl"],
    );
    let f = findings(&out);
    assert_eq!(out.status.code(), Some(0), "{f:?}");
    let rwh: Vec<_> = f
        .iter()
        .filter(|x| x["rule"] == "record-without-hash")
        .collect();
    assert_eq!(
        rwh.len(),
        1,
        "expected exactly one record-without-hash: {f:?}"
    );
    assert_eq!(rwh[0]["data"]["path_field"], "path");
    assert_eq!(rwh[0]["data"]["pointers"], serde_json::json!(["/1"]));
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn sigkill_during_placeholder_staging_leaves_no_zero_byte_record() {
    use std::time::{Duration, Instant};

    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let go = d.join("go");
    let mut child = Command::new(env!("CARGO_BIN_EXE_prov"))
        .current_dir(d)
        .env("PROV_TEST_PAUSE_UNTIL", &go)
        .args(["run", "--state-dir", "s", "--no-git", "--", "true"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let runs_dir = d.join("s/runs");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_partial = false;
    while Instant::now() < deadline {
        if let Ok(entries) = fs::read_dir(&runs_dir) {
            for e in entries.flatten() {
                if e.file_name().to_string_lossy().ends_with(".partial") {
                    saw_partial = true;
                    break;
                }
            }
        }
        if saw_partial {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(saw_partial, "expected .partial file while paused");
    child.kill().unwrap();
    let _ = child.wait();

    let json_records: Vec<_> = fs::read_dir(&runs_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
        .collect();
    assert!(
        json_records.is_empty(),
        "SIGKILL during staging must leave no 0-byte .json record, found: {json_records:?}"
    );
}

#[test]
fn concurrent_runs_get_distinct_record_files() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let count = 6;
    let children: Vec<_> = (0..count)
        .map(|_| {
            Command::new(env!("CARGO_BIN_EXE_prov"))
                .current_dir(d)
                .args([
                    "run",
                    "--state-dir",
                    "s",
                    "--name",
                    "same",
                    "--no-git",
                    "--",
                    "true",
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();

    for child in children {
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    }

    let entries: Vec<_> = fs::read_dir(d.join("s/runs"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    let partials: Vec<_> = entries
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "partial"))
        .collect();
    assert!(partials.is_empty(), "leftover partials: {partials:?}");

    let jsons: Vec<_> = entries
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    assert_eq!(jsons.len(), count, "expected {count} records: {jsons:?}");

    let mut ids = std::collections::BTreeSet::new();
    for path in jsons {
        let v: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let id = v["id"].as_str().unwrap().to_owned();
        assert_eq!(v["status"], "complete");
        assert_eq!(
            path.file_name().unwrap().to_str().unwrap(),
            format!("{id}.json")
        );
        assert!(ids.insert(id), "duplicate run id in concurrent runs");
    }
}

#[cfg(unix)]
#[test]
fn run_final_record_staging_preserves_legacy_partial_and_cleans_up_on_rename_error() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();

    // Success path: a pre-existing `<id>.json.partial` must neither be clobbered nor deleted,
    // and no staging `.partial` leftovers may remain.
    let out = prov(
        d,
        &[
            "run",
            "--state-dir",
            "s1",
            "--no-git",
            "--no-streams",
            "--",
            "sh",
            "-c",
            r#"p=$(echo s1/runs/*.json); printf 'keep-me\n' > "$p.partial""#,
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let (record_path, v) = record(&d.join("s1"));
    assert_eq!(v["status"], "complete");
    let legacy_name = format!(
        "{}.partial",
        record_path.file_name().unwrap().to_string_lossy()
    );
    let legacy_path = d.join("s1/runs").join(&legacy_name);
    assert_eq!(
        fs::read(&legacy_path).unwrap(),
        b"keep-me\n",
        "pre-existing <id>.json.partial was clobbered or removed"
    );
    let partials: Vec<String> = fs::read_dir(d.join("s1/runs"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".partial"))
        .collect();
    assert_eq!(partials, vec![legacy_name]);

    // Rename-failure path: replacing `<id>.json` with a non-empty directory forces rename to fail.
    // prov must exit 125 with the unsaved record on stderr, preserve `<id>.json.partial`, and
    // clean up its own staging file.
    let out = prov(
        d,
        &[
            "run",
            "--state-dir",
            "s2",
            "--no-git",
            "--no-streams",
            "--",
            "sh",
            "-c",
            r#"p=$(echo s2/runs/*.json); printf 'keep-on-fail\n' > "$p.partial"; rm "$p"; mkdir "$p"; printf 'x' > "$p/keep""#,
        ],
    );
    assert_eq!(out.status.code(), Some(125), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("the command ran"), "{err}");
    assert!(err.contains("the unsaved run record follows"), "{err}");
    assert!(err.contains("\"schema\": \"rf.run/1\""), "{err}");
    assert!(err.contains("\"status\": \"complete\""), "{err}");

    let runs2 = d.join("s2/runs");
    let dir_name = fs::read_dir(&runs2)
        .unwrap()
        .map(|e| e.unwrap())
        .find(|e| e.path().is_dir())
        .expect("expected directory occupying <id>.json")
        .file_name()
        .to_string_lossy()
        .into_owned();
    let legacy2_name = format!("{dir_name}.partial");
    assert_eq!(
        fs::read(runs2.join(&legacy2_name)).unwrap(),
        b"keep-on-fail\n",
        "pre-existing <id>.json.partial was clobbered or removed on rename error"
    );
    let partials2: Vec<String> = fs::read_dir(&runs2)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".partial"))
        .collect();
    assert_eq!(partials2, vec![legacy2_name]);
}
