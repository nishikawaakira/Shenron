use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use assert_cmd::Command;
use flate2::{write::GzEncoder, Compression};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::{tempdir, TempDir};

fn line(
    ip: &str,
    day: u8,
    method: &str,
    target: &str,
    status: u16,
    bytes: impl std::fmt::Display,
) -> String {
    format!("{ip} - - [{day:02}/Jan/2026:00:00:00 +0000] \"{method} {target} HTTP/1.1\" {status} {bytes} \"-\" \"synthetic\"\n")
}

fn samples(path: &str, method: &str) -> String {
    [114, 230, 512, 2048, 9000]
        .into_iter()
        .enumerate()
        .map(|(i, bytes)| {
            line(
                &format!("192.0.2.{}", i % 3 + 1),
                5,
                method,
                path,
                200,
                bytes,
            )
        })
        .collect()
}

struct Fixture {
    root: TempDir,
    current: PathBuf,
    baseline: PathBuf,
}

impl Fixture {
    fn new(current: &str, baseline: &str) -> Self {
        let root = tempdir().unwrap();
        let current_path = root.path().join("current-private.log");
        let baseline_path = root.path().join("baseline-private.log");
        fs::write(&current_path, current).unwrap();
        fs::write(&baseline_path, baseline).unwrap();
        Self {
            root,
            current: current_path,
            baseline: baseline_path,
        }
    }

    fn command(&self, namespaced: bool, format: &str) -> Command {
        let mut cmd = Command::cargo_bin("shenron").unwrap();
        if namespaced {
            cmd.arg("production");
        }
        cmd.args(["new-scripts", "--format", format, "--input"])
            .arg(&self.current)
            .arg("--baseline-input")
            .arg(&self.baseline);
        cmd
    }

    fn run(&self, name: &str, namespaced: bool, format: &str, args: &[&str]) -> (PathBuf, String) {
        let out = self.root.path().join(name);
        let stdout = self
            .command(namespaced, format)
            .args(args)
            .arg("--output")
            .arg(&out)
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        (out, String::from_utf8(stdout).unwrap())
    }
}

fn baseline(days: u8) -> String {
    (1..=days)
        .map(|day| line("203.0.113.7", day, "GET", "/index.php", 200, 512))
        .collect()
}

fn read(path: &Path, name: &str) -> Value {
    serde_json::from_slice(&fs::read(path.join(name)).unwrap()).unwrap()
}

#[test]
fn reports_get_and_post_samples_and_excludes_large_asset_heavy_and_svn_paths() {
    let mut current = samples("/upload/a1b2.php?q=private", "GET");
    current += &samples("/uploads/post.php", "POST");
    current += &samples("/svn/repo/!svn/wrk/1/c_/x.php", "GET");
    current += &line("192.0.2.1", 5, "GET", "/upload/a1b2.php", 404, 0);
    current += &line("192.0.2.1", 5, "GET", "/upload/a1b2.php", 200, "-");
    for (path, bytes) in [
        ("/*~1*/.aspx", 280),
        ("/.env.php", 23_000),
        ("/assets/.session-cache.php", 300),
    ] {
        current += &line("192.0.2.1", 5, "GET", path, 200, bytes);
    }
    for i in 1..=100 {
        let ip = format!("198.51.100.{i}");
        current += &line(&ip, 5, "GET", "/feature.php", 200, 200 + i);
        if i <= 90 {
            current += &line(&ip, 5, "GET", "/example.CSS", 404, 0);
        }
        if i <= 40 {
            current += &line(&ip, 5, "GET", "/new-page.php", 200, 18_000 + i - 1);
        }
    }
    let previous = baseline(3)
        + &line(
            "203.0.113.7",
            1,
            "GET",
            "/assets/.session-cache.php",
            200,
            300,
        );
    let fixture = Fixture::new(&current, &previous);
    let (out, stdout) = fixture.run("out", false, "nginx", &[]);
    let report = read(&out, "new-scripts.json");
    let rows = report["paths"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["path"], "/assets/.session-cache.php");
    assert_eq!(rows[0]["in_baseline"], true);
    assert_eq!(rows[0]["reasons"], json!(["hidden_file_name"]));
    let get = &rows[1];
    assert_eq!(get["path"], "/upload/a1b2.php");
    assert_eq!(get["host"], "");
    assert_eq!(
        get["reasons"],
        json!(["new_shell_shaped", "upload_like_folder"])
    );
    assert_eq!(get["requests"], 7);
    assert_eq!(get["successes"], 6);
    assert_eq!(get["not_found"], 1);
    assert_eq!(get["post_successes"], 0);
    assert_eq!(get["successful_sources"], 3);
    assert_eq!(get["successful_sources_with_assets"], 0);
    assert_eq!(get["distinct_success_sizes"], 5);
    assert_eq!(get["successful_responses_without_bytes"], 1);
    assert_eq!(get["smallest_success_bytes"], 114);
    assert_eq!(get["largest_success_bytes"], 9000);
    assert_eq!(get["first_success"], "2026-01-05T00:00:00Z");
    assert_eq!(get["last_success"], "2026-01-05T00:00:00Z");
    assert_eq!(get["examples"][0]["line_number"], 1);
    assert_eq!(get["examples"][0]["response_bytes"], 114);
    assert_eq!(get["examples"].as_array().unwrap().len(), 5);
    assert!(!get["examples"].to_string().contains("?q=private"));
    let post = &rows[2];
    assert_eq!(post["path"], "/uploads/post.php");
    assert_eq!(post["successes"], 5);
    assert_eq!(post["post_successes"], 5);
    assert_eq!(post["reasons"], get["reasons"]);
    assert!(stdout.contains("Reported paths: 3"));
}

#[test]
fn baseline_uses_utc_days_and_only_the_current_input_is_time_filtered() {
    let current = samples("/Upload/A1B2.PHP;jsessionid=example", "GET")
        + &line("192.0.2.3", 5, "GET", "/upload/a1b2.php", 404, 0)
        + &samples("/different5.php", "POST")
        + &line("192.0.2.1", 5, "GET", "/.one.php", 200, 300)
        + &line("192.0.2.1", 6, "GET", "/.outside.php", 200, 300);
    let previous = baseline(2) + &line("192.0.2.1", 1, "GET", "/UPLOAD/A1B2.php", 200, 114);
    let fixture = Fixture::new(&current, &previous);
    let (short, text) = fixture.run("short", false, "nginx", &[]);
    let short_report = read(&short, "new-scripts.json");
    let short_sanitized = read(&short, "sanitized-new-scripts.json");
    assert_eq!(short_report["summary"]["baseline_days"], 2);
    assert_eq!(
        short_report["summary"]["baseline_note"],
        short_sanitized["baseline_note"]
    );
    assert!(text.contains(short_sanitized["baseline_note"].as_str().unwrap()));
    assert_eq!(short_report["summary"]["new_shell_shaped"], 0);
    assert_eq!(short_report["summary"]["hidden_file_name"], 2);

    let extra = fixture.root.path().join("extra.gz");
    let mut gz = GzEncoder::new(fs::File::create(&extra).unwrap(), Compression::fast());
    let dated = line("203.0.113.7", 2, "GET", "/index.php", 200, 512)
        .replace("+0000", "-1200")
        .replace("00:00:00", "13:00:00");
    gz.write_all(dated.as_bytes()).unwrap();
    gz.finish().unwrap();
    let (out, _) = fixture.run(
        "out",
        true,
        "nginx",
        &[
            "--baseline-input",
            extra.to_str().unwrap(),
            "--baseline-input",
            extra.to_str().unwrap(),
            "--from",
            "2026-01-05T00:00:00Z",
            "--to",
            "2026-01-05T23:59:59Z",
        ],
    );
    let report = read(&out, "new-scripts.json");
    assert_eq!(report["summary"]["baseline_days"], 3);
    assert_eq!(report["baseline_dates"]["first_utc_day"], "2026-01-01");
    assert_eq!(report["baseline_dates"]["last_utc_day"], "2026-01-03");
    assert_eq!(report["summary"]["baseline"]["files_analyzed"], 2);
    assert_eq!(report["summary"]["records_outside_time_range"], 1);
    assert_eq!(report["paths"].as_array().unwrap().len(), 2);
    assert_eq!(report["paths"][0]["path"], "/.one.php");
    assert_eq!(report["paths"][1]["path"], "/different5.php");
    let manifest = read(&out, "run-manifest.json");
    let expected = format!("{:x}", Sha256::digest(fs::read(&extra).unwrap()));
    assert!(manifest["baseline_corpus"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["sha256"] == expected));
    assert_eq!(manifest["baseline_dates"], report["baseline_dates"]);

    let (normalized, _) = fixture.run("normal", false, "nginx", &["--min-baseline-days", "2"]);
    let normalized = read(&normalized, "new-scripts.json");
    assert!(!normalized["paths"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["path"] == "/upload/a1b2.php"));
    fs::write(&fixture.baseline, baseline(3)).unwrap();
    let (normalized, _) = fixture.run("normalized", false, "nginx", &[]);
    let normalized = read(&normalized, "new-scripts.json");
    let key = normalized["paths"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["path"] == "/upload/a1b2.php")
        .unwrap();
    assert_eq!(key["requests"], 6);
    assert_eq!(key["not_found"], 1);
}

#[test]
fn per_host_display_is_bounded_deterministic_and_private_fields_require_opt_in() {
    let mut combined = String::new();
    for index in 0..7 {
        combined += &samples(&format!("/private-{index}.php"), "GET");
    }
    let vhost = |log: &str| {
        log.lines()
            .map(|line| format!("example.test:443 {line}\n"))
            .collect::<String>()
    };
    let fixture = Fixture::new(&vhost(&combined), &vhost(&baseline(3)));
    let (out, stdout) = fixture.run("out", false, "apache-vhost", &[]);
    let (other, again) = fixture.run("other", true, "apache-vhost", &[]);
    assert_eq!(stdout, again);
    for file in [
        "new-scripts.json",
        "sanitized-new-scripts.json",
        "run-manifest.json",
    ] {
        assert_eq!(
            fs::read(out.join(file)).unwrap(),
            fs::read(other.join(file)).unwrap()
        );
    }
    assert_eq!(
        read(&out, "new-scripts.json")["paths"]
            .as_array()
            .unwrap()
            .len(),
        7
    );
    let (_, detail) = fixture.run("text", false, "apache-vhost", &["--show-paths"]);
    assert_eq!(detail.matches("Path: /private-").count(), 5);
    assert!(detail.contains("2 more rows"));
    assert!(!detail.contains("192.0.2."));
    let (_, detail) = fixture.run(
        "json",
        false,
        "apache-vhost",
        &["--output-format", "json", "--show-source-ips"],
    );
    let value: Value = serde_json::from_str(&detail).unwrap();
    assert_eq!(value["paths"].as_array().unwrap().len(), 5);
    assert_eq!(value["rows_omitted_by_host"][0]["rows_omitted"], 2);
    assert!(detail.contains("192.0.2."));
    for secret in [
        "example.test",
        "/private-",
        "current-private.log",
        "baseline-private.log",
    ] {
        assert!(!stdout.contains(secret));
        assert!(!detail.contains(secret));
        assert!(!fs::read_to_string(out.join("sanitized-new-scripts.json"))
            .unwrap()
            .contains(secret));
    }
    assert!(!fs::read_to_string(out.join("sanitized-new-scripts.json"))
        .unwrap()
        .contains("192.0.2."));
}

#[test]
fn tracking_caps_disclose_unknown_baseline_and_incomplete_sources_without_excluding_hidden_rows() {
    let fixture = Fixture::new(
        &(samples("/script.php", "GET") + &line("192.0.2.8", 5, "GET", "/.hidden.php", 200, 300)),
        &(baseline(3) + &line("192.0.2.8", 1, "GET", "/old.php", 200, 320)),
    );
    let (out, _) = fixture.run(
        "baseline-cap",
        false,
        "nginx",
        &["--max-baseline-paths", "1"],
    );
    let report = read(&out, "new-scripts.json");
    assert_eq!(report["paths"].as_array().unwrap().len(), 1);
    assert_eq!(report["paths"][0]["in_baseline"], Value::Null);
    assert_eq!(
        report["summary"]["omissions"]["baseline_successes_beyond_path_cap"],
        1
    );
    assert_eq!(
        report["summary"]["omissions"]["paths_with_unknown_baseline"],
        2
    );

    let (out, _) = fixture.run(
        "pair-caps",
        false,
        "nginx",
        &["--max-path-source-pairs", "1", "--max-path-size-pairs", "1"],
    );
    let report = read(&out, "new-scripts.json");
    let hidden = &report["paths"][0];
    assert_eq!(report["paths"].as_array().unwrap().len(), 1);
    assert_eq!(hidden["source_tracking_incomplete"], true);
    assert_eq!(hidden["successful_sources_with_assets"], Value::Null);
    assert_eq!(hidden["smallest_success_bytes"], 300);
    assert_eq!(hidden["distinct_success_sizes"], 0);
    assert_eq!(
        report["summary"]["omissions"]["paths_with_incomplete_source_tracking"],
        2
    );
    assert_eq!(
        report["summary"]["omissions"]["successful_requests_beyond_path_size_pair_cap"],
        5
    );
    fixture
        .command(false, "nginx")
        .args(["--max-paths", "0"])
        .assert()
        .failure();
}

#[test]
fn host_scopes_assets_and_path_keys_and_mapped_source_spellings_are_deduplicated() {
    let local = samples("/custom.RUN", "GET")
        + &line("::ffff:192.0.2.1", 5, "GET", "/custom.run", 200, 114)
        + &line("192.0.2.2", 5, "GET", "/asset.js", 404, 0);
    let host = |name: &str, log: &str| {
        log.lines()
            .map(|line| format!("{name} {line}\n"))
            .collect::<String>()
    };
    let current = host("example.test:443", &local)
        + &host("-", &line("192.0.2.1", 5, "GET", "/asset.js", 404, 0));
    let old = host(
        "-",
        &(baseline(3) + &line("192.0.2.1", 1, "GET", "/custom.run", 200, 200)),
    );
    let fixture = Fixture::new(&current, &old);
    let (out, _) = fixture.run(
        "custom",
        false,
        "apache-vhost",
        &["--script-extension", "RUN", "--max-sources-per-path", "1"],
    );
    let report = read(&out, "new-scripts.json");
    assert_eq!(report["paths"].as_array().unwrap().len(), 1);
    let row = &report["paths"][0];
    assert_eq!(row["in_baseline"], false);
    assert_eq!(row["successful_sources"], 3);
    assert_eq!(row["successful_sources_with_assets"], 1);
    assert_eq!(row["sources"].as_array().unwrap().len(), 1);
    assert_eq!(row["sources_omitted"], 2);
    let (out, _) = fixture.run(
        "asset-cap",
        false,
        "apache-vhost",
        &["--script-extension", "RUN", "--max-asset-source-pairs", "1"],
    );
    let report = read(&out, "new-scripts.json");
    assert_eq!(report["paths"], json!([]));
    assert_eq!(
        report["summary"]["omissions"]["asset_requests_beyond_host_source_pair_cap"],
        1
    );
    assert_eq!(
        report["summary"]["omissions"]["paths_with_unknown_asset_counts"],
        1
    );
}

#[test]
fn overlapping_inputs_are_counted_once_per_period_and_missing_status_is_disclosed() {
    let fixture = Fixture::new("", "");
    let event = json!({
        "timestamp": 1767225600000_i64,
        "httpRequest": {
            "clientIp": "203.0.113.4",
            "uri": "/example.php",
            "httpMethod": "GET",
            "headers": [{"name": "host", "value": "example.test"}],
        },
    });
    fs::write(&fixture.current, format!("{event}\n")).unwrap();
    let (out, _) = fixture.run(
        "shared",
        false,
        "aws-waf",
        &[
            "--baseline-input",
            fixture.current.to_str().unwrap(),
            "--baseline-input",
            fixture.current.to_str().unwrap(),
        ],
    );
    let report = read(&out, "sanitized-new-scripts.json");
    assert_eq!(report["current"]["requests_without_status"], 1);
    assert_eq!(report["baseline"]["requests_without_status"], 1);
    assert_eq!(report["baseline"]["parseable_records"], 1);
    assert_eq!(report["reported_paths"], 0);
    let manifest = read(&out, "run-manifest.json");
    let current = &manifest["current_corpus"][0];
    assert_eq!(
        manifest["baseline_corpus"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| *item == current)
            .count(),
        1
    );
}

#[test]
fn unsuccessful_paths_do_not_consume_success_capacity_and_pending_counts_are_disclosed() {
    let mut current = String::new();
    for i in 0..50 {
        current += &line("192.0.2.1", 5, "GET", &format!("/unused-{i}.php"), 404, 10);
    }
    let path = "/later.php";
    current += &line("192.0.2.1", 5, "GET", path, 404, 10);
    current += &line("192.0.2.1", 5, "GET", path, 403, 10);
    current += &samples(path, "GET");
    current += &line("192.0.2.1", 5, "GET", path, 404, 10);
    current += &samples("/beyond.php", "GET");
    let fixture = Fixture::new(&current, &baseline(3));
    let (out, _) = fixture.run("normal", false, "nginx", &["--max-paths", "1"]);
    let report = read(&out, "new-scripts.json");
    let row = &report["paths"][0];
    assert_eq!(row["path"], path);
    assert_eq!(row["requests"], 8);
    assert_eq!(row["not_found"], 2);
    assert_eq!(row["successes"], 5);
    assert_eq!(row["prior_request_counts_incomplete"], false);
    let summary = &report["summary"];
    assert_eq!(summary["retained_current_paths"], 1);
    assert_eq!(summary["paths_with_success"], 1);
    assert_eq!(
        summary["omissions"]["successful_requests_beyond_path_cap"],
        5
    );
    assert_eq!(
        summary["omissions"]["non_success_requests_beyond_pending_cap"],
        0
    );
    assert_eq!(
        read(&out, "run-manifest.json")["options"]["max_pending_paths"],
        1_000_000
    );

    let (out, text) = fixture.run(
        "limited",
        false,
        "nginx",
        &[
            "--max-paths",
            "1",
            "--max-pending-paths",
            "1",
            "--show-paths",
        ],
    );
    let report = read(&out, "new-scripts.json");
    let row = &report["paths"][0];
    assert_eq!(row["path"], path);
    assert_eq!(row["requests"], 6);
    assert_eq!(row["not_found"], 1);
    assert_eq!(row["prior_request_counts_incomplete"], true);
    assert!(text.contains("Prior request counts incomplete: true"));
    let summary = read(&out, "sanitized-new-scripts.json");
    assert_eq!(summary, report["summary"]);
    assert_eq!(
        summary["omissions"]["non_success_requests_beyond_pending_cap"],
        51
    );
    assert_eq!(
        summary["omissions"]["paths_with_incomplete_prior_request_counts"],
        1
    );
    assert_eq!(
        summary["omissions"]["successful_requests_beyond_path_cap"],
        5
    );
    fixture
        .command(false, "nginx")
        .args(["--max-pending-paths", "0"])
        .assert()
        .failure();
}

#[test]
fn pending_counts_survive_other_omissions_and_promotion_releases_the_slot() {
    let mut current = String::new();
    for (path, status) in [
        ("/.first.php", 404),
        ("/omitted.php", 404),
        ("/.first.php", 404),
        ("/.first.php", 200),
        ("/.second.php", 404),
        ("/.second.php", 200),
    ] {
        current += &line("192.0.2.1", 5, "GET", path, status, 10);
    }
    let fixture = Fixture::new(&current, &baseline(3));
    let (out, _) = fixture.run("out", false, "nginx", &["--max-pending-paths", "1"]);
    let report = read(&out, "new-scripts.json");
    assert_eq!(
        report["summary"]["omissions"]["non_success_requests_beyond_pending_cap"],
        1
    );
    assert_eq!(report["paths"][0]["not_found"], 2);
    assert_eq!(report["paths"][1]["not_found"], 1);
    assert_eq!(report["paths"][0]["prior_request_counts_incomplete"], false);
    // Even a different key may have missed observations before the slot reopened.
    assert_eq!(report["paths"][1]["prior_request_counts_incomplete"], true);
}

#[test]
fn rejected_path_remains_incomplete_after_reusing_a_pending_slot() {
    let mut current = String::new();
    for (path, status) in [
        ("/.a.php", 404),
        ("/.b.php", 404),
        ("/.a.php", 200),
        ("/.b.php", 404),
        ("/.b.php", 200),
    ] {
        current += &line("192.0.2.1", 5, "GET", path, status, 10);
    }
    let fixture = Fixture::new(&current, &baseline(3));
    let (out, _) = fixture.run("out", false, "nginx", &["--max-pending-paths", "1"]);
    let report = read(&out, "new-scripts.json");
    let a = &report["paths"][0];
    let b = &report["paths"][1];
    assert_eq!(a["path"], "/.a.php");
    assert_eq!(a["prior_request_counts_incomplete"], false);
    assert_eq!(b["path"], "/.b.php");
    assert_eq!(b["requests"], 2);
    assert_eq!(b["not_found"], 1);
    assert_eq!(b["prior_request_counts_incomplete"], true);
    let omissions = &report["summary"]["omissions"];
    assert_eq!(omissions["non_success_requests_beyond_pending_cap"], 1);
    assert_eq!(omissions["paths_with_incomplete_prior_request_counts"], 1);
    assert_eq!(
        read(&out, "sanitized-new-scripts.json")["omissions"],
        *omissions
    );
}

#[test]
fn post_successes_ignore_ascii_case_and_exclude_non_2xx_responses() {
    let current = line("192.0.2.1", 5, "pOsT", "/.post.php", 200, 10)
        + &line("192.0.2.1", 5, "post", "/.post.php", 404, 10);
    let fixture = Fixture::new(&current, &baseline(3));
    let (out, _) = fixture.run("out", false, "nginx", &[]);
    assert_eq!(
        read(&out, "new-scripts.json")["paths"][0]["post_successes"],
        1
    );
}

#[test]
fn cloudfront_host_normalization_applies_to_baselines_paths_and_assets() {
    let header = "#Version: 1.0\n#Fields: date time c-ip cs-method cs-uri-stem sc-status sc-bytes x-host-header\n";
    let record = |host: &str, day: u8, path: &str| {
        format!("2026-01-{day:02}\t00:00:00\t192.0.2.1\tGET\t{path}\t200\t100\t{host}\n")
    };
    let old = header.to_owned() + &record("Example.TEST:443", 1, "/.known.php");
    let current = header.to_owned()
        + &record("example.test", 5, "/.known.php")
        + &record("EXAMPLE.TEST.:80", 5, "/.known.php")
        + &record("Example.TEST.", 5, "/asset.js")
        + &record("example.test:8080", 5, "/.known.php");
    let fixture = Fixture::new(&current, &old);
    let (out, _) = fixture.run("out", false, "cloudfront", &[]);
    let report = read(&out, "new-scripts.json");
    let rows = report["paths"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["host"], "example.test");
    assert_eq!(rows[0]["successes"], 2);
    assert_eq!(rows[0]["in_baseline"], true);
    assert_eq!(rows[0]["successful_sources_with_assets"], 1);
    assert_eq!(rows[1]["host"], "example.test:8080");
    assert_eq!(rows[1]["in_baseline"], false);
    assert_eq!(rows[1]["successful_sources_with_assets"], 0);
}

#[test]
fn overlap_uses_all_in_range_dated_records_and_keeps_dates_private() {
    let current = samples("/later.php", "GET")
        + &line("192.0.2.1", 1, "GET", "/excluded", 404, 42)
        + &line("192.0.2.1", 3, "GET", "/", 404, 42)
        + &line("192.0.2.1", 6, "GET", "/asset.js", 200, 42);
    let fixture = Fixture::new(&current, &baseline(3));
    let (out, text) = fixture.run(
        "overlap",
        false,
        "nginx",
        &["--from", "2026-01-03T00:00:00Z"],
    );
    let private = read(&out, "new-scripts.json");
    let summary = read(&out, "sanitized-new-scripts.json");
    assert_eq!(private["summary"], summary);
    assert_eq!(summary["baseline_overlaps_current"], true);
    let note = summary["baseline_overlap_note"].as_str().unwrap();
    assert!(note.contains("Baseline dates overlap"));
    assert!(text.contains(note));
    assert_eq!(summary["new_shell_shaped"], 1);
    assert_eq!(
        private["current_dates"],
        json!({"first_utc_day":"2026-01-03","last_utc_day":"2026-01-06"})
    );
    assert_eq!(
        read(&out, "run-manifest.json")["current_dates"],
        private["current_dates"]
    );
    assert!(!summary.to_string().contains("2026-01-"));
    assert!(!text.contains("2026-01-"));
    let (out, text) = fixture.run(
        "separate",
        false,
        "nginx",
        &["--from", "2026-01-04T00:00:00Z"],
    );
    let summary = read(&out, "sanitized-new-scripts.json");
    assert_eq!(summary["baseline_overlaps_current"], false);
    assert!(summary.get("baseline_overlap_note").is_none());
    assert!(!text.contains(note));
    let (out, _) = fixture.run("empty", false, "nginx", &["--from", "2026-01-07T00:00:00Z"]);
    let summary = read(&out, "sanitized-new-scripts.json");
    assert_eq!(summary["baseline_overlaps_current"], Value::Null);
    assert!(summary.get("baseline_overlap_note").is_none());
}

#[test]
fn head_and_partial_content_count_as_successes_but_do_not_supply_sizes() {
    let mut current = String::new();
    for path in ["/ordinary.php", "/.hidden.php", "/.large.php"] {
        let bytes = if path == "/.large.php" { 4096 } else { 300 };
        current += &line("192.0.2.1", 4, "HEAD", path, 200, 0);
        current += &line("192.0.2.2", 5, "GET", path, 200, bytes);
        current += &line("192.0.2.3", 5, "GET", path, 206, 5000);
        current += &line("192.0.2.1", 6, "head", path, 200, "-");
        current += &line("192.0.2.1", 7, "GET", path, 206, "-");
    }
    let previous = baseline(3) + &line("192.0.2.1", 1, "HEAD", "/.hidden.php", 206, 0);
    let fixture = Fixture::new(&current, &previous);
    let (out, _) = fixture.run("out", false, "nginx", &["--max-path-size-pairs", "3"]);
    let report = read(&out, "new-scripts.json");
    assert_eq!(report["summary"]["new_shell_shaped"], 0);
    assert_eq!(report["summary"]["paths_with_success"], 3);
    assert_eq!(
        report["summary"]["omissions"]["successful_requests_beyond_path_size_pair_cap"],
        0
    );
    assert_eq!(report["paths"].as_array().unwrap().len(), 1);
    let row = &report["paths"][0];
    assert_eq!(row["path"], "/.hidden.php");
    assert_eq!(row["in_baseline"], true);
    assert_eq!(row["successes"], 5);
    assert_eq!(row["successful_sources"], 3);
    assert_eq!(row["examples"].as_array().unwrap().len(), 5);
    assert_eq!(row["first_success"], "2026-01-04T00:00:00Z");
    assert_eq!(row["last_success"], "2026-01-07T00:00:00Z");
    assert_eq!(row["successful_responses_excluded_from_sizes"], 4);
    assert_eq!(row["successful_responses_without_bytes"], 0);
    assert_eq!(row["distinct_success_sizes"], 1);
    assert_eq!(row["smallest_success_bytes"], 300);
    assert_eq!(row["largest_success_bytes"], 300);
}

#[test]
fn text_discloses_detail_omissions_only_for_the_selected_fields() {
    let current =
        samples("/private.php", "GET") + &line("192.0.2.1", 5, "GET", "/private.php", 200, 114);
    let fixture = Fixture::new(&current, &baseline(3));
    for (name, flag) in [("sources", "--show-source-ips"), ("paths", "--show-paths")] {
        let (_, text) = fixture.run(name, false, "nginx", &["--max-sources-per-path", "1", flag]);
        assert_eq!(text.contains("(2 more sources)"), name == "sources");
        assert_eq!(text.contains("192.0.2."), name == "sources");
        assert_eq!(text.contains("Examples omitted: 1"), name == "paths");
        assert_eq!(text.contains("/private.php"), name == "paths");
    }
}
