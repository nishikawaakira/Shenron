//! Offline comparison of script response observations across two corpora.
mod accumulate;
mod display;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use anyhow::{ensure, Context, Result};
use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;

use crate::{
    event::{RawRetention, TelemetryProfile, TrustedProxySet},
    input_discovery::{discover_input_files, InputDiscoverySummary},
    output::write_json_pretty_new_batch,
    production::{ensure_separate_output, stream_referenced_events, HuntTimeRange, PathProvenance},
};

use accumulate::Analysis;
pub use display::{display, write_text};

pub const SAFETY_NOTE: &str = "New-scripts prioritizes observed HTTP responses for human review. These patterns do not establish compromise or disclose response contents. New releases, admin pages, APIs, monitoring and batch jobs can produce the same patterns.";
const SHORT_BASELINE_NOTE: &str =
    "Baseline has fewer recorded UTC days than required. Only hidden-file-name observations are reported.";
const BASELINE_OVERLAP_NOTE: &str = "Baseline dates overlap the current period. Scripts first seen during the overlap may be treated as already known.";
const SCRIPT_EXTENSIONS: &str =
    "php,php3,php4,php5,php7,php8,phtml,pht,phar,jsp,jspx,jspf,asp,aspx,ashx,asmx,cfm,cfml,cfc,cgi,pl";
const ASSET_EXTENSIONS: &str =
    "css,js,mjs,map,png,jpg,jpeg,gif,svg,webp,ico,bmp,woff,woff2,ttf,otf,eot";

#[derive(Debug, clap::Args, Serialize)]
#[group(id = "NewScriptsOptions")]
pub struct Options {
    /// Replace the default script extensions with a comma-separated list.
    #[arg(long, value_delimiter = ',', default_value = SCRIPT_EXTENSIONS)]
    script_extension: Vec<String>,
    /// Minimum 2xx responses for a new response pattern.
    #[arg(long, default_value_t = 3)]
    min_successes: u64,
    /// Minimum distinct known response sizes for a new response pattern.
    #[arg(long, default_value_t = 3)]
    min_sizes: usize,
    /// Largest qualifying minimum response size in bytes.
    #[arg(long, default_value_t = 1024)]
    max_smallest_bytes: u64,
    /// Minimum number of distinct recorded UTC days in the baseline.
    #[arg(long, default_value_t = 3)]
    min_baseline_days: usize,
    /// Maximum displayed rows per host. Private artifacts keep all reported rows.
    #[arg(long, default_value_t = 5)]
    pub max_rows_per_host: usize,
    /// Maximum source details kept per reported path. Counting has a separate cap.
    #[arg(long, default_value_t = 20)]
    max_sources_per_path: usize,
    /// Maximum current (host, script path) keys retained with at least one 2xx.
    #[arg(long, default_value_t = 1_000_000)]
    max_paths: usize,
    /// Maximum current (host, script path) keys tracked before their first 2xx.
    #[arg(long, default_value_t = 1_000_000)]
    max_pending_paths: usize,
    /// Maximum current (host, script path, successful source) keys retained.
    #[arg(long, default_value_t = 2_000_000)]
    max_path_source_pairs: usize,
    /// Maximum current (host, asset requester) keys retained.
    #[arg(long, default_value_t = 2_000_000)]
    max_asset_source_pairs: usize,
    /// Maximum current (host, script path, response size) keys retained.
    #[arg(long, default_value_t = 2_000_000)]
    max_path_size_pairs: usize,
    /// Maximum successful (host, script path) keys retained from the baseline.
    #[arg(long, default_value_t = 1_000_000)]
    max_baseline_paths: usize,
    /// Maximum distinct UTC dates tracked in the baseline.
    #[arg(long, default_value_t = 36_600)]
    max_baseline_days: usize,
}

impl Options {
    fn extensions(&self) -> BTreeSet<String> {
        self.script_extension
            .iter()
            .filter(|ext| !ext.is_empty())
            .map(|ext| ext.to_ascii_lowercase())
            .collect()
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.min_successes > 0
                && [
                    self.min_sizes,
                    self.min_baseline_days,
                    self.max_rows_per_host,
                    self.max_sources_per_path,
                    self.max_paths,
                    self.max_pending_paths,
                    self.max_path_source_pairs,
                    self.max_asset_source_pairs,
                    self.max_path_size_pairs,
                    self.max_baseline_paths,
                    self.max_baseline_days,
                ]
                .iter()
                .all(|&value| value > 0),
            "new-scripts count thresholds and tracking limits must be positive"
        );
        ensure!(
            self.min_baseline_days <= self.max_baseline_days,
            "--min-baseline-days must not exceed --max-baseline-days"
        );
        Ok(())
    }
}

#[derive(Default, Serialize)]
pub struct CorpusSummary {
    files_analyzed: usize,
    #[serde(flatten)]
    input_discovery: InputDiscoverySummary,
    parseable_records: u64,
    parse_errors: u64,
    requests_without_status: u64,
}

#[derive(Default, Serialize)]
pub struct Omissions {
    successful_requests_beyond_path_cap: u64,
    non_success_requests_beyond_pending_cap: u64,
    paths_with_incomplete_prior_request_counts: usize,
    successful_requests_beyond_path_source_pair_cap: u64,
    asset_requests_beyond_host_source_pair_cap: u64,
    successful_requests_beyond_path_size_pair_cap: u64,
    baseline_successes_beyond_path_cap: u64,
    baseline_records_beyond_day_cap: u64,
    paths_with_incomplete_source_tracking: usize,
    paths_with_unknown_asset_counts: usize,
    paths_with_unknown_baseline: usize,
    source_details_omitted: usize,
    examples_omitted: u64,
}

#[derive(Serialize)]
pub struct Summary {
    report_kind: &'static str,
    safety_note: &'static str,
    current: CorpusSummary,
    baseline: CorpusSummary,
    records_outside_time_range: u64,
    undated_records_excluded_by_time_range: u64,
    baseline_days: usize,
    min_baseline_days: usize,
    baseline_note: Option<&'static str>,
    baseline_overlaps_current: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline_overlap_note: Option<&'static str>,
    retained_current_paths: usize,
    retained_baseline_paths: usize,
    paths_with_success: usize,
    reported_paths: usize,
    new_shell_shaped: usize,
    hidden_file_name: usize,
    omissions: Omissions,
}

#[derive(Default, Serialize)]
struct CurrentDates {
    first_utc_day: Option<NaiveDate>,
    last_utc_day: Option<NaiveDate>,
}

#[derive(Default, Serialize)]
struct BaselineDates {
    first_utc_day: Option<NaiveDate>,
    last_utc_day: Option<NaiveDate>,
    distinct_utc_days: usize,
    incomplete: bool,
}

#[derive(Serialize)]
struct Example {
    input_file: String,
    line_number: u64,
    timestamp: Option<DateTime<Utc>>,
    method: Option<String>,
    status: Option<u16>,
    response_bytes: Option<u64>,
}

#[derive(Serialize)]
struct Source {
    source: String,
    source_kind: &'static str,
    identity: &'static str,
}

#[derive(Serialize)]
struct ScriptRow {
    host: String,
    path: String,
    requests: u64,
    successes: u64,
    not_found: u64,
    prior_request_counts_incomplete: bool,
    post_successes: u64,
    successful_sources: usize,
    successful_sources_with_assets: Option<usize>,
    successful_requests_without_source: u64,
    source_tracking_incomplete: bool,
    distinct_success_sizes: usize,
    successful_responses_beyond_size_cap: u64,
    successful_responses_without_bytes: u64,
    successful_responses_excluded_from_sizes: u64,
    smallest_success_bytes: Option<u64>,
    largest_success_bytes: Option<u64>,
    first_success: Option<DateTime<Utc>>,
    last_success: Option<DateTime<Utc>>,
    in_baseline: Option<bool>,
    hidden_file_name: bool,
    upload_like_folder: bool,
    reasons: Vec<&'static str>,
    sources: Vec<Source>,
    sources_omitted: usize,
    examples: Vec<Example>,
    examples_omitted: u64,
}

#[derive(Serialize)]
pub struct Report {
    summary: Summary,
    baseline_dates: BaselineDates,
    current_dates: CurrentDates,
    paths: Vec<ScriptRow>,
}

pub struct Input<'a> {
    pub path: &'a Path,
    pub profile: TelemetryProfile,
}

struct DiscoveredFile {
    profile: TelemetryProfile,
    current: Option<PathBuf>,
    baseline: Option<PathBuf>,
}

fn discover(
    input: &Input<'_>,
    baseline: bool,
    files: &mut BTreeMap<PathBuf, DiscoveredFile>,
    summary: &mut CorpusSummary,
) -> Result<()> {
    let discovery = discover_input_files(input.path, Some(input.profile))?;
    summary
        .input_discovery
        .skipped
        .extend(discovery.summary.skipped);
    for path in discovery.files {
        let key = path
            .canonicalize()
            .with_context(|| format!("resolving {}", path.display()))?;
        let file = files.entry(key).or_insert_with(|| DiscoveredFile {
            profile: input.profile,
            current: None,
            baseline: None,
        });
        ensure!(
            file.profile == input.profile,
            "conflicting input formats for {}",
            path.display()
        );
        let slot = if baseline {
            &mut file.baseline
        } else {
            &mut file.current
        };
        if slot.is_none() {
            summary.files_analyzed += 1;
            *slot = Some(path);
        }
    }
    Ok(())
}

fn record_provenance(
    path: &Path,
    provenance: &PathProvenance,
    summary: &mut CorpusSummary,
    corpus: &mut Vec<PathProvenance>,
) {
    let mut provenance = provenance.clone();
    provenance.path = path.display().to_string();
    summary.input_discovery.record_parsing(&provenance);
    corpus.push(provenance);
}

/// Analyze stored input locally with one full parsing pass per discovered file.
pub fn run(
    input: Input<'_>,
    baseline_inputs: &[Input<'_>],
    range: &HuntTimeRange,
    proxies: &TrustedProxySet,
    options: &Options,
    output: Option<&Path>,
) -> Result<Report> {
    options.validate()?;
    range.validate()?;
    ensure!(
        !baseline_inputs.is_empty(),
        "at least one baseline input is required"
    );
    let mut analysis = Analysis::new(options);
    let mut files = BTreeMap::new();
    for (is_baseline, root) in
        std::iter::once((false, &input)).chain(baseline_inputs.iter().map(|root| (true, root)))
    {
        if let Some(output) = output {
            ensure_separate_output(root.path, output)?;
        }
        let summary = if is_baseline {
            &mut analysis.summary.baseline
        } else {
            &mut analysis.summary.current
        };
        discover(root, is_baseline, &mut files, summary)?;
    }
    for summary in [
        &mut analysis.summary.current,
        &mut analysis.summary.baseline,
    ] {
        let skipped = &mut summary.input_discovery.skipped;
        skipped.sort_by(|a, b| a.path.cmp(&b.path).then(a.reason.cmp(&b.reason)));
        skipped.dedup();
        summary.input_discovery.files_skipped = skipped.len();
    }

    let mut current_corpus = Vec::new();
    let mut baseline_corpus = Vec::new();
    for file in files.into_values() {
        let path = file
            .current
            .as_ref()
            .or(file.baseline.as_ref())
            .expect("discovered input path");
        let provenance =
            stream_referenced_events(path, file.profile, RawRetention::Drop, |line, result| {
                match result {
                    Ok(mut event) => {
                        if file.baseline.is_some() {
                            analysis.observe_baseline(&event);
                        }
                        if let Some(current) = &file.current {
                            analysis.summary.current.parseable_records += 1;
                            if range.includes(event.timestamp) {
                                proxies.resolve_client_ip(&mut event);
                                analysis.observe_current(&event, current, line);
                            } else {
                                analysis.summary.records_outside_time_range += 1;
                                analysis.summary.undated_records_excluded_by_time_range +=
                                    u64::from(event.timestamp.is_none());
                            }
                        }
                    }
                    Err(_) => {
                        analysis.summary.baseline.parse_errors +=
                            u64::from(file.baseline.is_some());
                        analysis.summary.current.parse_errors += u64::from(file.current.is_some());
                    }
                }
                Ok(())
            })
            .with_context(|| format!("reading {}", path.display()))?;
        if let Some(path) = file.current {
            record_provenance(
                &path,
                &provenance,
                &mut analysis.summary.current,
                &mut current_corpus,
            );
        }
        if let Some(path) = file.baseline {
            record_provenance(
                &path,
                &provenance,
                &mut analysis.summary.baseline,
                &mut baseline_corpus,
            );
        }
    }
    let report = analysis.finish();
    if let Some(output) = output {
        fs::create_dir_all(output)?;
        let manifest = serde_json::json!({
            "report_kind": "RUN_MANIFEST",
            "shenron_version": env!("CARGO_PKG_VERSION"),
            "current_input": { "path": input.path, "profile": input.profile },
            "baseline_inputs": baseline_inputs.iter().map(|root| serde_json::json!({
                "path": root.path, "profile": root.profile
            })).collect::<Vec<_>>(),
            "current_corpus": current_corpus,
            "baseline_corpus": baseline_corpus,
            "current_skipped_inputs": report.summary.current.input_discovery.skipped,
            "baseline_skipped_inputs": report.summary.baseline.input_discovery.skipped,
            "from": range.from,
            "to": range.to,
            "trusted_proxies": proxies.configured_proxy_networks(),
            "options": options,
            "script_extensions": options.extensions(),
            "asset_extensions": ASSET_EXTENSIONS.split(',').collect::<BTreeSet<_>>(),
            "baseline_dates": report.baseline_dates,
            "current_dates": report.current_dates,
        });
        #[derive(Serialize)]
        #[serde(untagged)]
        enum Artifact<'a> {
            Private(&'a Report),
            Sanitized(&'a Summary),
            Manifest(&'a serde_json::Value),
        }
        write_json_pretty_new_batch(&[
            (&output.join("new-scripts.json"), Artifact::Private(&report)),
            (
                &output.join("sanitized-new-scripts.json"),
                Artifact::Sanitized(&report.summary),
            ),
            (
                &output.join("run-manifest.json"),
                Artifact::Manifest(&manifest),
            ),
        ])?;
    }
    Ok(report)
}
