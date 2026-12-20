use std::{
    collections::{btree_map::Entry, BTreeMap, BTreeSet},
    path::Path,
};

use chrono::{DateTime, NaiveDate, Utc};

use crate::{
    event::WebEvent,
    probe_sources::{source_key, SourceKey},
};

use super::{
    BaselineDates, CorpusSummary, CurrentDates, Example, Omissions, Options, Report, ScriptRow,
    Source, Summary, ASSET_EXTENSIONS, BASELINE_OVERLAP_NOTE, SAFETY_NOTE, SHORT_BASELINE_NOTE,
};

type ScriptKey = (String, String);
const EXAMPLE_LIMIT: usize = 5;

#[derive(Default)]
struct Pending {
    requests: u64,
    not_found: u64,
    admitted_after_rejection: bool,
}

#[derive(Default)]
struct Script {
    requests: u64,
    successes: u64,
    not_found: u64,
    prior_request_counts_incomplete: bool,
    post_successes: u64,
    sources: BTreeMap<SourceKey, String>,
    missing_sources: u64,
    source_cap_hit: bool,
    sizes: BTreeSet<u64>,
    size_omissions: u64,
    missing_sizes: u64,
    excluded_sizes: u64,
    min_bytes: Option<u64>,
    max_bytes: Option<u64>,
    first: Option<DateTime<Utc>>,
    last: Option<DateTime<Utc>>,
    examples: Vec<Example>,
    examples_omitted: u64,
}

pub(super) struct Analysis<'a> {
    pub(super) summary: Summary,
    options: &'a Options,
    extensions: BTreeSet<String>,
    asset_extensions: BTreeSet<&'static str>,
    baseline_dates: BaselineDates,
    baseline_days: BTreeSet<NaiveDate>,
    baseline: BTreeSet<ScriptKey>,
    current_dates: CurrentDates,
    pending: BTreeMap<ScriptKey, Pending>,
    current: BTreeMap<ScriptKey, Script>,
    assets: BTreeMap<String, BTreeSet<SourceKey>>,
    source_pairs: usize,
    size_pairs: usize,
    asset_pairs: usize,
}

fn is_success(status: Option<u16>) -> bool {
    status.is_some_and(|status| (200..300).contains(&status))
}

fn path_without_parameters(event: &WebEvent) -> Option<&str> {
    event
        .uri_path
        .as_deref()
        .map(|path| path.split(';').next().unwrap_or_default())
}

fn extension(path: &str) -> Option<String> {
    path.rsplit('/')
        .next()?
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
}

fn normalize_host(host: &str) -> String {
    // A final numeric component of an unbracketed IPv6 address is not a port.
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) if !name.contains(':') || name.ends_with(']') => (name, Some(port)),
        _ => (host, None),
    };
    let mut normalized = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    if let Some(port) = port.filter(|p| !matches!(*p, "80" | "443")) {
        normalized.push(':');
        normalized.push_str(port);
    }
    normalized
}

fn key(event: &WebEvent, path: &str) -> ScriptKey {
    (
        normalize_host(event.host.as_deref().unwrap_or_default()),
        path.to_lowercase(),
    )
}

fn excluded(path: &str) -> bool {
    path.contains("/!svn/")
}

fn hidden(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .is_some_and(|(stem, _)| stem.starts_with('.') && stem.len() > 1)
}

fn upload_like(path: &str) -> bool {
    let mut segments = path.rsplit('/');
    segments.next();
    segments.any(|segment| {
        matches!(
            segment,
            "upload"
                | "uploads"
                | "files"
                | "images"
                | "img"
                | "tmp"
                | "temp"
                | "cache"
                | ".cache"
                | "log"
                | "logs"
                | "media"
                | "userfiles"
        )
    })
}

impl<'a> Analysis<'a> {
    pub(super) fn new(options: &'a Options) -> Self {
        Self {
            summary: Summary {
                report_kind: "SANITIZED_NEW_SCRIPTS",
                safety_note: SAFETY_NOTE,
                current: CorpusSummary::default(),
                baseline: CorpusSummary::default(),
                records_outside_time_range: 0,
                undated_records_excluded_by_time_range: 0,
                baseline_days: 0,
                min_baseline_days: options.min_baseline_days,
                baseline_note: None,
                baseline_overlaps_current: None,
                baseline_overlap_note: None,
                retained_current_paths: 0,
                retained_baseline_paths: 0,
                paths_with_success: 0,
                reported_paths: 0,
                new_shell_shaped: 0,
                hidden_file_name: 0,
                omissions: Omissions::default(),
            },
            options,
            extensions: options.extensions(),
            asset_extensions: ASSET_EXTENSIONS.split(',').collect(),
            baseline_dates: BaselineDates::default(),
            baseline_days: BTreeSet::new(),
            baseline: BTreeSet::new(),
            current_dates: CurrentDates::default(),
            pending: BTreeMap::new(),
            current: BTreeMap::new(),
            assets: BTreeMap::new(),
            source_pairs: 0,
            size_pairs: 0,
            asset_pairs: 0,
        }
    }

    pub(super) fn observe_baseline(&mut self, event: &WebEvent) {
        self.summary.baseline.parseable_records += 1;
        self.summary.baseline.requests_without_status += u64::from(event.status.is_none());
        if let Some(time) = event.timestamp {
            let day = time.date_naive();
            let dates = &mut self.baseline_dates;
            dates.first_utc_day = Some(dates.first_utc_day.map_or(day, |old| old.min(day)));
            dates.last_utc_day = Some(dates.last_utc_day.map_or(day, |old| old.max(day)));
            if self.baseline_days.len() < self.options.max_baseline_days {
                self.baseline_days.insert(day);
            } else if !self.baseline_days.contains(&day) {
                dates.incomplete = true;
                self.summary.omissions.baseline_records_beyond_day_cap += 1;
            }
        }
        if !is_success(event.status) {
            return;
        }
        let Some(path) = path_without_parameters(event) else {
            return;
        };
        if !extension(path).is_some_and(|ext| self.extensions.contains(&ext)) {
            return;
        }
        let key = key(event, path);
        if excluded(&key.1) {
            return;
        }
        if self.baseline.len() < self.options.max_baseline_paths {
            self.baseline.insert(key);
        } else if !self.baseline.contains(&key) {
            self.summary.omissions.baseline_successes_beyond_path_cap += 1;
        }
    }

    fn observe_asset(&mut self, event: &WebEvent) {
        let Some((source, _)) = source_key(event) else {
            return;
        };
        let host = normalize_host(event.host.as_deref().unwrap_or_default());
        if self.asset_pairs == self.options.max_asset_source_pairs {
            if !self
                .assets
                .get(&host)
                .is_some_and(|sources| sources.contains(&source))
            {
                self.summary
                    .omissions
                    .asset_requests_beyond_host_source_pair_cap += 1;
            }
        } else if self.assets.entry(host).or_default().insert(source) {
            self.asset_pairs += 1;
        }
    }

    pub(super) fn observe_current(&mut self, event: &WebEvent, file: &Path, line: u64) {
        self.summary.current.requests_without_status += u64::from(event.status.is_none());
        if let Some(time) = event.timestamp {
            let day = time.date_naive();
            let dates = &mut self.current_dates;
            dates.first_utc_day = Some(dates.first_utc_day.map_or(day, |old| old.min(day)));
            dates.last_utc_day = Some(dates.last_utc_day.map_or(day, |old| old.max(day)));
        }
        let Some(path) = path_without_parameters(event) else {
            return;
        };
        let Some(ext) = extension(path) else { return };
        if self.asset_extensions.contains(ext.as_str()) {
            self.observe_asset(event);
        }
        if !self.extensions.contains(&ext) {
            return;
        }
        let key = key(event, path);
        if excluded(&key.1) {
            return;
        }
        let success = is_success(event.status);
        let full = self.current.len() >= self.options.max_paths;
        let script = match self.current.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) if !success => {
                let pending_full = self.pending.len() >= self.options.max_pending_paths;
                let counts = match self.pending.entry(entry.into_key()) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(_) if pending_full => {
                        self.summary
                            .omissions
                            .non_success_requests_beyond_pending_cap += 1;
                        return;
                    }
                    Entry::Vacant(entry) => entry.insert(Pending {
                        admitted_after_rejection: self
                            .summary
                            .omissions
                            .non_success_requests_beyond_pending_cap
                            > 0,
                        ..Pending::default()
                    }),
                };
                counts.requests += 1;
                counts.not_found += u64::from(event.status == Some(404));
                return;
            }
            Entry::Vacant(_) if full => {
                self.summary.omissions.successful_requests_beyond_path_cap += 1;
                return;
            }
            Entry::Vacant(entry) => {
                let prior = self.pending.remove(entry.key());
                let omissions = &mut self.summary.omissions;
                let overflow = omissions.non_success_requests_beyond_pending_cap;
                let incomplete = prior
                    .as_ref()
                    .map_or(overflow > 0, |p| p.admitted_after_rejection);
                omissions.paths_with_incomplete_prior_request_counts += usize::from(incomplete);
                let counts = prior.unwrap_or_default();
                entry.insert(Script {
                    requests: counts.requests,
                    not_found: counts.not_found,
                    prior_request_counts_incomplete: incomplete,
                    ..Script::default()
                })
            }
        };
        script.requests += 1;
        script.not_found += u64::from(event.status == Some(404));
        if !success {
            return;
        }
        script.successes += 1;
        script.post_successes += u64::from(
            event
                .method
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("POST")),
        );
        if let Some(time) = event.timestamp {
            script.first = Some(script.first.map_or(time, |old| old.min(time)));
            script.last = Some(script.last.map_or(time, |old| old.max(time)));
        }
        if event.status == Some(206)
            || event
                .method
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("HEAD"))
        {
            script.excluded_sizes += 1;
        } else if let Some(bytes) = event.response_bytes {
            script.min_bytes = Some(script.min_bytes.map_or(bytes, |old| old.min(bytes)));
            script.max_bytes = Some(script.max_bytes.map_or(bytes, |old| old.max(bytes)));
            if self.size_pairs == self.options.max_path_size_pairs {
                if !script.sizes.contains(&bytes) {
                    script.size_omissions += 1;
                    self.summary
                        .omissions
                        .successful_requests_beyond_path_size_pair_cap += 1;
                }
            } else if script.sizes.insert(bytes) {
                self.size_pairs += 1;
            }
        } else {
            script.missing_sizes += 1;
        }
        if script.examples.len() < EXAMPLE_LIMIT {
            script.examples.push(Example {
                input_file: file.display().to_string(),
                line_number: line,
                timestamp: event.timestamp,
                method: event.method.clone(),
                status: event.status,
                response_bytes: event.response_bytes,
            });
        } else {
            script.examples_omitted += 1;
        }
        match source_key(event) {
            Some((source, raw)) => {
                if let Some(stored) = script.sources.get_mut(&source) {
                    if raw < stored {
                        stored.clone_from(raw);
                    }
                } else if self.source_pairs < self.options.max_path_source_pairs {
                    script.sources.insert(source, raw.clone());
                    self.source_pairs += 1;
                } else {
                    script.source_cap_hit = true;
                    self.summary
                        .omissions
                        .successful_requests_beyond_path_source_pair_cap += 1;
                }
            }
            None => script.missing_sources += 1,
        }
    }

    pub(super) fn finish(mut self) -> Report {
        self.baseline_dates.distinct_utc_days = self.baseline_days.len();
        self.summary.baseline_days = self.baseline_days.len();
        let enough_days = self.summary.baseline_days >= self.options.min_baseline_days;
        self.summary.baseline_note = (!enough_days).then_some(SHORT_BASELINE_NOTE);
        self.summary.baseline_overlaps_current = self
            .baseline_dates
            .last_utc_day
            .zip(self.current_dates.first_utc_day)
            .map(|(last, first)| last >= first);
        self.summary.baseline_overlap_note =
            (self.summary.baseline_overlaps_current == Some(true)).then_some(BASELINE_OVERLAP_NOTE);
        self.summary.retained_current_paths = self.current.len();
        self.summary.paths_with_success = self.current.len();
        self.summary.retained_baseline_paths = self.baseline.len();
        let baseline_overflow = self.summary.omissions.baseline_successes_beyond_path_cap > 0;
        let asset_overflow = self
            .summary
            .omissions
            .asset_requests_beyond_host_source_pair_cap
            > 0;
        let mut paths = Vec::new();
        for (key, script) in self.current {
            let in_baseline = if self.baseline.contains(&key) {
                Some(true)
            } else {
                (!baseline_overflow).then_some(false)
            };
            let (host, path) = key;
            let source_count = script.sources.len();
            let sources_incomplete = script.source_cap_hit || script.missing_sources > 0;
            let asset_count = script
                .sources
                .keys()
                .filter(|source| {
                    self.assets
                        .get(&host)
                        .is_some_and(|sources| sources.contains(*source))
                })
                .count();
            // A retained asset match is certain. A missing match after the
            // global cap may have been rejected, leaving the ratio unknown.
            let asset_count = (!sources_incomplete
                && (!asset_overflow || asset_count == source_count))
                .then_some(asset_count);
            let omissions = &mut self.summary.omissions;
            omissions.paths_with_incomplete_source_tracking += usize::from(sources_incomplete);
            omissions.paths_with_unknown_asset_counts += usize::from(asset_count.is_none());
            omissions.paths_with_unknown_baseline += usize::from(in_baseline.is_none());
            let small_response = script
                .min_bytes
                .is_some_and(|bytes| bytes <= self.options.max_smallest_bytes);
            let hidden_file_name = hidden(&path);
            let hidden_reason = hidden_file_name && small_response;
            let upload_like_folder = upload_like(&path);
            let new_shape = enough_days
                && in_baseline == Some(false)
                && script.successes >= self.options.min_successes
                && script.sizes.len() >= self.options.min_sizes
                && small_response
                && source_count > 0
                && asset_count.is_some_and(|count| count <= source_count / 2);
            if !new_shape && !hidden_reason {
                continue;
            }
            let mut reasons = Vec::new();
            if new_shape {
                reasons.push("new_shell_shaped");
            }
            if hidden_reason {
                reasons.push("hidden_file_name");
            }
            if upload_like_folder {
                reasons.push("upload_like_folder");
            }
            self.summary.new_shell_shaped += usize::from(new_shape);
            self.summary.hidden_file_name += usize::from(hidden_reason);
            let sources_omitted = source_count.saturating_sub(self.options.max_sources_per_path);
            omissions.source_details_omitted += sources_omitted;
            omissions.examples_omitted += script.examples_omitted;
            paths.push(ScriptRow {
                host,
                path,
                requests: script.requests,
                successes: script.successes,
                not_found: script.not_found,
                prior_request_counts_incomplete: script.prior_request_counts_incomplete,
                post_successes: script.post_successes,
                successful_sources: source_count,
                successful_sources_with_assets: asset_count,
                successful_requests_without_source: script.missing_sources,
                source_tracking_incomplete: sources_incomplete,
                distinct_success_sizes: script.sizes.len(),
                successful_responses_beyond_size_cap: script.size_omissions,
                successful_responses_without_bytes: script.missing_sizes,
                successful_responses_excluded_from_sizes: script.excluded_sizes,
                smallest_success_bytes: script.min_bytes,
                largest_success_bytes: script.max_bytes,
                first_success: script.first,
                last_success: script.last,
                in_baseline,
                hidden_file_name,
                upload_like_folder,
                reasons,
                sources: script
                    .sources
                    .into_iter()
                    .take(self.options.max_sources_per_path)
                    .map(|(key, source)| Source {
                        source,
                        source_kind: key.kind(),
                        identity: key.identity(),
                    })
                    .collect(),
                sources_omitted,
                examples: script.examples,
                examples_omitted: script.examples_omitted,
            });
        }
        paths.sort_by(|a, b| {
            b.hidden_file_name
                .cmp(&a.hidden_file_name)
                .then(b.upload_like_folder.cmp(&a.upload_like_folder))
                .then(b.distinct_success_sizes.cmp(&a.distinct_success_sizes))
                .then(a.host.cmp(&b.host))
                .then(a.path.cmp(&b.path))
        });
        self.summary.reported_paths = paths.len();
        Report {
            summary: self.summary,
            baseline_dates: self.baseline_dates,
            current_dates: self.current_dates,
            paths,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_host;

    #[test]
    fn normalizes_host_spelling_without_dropping_nondefault_ports_or_ipv6_components() {
        for (host, expected) in [
            ("", ""),
            ("Example.TEST", "example.test"),
            ("example.test.", "example.test"),
            ("example.test..", "example.test."),
            ("Example.TEST.:80", "example.test"),
            ("Example.TEST:443", "example.test"),
            ("Example.TEST.:8080", "example.test:8080"),
            ("[2001:DB8::1]:443", "[2001:db8::1]"),
            ("[2001:db8::1]:8080", "[2001:db8::1]:8080"),
            ("2001:db8::80", "2001:db8::80"),
        ] {
            assert_eq!(normalize_host(host), expected, "{host}");
        }
    }
}
