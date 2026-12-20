use std::{collections::BTreeMap, io::Write};

use anyhow::Result;
use serde_json::{json, Value};

use crate::production::terminal_safe;

use super::{Report, ScriptRow, SAFETY_NOTE};

#[derive(Default)]
struct HostDisplay {
    number: usize,
    shown: usize,
    omitted: usize,
}

struct Selection<'a> {
    rows: Vec<(&'a ScriptRow, usize)>,
    hosts: BTreeMap<&'a str, HostDisplay>,
}

fn select(report: &Report, enabled: bool, limit: usize) -> Selection<'_> {
    let mut rows = Vec::new();
    let mut hosts = BTreeMap::<&str, HostDisplay>::new();
    if enabled {
        for row in &report.paths {
            let next = hosts.len() + 1;
            let host = hosts.entry(&row.host).or_insert_with(|| HostDisplay {
                number: next,
                ..HostDisplay::default()
            });
            if host.shown < limit {
                host.shown += 1;
                rows.push((row, host.number));
            } else {
                host.omitted += 1;
            }
        }
    }
    Selection { rows, hosts }
}

pub fn display(report: &Report, show_paths: bool, show_sources: bool, limit: usize) -> Value {
    let selected = select(report, show_paths || show_sources, limit);
    let mut view = json!({
        "summary": report.summary,
        "paths_not_displayed": report.paths.len() - selected.rows.len(),
    });
    if show_paths || show_sources {
        let rows: Vec<_> = selected
            .rows
            .into_iter()
            .map(|(row, number)| {
                let mut row = serde_json::to_value(row).expect("script row serializes");
                let fields = row.as_object_mut().expect("script row is an object");
                fields.insert("host_group".to_owned(), json!(number));
                if !show_paths {
                    for key in ["host", "path", "examples"] {
                        fields.remove(key);
                    }
                }
                if !show_sources {
                    fields.remove("sources");
                }
                row
            })
            .collect();
        let omitted: Vec<_> = selected
            .hosts
            .into_iter()
            .filter(|(_, host)| host.omitted > 0)
            .map(|(name, host)| {
                let mut value = json!({"host_group": host.number, "rows_omitted": host.omitted});
                if show_paths {
                    value["host"] = json!(name);
                }
                value
            })
            .collect();
        view["paths"] = json!(rows);
        view["rows_omitted_by_host"] = json!(omitted);
    }
    view
}

pub fn write_text(
    mut writer: impl Write,
    report: &Report,
    show_paths: bool,
    show_sources: bool,
    limit: usize,
) -> Result<()> {
    let summary = &report.summary;
    writeln!(writer, "New-scripts observations\n{SAFETY_NOTE}")?;
    for (name, corpus) in [
        ("Current", &summary.current),
        ("Baseline", &summary.baseline),
    ] {
        writeln!(writer, "{name} files analyzed: {}\n{name} parseable records: {}\n{name} parse errors: {}\n{name} requests without status: {}", corpus.files_analyzed, corpus.parseable_records, corpus.parse_errors, corpus.requests_without_status)?;
        if let Some(disclosure) = corpus.input_discovery.disclosure() {
            writeln!(writer, "{name} input discovery\n{disclosure}")?;
        }
    }
    writeln!(
        writer,
        "Current records outside time range: {} (undated: {})",
        summary.records_outside_time_range, summary.undated_records_excluded_by_time_range
    )?;
    writeln!(
        writer,
        "Baseline UTC days retained: {} (minimum: {})",
        summary.baseline_days, summary.min_baseline_days
    )?;
    if let Some(note) = summary.baseline_note {
        writeln!(writer, "{note}")?;
    }
    if let Some(note) = summary.baseline_overlap_note {
        writeln!(writer, "{note}")?;
    }
    writeln!(
        writer,
        "Reported paths: {} (new response pattern: {}, hidden file name: {})",
        summary.reported_paths, summary.new_shell_shaped, summary.hidden_file_name
    )?;
    writeln!(
        writer,
        "Tracking and detail omissions: {}",
        serde_json::to_string(&summary.omissions)?
    )?;

    let selected = select(report, show_paths || show_sources, limit);
    for (row, number) in &selected.rows {
        writeln!(
            writer,
            "  Host group {number}: {} requests, {} successful responses, {} distinct known sizes [{}]",
            row.requests, row.successes, row.distinct_success_sizes, row.reasons.join(", ")
        )?;
        if show_paths {
            let host = if row.host.is_empty() {
                "(unavailable)"
            } else {
                &row.host
            };
            writeln!(
                writer,
                "    Host: {}  Path: {}",
                terminal_safe(host),
                terminal_safe(&row.path)
            )?;
            if row.examples_omitted > 0 {
                writeln!(writer, "    Examples omitted: {}", row.examples_omitted)?;
            }
            if row.prior_request_counts_incomplete {
                writeln!(writer, "    Prior request counts incomplete: true")?;
            }
        }
        if show_sources {
            for source in &row.sources {
                writeln!(
                    writer,
                    "    Source [{}; {}]: {}",
                    source.identity,
                    source.source_kind,
                    terminal_safe(&source.source)
                )?;
            }
            if row.sources_omitted > 0 {
                writeln!(writer, "    ({} more sources)", row.sources_omitted)?;
            }
        }
    }
    for host in selected.hosts.values().filter(|host| host.omitted > 0) {
        writeln!(
            writer,
            "  Host group {}: {} more rows",
            host.number, host.omitted
        )?;
    }
    writeln!(
        writer,
        "Path groups not displayed: {}",
        report.paths.len() - selected.rows.len()
    )?;
    Ok(())
}
