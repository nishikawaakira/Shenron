# Changelog

Notable, operator-facing changes. Dates are UTC. Analysis stays offline by
default and COUNT-only; see the README for the full invariants.

## [Unreleased]

### Added

- Offline `new-scripts` compares script 2xx responses across normalized hosts and highlights small, variable responses and hidden file names for human review. It reserves `--max-paths` for keys with a 2xx, tracks earlier requests separately under `--max-pending-paths`, and excludes HEAD and 206 responses from size statistics. It warns about overlapping periods and discloses omissions and uncertain counts. Paths, sources, and examples stay private by default.

## [0.5.0] - 2026-11-25

### Changed

- An explicit `--rules` path now exits with an error if it is missing or contains no `.yml` or `.yaml` rule files. Omitting the flag still uses the prepared default where applicable. With `hunt --no-sigma`, a note indicates that the explicit `--rules` path is skipped without checking or reading it.

- JSON artifact writes now use a shared buffered writer with explicit flush error reporting, preserving the existing serialized bytes. New-only outputs use `create_new` to avoid overwriting files created after preflight checks; processed-index writes are also buffered. Failed new-only writes remove incomplete files so they can be retried.

- Prefix path counts now intern names once and use integer IDs per prefix; the global pair default is 10,000,000 with an independent bounded `--max-source-prefix-paths` table. Private retained-count diagnostics and actionable omission text expose the current limits and affected prefixes; existing fixed-cap measurements and sanitized artifacts are unchanged.

- Prefix path detail now retains `uri_paths_requested_once` at exact capacity when neither path cap has rejected any requests for that prefix.

### Fixed

- Response-size recognition decodes query/form plus signs as spaces only before the first percent-decoding pass, preserves sent byte counts, summarizes repeated negative candidates without asserting NULL, and discloses truncated bodies and error-log lines. Only response-sizes removes collection prefixes for any `.log` filename, taking hosts only from `<host>_access` filenames and classifying error-log lines by content; other commands and auto detection are unchanged.

- Corpus discovery now includes extensionless and numeric-rotation logs, detects gzip by stored bytes, and discloses skipped files by count/reason with paths confined to private provenance. Hidden descendant directories are pruned and counted once each, while explicitly selected input directories are traversed. Context now excludes hidden and unsupported-extension files using the same rules; previously omitted logs can increase analyzed counts.

- Published bot ranges, frozen address sets and context selectors now match equivalent mapped IPv4 addresses without rewriting raw displays or frozen snapshots; candidate replay counts can increase for mapped peers.
- Observation-store prefix/ASN lookup and source/client first-seen comparisons now canonicalize peer addresses; first-seen lists retain one raw representative and triage marks equivalent keys. Old observation-store keys are not migrated, so mapped-peer recurrence histories can restart.

- Triage ASN, EXPLAIN and private triage-view ASN/reputation lookups now canonicalize mapped IPv4; ASN/JA4 distinct counts consolidate address spellings without merging identity populations or rewriting connection-IP keys, which can reduce spread and its behavior-score contribution.
- Source-IP focuses now match mapped IPv4 and alternative IP spellings; focus ASN groups resolve canonical addresses and deduplicate resolved/unresolved peers without rewriting raw source rows or selector displays.
- Focus prefix groups now treat IPv4-mapped IPv6 peers as IPv4 and count alternative spellings of the same address once, without rewriting private per-source rows.
- Nuclei conversion now shares the generic-path heuristic with explain, preserving traversal-shaped paths and generic paths with query/header conditions; rerun `shenron nuclei update` to regenerate the frozen report.
- Corrected the context retained-span addition: aggregate UTC bounds now appear in default counts-only stdout when records are retained, without requiring `--show-request`.
- Concatenated gzip input is now fully decoded. Previously a `.gz` file holding
  more than one gzip member (for example rotated logs appended together) had only
  its first member parsed while later members were silently dropped, even though
  the corpus fingerprint still covered every byte. All members are now read
  across `hunt`, `concentration`, and `context`, and a truncated later member is
  an error rather than a silent stop.

### Added

- `request-anomalies` adds always-emitted `iis-unicode-ascii` and `overlong-traversal` counts without changing existing feature definitions or counts. The latter requires adjacent dot + dot + separator byte spellings after at most two percent-decoding passes, including the explicit `C0 2E` legacy exception; neither feature substitutes characters or infers intent. Documentation distinguishes broad matches in ordinary EUC-JP, Shift_JIS and `%uXXXX` text from these narrower spelling observations.

- Offline `stack` counts 15 selectable fields with exact bounded value/source tracking, frequency histograms, deterministic rare/top lists and profile-aware unavailable/missing disclosures. Query keys and arbitrary header names count once per request without retaining their values. Complete field values stay private, stdout truncation is explicit, and sanitized/default output contains no values, including methods/statuses. Verified clients are counted separately from canonical peers; rarity is an observation, not a determination of maliciousness, attack or automation.

- Offline `rare-success` counts paths with few successful-status sources in one shared, fingerprinted pass, reusing identifier-access templates and the existing probe-sources classifier. Method filters apply only to candidates; probe classification and earliest-4xx tracking use all in-window dated methods, disclosed by `probe_classified_requests`. Sanitized/default method counts use a fixed allowlist plus `(other)`, while private path methods retain raw tokens. Review ordering prioritizes temporal flags, fewer sources, newer first observations and path ties. Dated temporal flags describe order, not causation; finite path/source tracking discloses omissions and never treats incomplete source counts as proven rarity. Private evidence and provenance are separate from counts-only sanitized/default output; paths and sources have independent display opt-ins.

- Offline `request-anomalies` measures request encodings and request-line forms with two byte-decoding passes, bounded private evidence and aggregate-only sanitized/default output. Command-local Combined recovery discloses rescued rows separately without changing existing parsers or hunt results; 2xx and string shapes never establish exploitation or compromise. Its sanitized feature schema always includes `path-parameter-traversal` for `..;` segments (including encoded forms), independently of existing traversal counts. ALB request placeholders receive `non-http-request-line` without being counted as rescued records.

- Offline ALB and legacy CloudFront inputs now share parsing, gzip fingerprints and source references across analysis commands, with conservative auto detection and capability-aware coverage/scoring. CloudFront column headers override the documented fallback order, UA/Referer decode once, Cookies are redacted before raw retention, and private corpus provenance discloses fallback use and fixed parse-error reasons. Missing attributes and ALB request duration remain unavailable.

- `ioc` retrospectively matches private operator-provided TSV and a narrow STIX 2.1 equality/OR subset against local logs, with indexed IP/CIDR lookup, separate observed-peer/verified-client counts, preserved validity windows and bounded file/line evidence. Unsupported patterns, revoked or malformed-revoked indicators, duplicates, missing fields and cap omissions are disclosed; an initial UTF-8 BOM is accepted and recorded only in private file provenance. Host matching normalizes numeric ports and trailing dots; URL matching removes only scheme-default ports and requires recorded ports for non-default values. Explicit non-default event ports match only that port-specific URL authority, never a portless/default-port URL. Indicator values and labels stay out of sanitized counts. Analysis is offline and matches do not determine compromise, attack, attribution or shared control.

- Explicit `nginx-postdata` input preserves escaped request bodies, content type and request duration, with optional host prefixes and unchanged auto detection. Offline `response-sizes` (also `production response-sizes`) compares request-adjusted sizes only within matching request shapes and reports character positions separately, with bounded observations, counts-only sanitized output and private evidence/provenance; neither mode determines content or disclosure.

- `identifier-access` adds offline, bounded per-identity identifier measurements, including extension-preserving numeric/UUID path templates, query IDs, distinct-ID-weighted response sizes, sequential/prefix/time-like observations and prior-write references. Write references use exact POST/PUT/PATCH/DELETE tokens and exclude the same entry; 1xx/3xx-only IDs and unproven minimum counts are disclosed separately. Repeatable case-sensitive `--method` filters entries without losing write history, with excluded request counts and private manifest configuration. Text output uses a gated fixed-width table; `distinct_ids_at_least` is null unless ID observations were omitted. Private evidence and corpus provenance are separated from aggregate-only sanitized output; missing and capped evidence is disclosed without authorization or disclosure judgments. Failed artifact batches remove their completed outputs for retry.

- `probe-sources` provides bounded, offline per-source request-shape measurements and transparent `probe-shaped` review conditions, with readable text output, separate hostname-peer aggregation without DNS, an expanded MIT-attributed public-vocabulary catalog, missing/capped-observation disclosures, private provenance and aggregate-only default output. Plain canonical IP lists separate observed peers from validated clients; conditions and safety notes remain in the private report and manifest. Labels do not establish intent or recommend blocking; existing hunt findings and scores are unchanged.

- Opt-in source-prefix detail counts distinct and once-requested URI paths with separate per-prefix/global pair caps, private omission disclosures and effective limits in the private run manifest; default artifacts and sanitized artifacts (even with opt-in) stay unchanged and no traffic classification is inferred.
- Opt-in source-prefix volumes can include local ASN memberships, per-ASN counts and unresolved counts using an explicit or existing default dataset; the private run manifest records the used ASN dataset and its provenance for prefix/focus enrichment, with no network lookup, operator classification or sanitized ASN detail added.
- Opt-in concentration/daily `--source-prefix-bits` and `--source-prefix-bits-v6` add private prefix volumes, per-source maxima and response-byte totals with missing/capped-observation disclosures; defaults and sanitized artifacts are unchanged.
- Bundled Sigma rules now include AI developer tooling configuration requests and expanded secret/configuration paths; public Firebase initialization, AI-crawler convention files and standalone `/mcp` remain excluded. Matches do not establish an attack, compromise or a vulnerable product.
- `context` records now include capability-gated host, user agent, country,
  JA3/JA4, WAF action and labels, and (behind `--show-query`) Referer, with the
  telemetry profile's `field_availability` reported so an absent field is
  distinguishable from an unsupported one. Time bounds are optional, and the
  retained-record span is disclosed as a lower bound when the cap is reached.

## [0.4.0] - 2026-09-13

All additions are private-only with sanitized output kept to aggregate counts,
deterministic, non-asserting, and COUNT-only where they touch candidates. New
serialized fields are additive, so older artifacts and default runs are
unchanged.

### Changed

- **`hunt` now writes `private-findings.jsonl.gz` (gzip) by default** instead of
  `private-findings.jsonl`. Compression is lossless and deterministic (fixed
  level, gzip mtime 0), and Shenron's own readers (`explain`, `compare`,
  `export`, the HTML report, the observation store) read both the compressed
  and plaintext forms automatically. **Migration:** external tooling that
  hard-codes the plaintext filename should either pass `--uncompressed-findings`
  to keep the old `.jsonl` output, or `gunzip` the file first. A run whose output
  directory already holds the opposite-extension findings file is refused rather
  than silently mixed.
- Human-readable hunt, `explain`, and HTML timeline timestamps are explicitly
  labelled UTC; stored RFC 3339 values are unchanged and rendering ignores the
  host timezone.

### Added

- `context`: a private, read-only, peer/time-window timeline of all accesses
  including non-matching ones (method, path, status, response bytes), with the
  query gated behind `--show-request` / `--show-query`. Findings can carry an
  opt-in private file-and-line source reference bound to the run's corpus
  SHA-256. Rows are bounded and omissions disclosed.
- `compare --compare-conditions`: surfaces measurement-condition deltas (window
  length, UTC weekday/hour, recorded-status share, parse-error rate, tracking
  caps and overflow, processed-index skips, template/rule settings) beside the
  metric deltas without auto-refusing or classifying runs; private and config
  values are compared as SHA-256 signatures. Explicit same-cohort reference-run
  median/range is also available.
- Analyst dispositions gain an explicit corpus scope so opinions never cross
  corpora, plus review run/revision, an advisory (never auto-suppressing)
  re-review deadline, rationale, and evidence references.
- Candidate evaluation across two or more explicit frozen corpora with
  operator-declared roles/labels (never inferred), showing a private per-path and
  per-time expansion breakdown. It stays COUNT-only, grants no replay or export,
  and reuses the existing matcher and concentration aggregation.
- Response-outcome health in `concentration`/`hunt`: 2xx/3xx/4xx (with nginx 499
  separated)/5xx shares and counts, per-window minimum-success and maximum-
  server-error extrema with earliest-tie bucket timestamps, and a configurable
  success-share comparison count. Buckets with no recorded status are excluded
  and disclosed rather than read as zero success.
- Exact per-entity HTTP status-code counts (bounded, overflow disclosed) beside
  the status-class tallies.
- Per-source first-segment diversity for 404 and 4xx client errors, with distinct
  all-source and error-bearing-source medians and disclosed caps.
- Configurable concentration tracking limits (`--max-paths`, `--max-source-ips`,
  `--max-source-path-pairs`, `--max-source-segments`) for `hunt`, `concentration`,
  and `daily`; positive counts only, recorded in the private run manifest when
  overridden.
- `daily`: a lightweight aggregate-only volume summary, and opt-in daily metric
  comparison points on `compare` (descriptive delta/ratio thresholds, never
  alerts or classifications).
- Corpus fingerprints (path, byte length, SHA-256) in the private run manifests
  of both `hunt` and `concentration`; optional private analyst corpus labels.
- Bounded, capability-aware WAF observation aggregates in `concentration`/`hunt`:
  sanitized output carries a fixed action vocabulary and value cardinalities
  only; raw JA3/JA4, WAF labels, and country values stay in private artifacts.
  Profiles without a WAF outcome report the summary as unavailable rather than
  fabricating zeros.
- Opt-in frozen source-address candidate conditions (`--source-address-set`,
  with `--source-ip-set-v4/v6-arn`). Candidates remain COUNT-only and export as
  an AWS WAF `IPSetReferenceStatement` by ARN — no inline addresses leave the
  private candidate artifact. The address snapshot is fingerprinted and a drifted
  snapshot cannot replay or export. A source-address match is operator-selected
  context, never identity, ownership, attack, or abuse.
