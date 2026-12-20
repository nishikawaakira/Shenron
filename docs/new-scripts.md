# New script response observations

`shenron new-scripts` and `shenron production new-scripts` compare local web
logs across two periods. Use the report to decide what to review first. A
report row does not establish compromise or reveal response contents. New
releases, administrative pages, APIs, monitoring, and batch jobs can produce
the same observations.

A request pattern alone may provide a different view depending on what the
server logs. This comparison uses observed paths and response metadata.

| Request carries a value in | What access logs may expose |
| --- | --- |
| Query string | The target may include the query. New-scripts uses only the path. |
| POST body | Ordinary access logs generally omit the body. New-scripts does not inspect it. |
| Header or cookie | The relevant header may be absent. New-scripts does not inspect its contents for classification. Configured trusted-proxy verification may use client forwarding metadata. |

```sh
shenron new-scripts --input ./logs/current --baseline-input ./logs/previous --format nginx --output ./private-new-scripts
shenron production new-scripts --input ./today.log --baseline-input ./day1.log --baseline-input ./day2.log --format nginx --show-paths --show-source-ips
```

Use `--input` for the current file or directory. Supply at least one
`--baseline-input`. The inclusive RFC 3339 UTC bounds `--from` and `--to`
apply only to the current input. Format selection, discovery, gzip reading,
physical line references, and stored-byte SHA-256 fingerprints follow the
shared log reader. Each discovered file has one full parsing pass. Repeated
paths and filesystem aliases that resolve to the same path are counted once
per period. A file selected for both periods contributes to both from that
pass. Auto format detection may sample inputs before the full pass, as with
other commands. The command operates offline.

## What is counted

The key is the normalized virtual host and the lowercased URI path. Both
periods and the asset lookup use the same host normalization. ASCII letters
are lowercased, one trailing dot is removed from the host name, and ports
`:80` and `:443` are stripped, including on bracketed IPv6 addresses. Other
ports remain distinct when the input parser preserves them. A missing host
is the empty string.

The path excludes the query and anything from its first literal semicolon
onward, including path parameters such as `;jsessionid=…`. Identifier segments
remain literal. Only the final segment's extension is matched, ignoring case.
With the default extensions, PATH_INFO forms such as `/x.php/extra` and
trailing-dot forms such as `/x.php.` do not match. The input parsers preserve
percent escapes in `WebEvent.uri_path`, and new-scripts does no percent
decoding. Thus `/x.ph%70` does not match `php`. Script paths containing
`/!svn/` are excluded in both periods.

Only current paths with an observed 2xx response can be reported. Each row
counts retained requests for the key, the number of 2xx and 404 responses, and
the number of 2xx responses to POST (case-insensitive). Observations without
a status cannot produce a 2xx or 404. All 2xx responses count toward successes,
sources, examples, first and last dated success, and baseline membership.
An HTTP 2xx describes a status code, regardless of what the application did.

HEAD responses (case-insensitive method) and 206 Partial Content responses
are excluded from size statistics. Each such 2xx counts once in
`successful_responses_excluded_from_sizes`, even when its size is missing.
Among the remaining 2xx responses, known sizes determine the minimum, maximum,
and distinct size count. Missing sizes count in `successful_responses_without_bytes`.
Both conditions need at least one eligible known size. A profile without
response byte counts, such as AWS WAF, can describe baseline coverage but
cannot produce a qualifying row on its own.

Successful source identities use the same normalization as probe-sources.
Mapped IPv4 and equivalent IP spellings are counted together. With
`--trusted-proxy`, verified client identities are kept separate from observed
peer identities. A hostname peer is counted without DNS resolution. The asset
count is the number of successful sources that also requested at least one
static asset on the same normalized host during the current window, regardless
of asset status or request order.

The baseline collects successful script keys and UTC date coverage. Dates
are counted across all dated parseable baseline records, regardless of
status or path. A script with a baseline 2xx does not qualify as newly
observed. An older script may still qualify under the hidden file name
condition. Missing baseline logs may make an old path appear new.

## Report conditions

A row meets at least one of these conditions:

- **New response pattern** (`new_shell_shaped` in the output). The same host
  and path have no 2xx in the baseline. The number of 2xx responses and
  distinct known sizes meet their minimums, the smallest known size is at
  most the configured maximum, and at most half of the known successful
  sources also requested a static asset on the same host. The test requires
  a usable source count and known asset membership.
- **Hidden file name** (`hidden_file_name`). The final segment starts with a
  dot and has a name before its final extension. For example, `/.cache.php`
  qualifies and `/.aspx` does not. The smallest known 2xx response must meet
  the same byte limit. This condition applies regardless of baseline
  membership or the number of responses.

A reported row also carries `upload_like_folder` when a directory segment
is `upload`, `uploads`, `files`, `images`, `img`, `tmp`, `temp`,
`cache`, `.cache`, `log`, `logs`, `media`, or `userfiles`. That hint
affects ordering and cannot qualify a row by itself. Rows sort by hidden
file name first, then upload-like folder, most distinct known sizes, and
finally host and path in lexical order.

When the baseline has too few recorded UTC days, only the hidden file name
condition runs. Text, private JSON, and sanitized JSON show the same note.
Only private JSON and the manifest record the first and last UTC days in
`baseline_dates` and `current_dates`. The current dates cover all dated,
parseable records within the selected range, including non-script requests.

If the last baseline UTC day is on or after the first current UTC day,
`baseline_overlaps_current` is true. Text and both reports show a fixed
warning (`baseline_overlap_note`) because scripts first seen during the
overlap may already appear in the baseline. This does not change which rows
qualify. The flag is false for an earlier baseline and null if either period
lacks dated records.

## Defaults and tracking limits

| Option or fixed setting | Default |
| --- | --- |
| `--script-extension` | `php,php3,php4,php5,php7,php8,phtml,pht,phar,jsp,jspx,jspf,asp,aspx,ashx,asmx,cfm,cfml,cfc,cgi,pl` |
| Static extensions | `css,js,mjs,map,png,jpg,jpeg,gif,svg,webp,ico,bmp,woff,woff2,ttf,otf,eot` |
| `--min-successes` | 3 |
| `--min-sizes` | 3 |
| `--max-smallest-bytes` | 1024 |
| `--min-baseline-days` | 3 |
| `--max-rows-per-host` | 5 displayed rows |
| `--max-sources-per-path` | 20 private source details |
| Examples | First 5 qualifying 2xx records per row, in file and physical-line order |
| `--max-paths` | 1,000,000 current host/path keys with at least one 2xx |
| `--max-pending-paths` | 1,000,000 current host/path keys awaiting their first 2xx |
| `--max-baseline-paths` | 1,000,000 successful baseline host/path keys |
| `--max-path-source-pairs` | 2,000,000 successful current host/path/source keys |
| `--max-asset-source-pairs` | 2,000,000 current host/asset requester keys |
| `--max-path-size-pairs` | 2,000,000 current host/path/size keys |
| `--max-baseline-days` | 36,600 distinct retained UTC dates |

Use `--script-extension` with a comma-separated list to replace the default
script extensions. An empty list value selects no script extensions. Limits
are finite and positive. Keys enter tracking in deterministic resolved-file and
physical-line order. The report counts rejected observations, including
repeated observations of rejected keys. Already retained keys remain tracked.

Before the first 2xx, a separate pending table tracks only request and 404
counts. On admission to the successful table, the key carries over those
counts and frees its pending slot. Both `retained_current_paths` and
`paths_with_success` count retained keys with a 2xx. The summary discloses
three counts under `omissions`:

- `successful_requests_beyond_path_cap` counts 2xx responses for new keys
  that could not enter the successful table.
- `non_success_requests_beyond_pending_cap` counts requests without a 2xx
  that could not enter the pending table.
- `paths_with_incomplete_prior_request_counts` counts successful keys whose
  pending entry was created after the first pending rejection, or that entered
  the successful table after that rejection without a pending entry. These
  rows have `prior_request_counts_incomplete: true`. Their request and 404
  counts are lower bounds. This conservative flag applies even if another
  key caused the rejection because rejected keys are not tracked individually.

If the baseline path limit rejects any observation, absent keys have unknown
baseline membership (`in_baseline: null`) and cannot qualify as new. A
retained positive baseline match stays known. If successful source keys were
omitted or a 2xx had no usable source, the source count is a lower bound and
the asset count is unknown. If the asset cap rejected any request, a missing
asset match may also be unknown. Rows with these unknowns can qualify under
the hidden file name condition. The summary discloses affected row and
observation counts under `omissions`. The retained distinct size count is a
lower bound when its cap rejects observations. The minimum and maximum still
use every eligible known byte count for the retained path. Dates remain a
lower bound after the date cap rejects a record. The first and last dates
still include all dated baseline records.

## Output

With `--output`, use a run directory separate from both input periods:

- **Private `new-scripts.json`** includes every reported row, capped source
  details, and examples with file, physical line, timestamp, method,
  status, and bytes. Examples contain neither the target nor its query.
- **Sanitized `sanitized-new-scripts.json`** contains aggregate counts and
  fixed notes. Host, path, source, and file names stay private.
- **Private `run-manifest.json`** records both input groups, stored-byte
  fingerprints, resolved profiles, settings, effective extensions, and
  date coverage for both periods.

Default stdout contains aggregate counts and fixed notes. Use
`--show-paths` for hosts and paths and `--show-source-ips` for source details.
Both text and `--output-format json` apply the per-host display limit and
disclose additional rows. With `--show-paths`, text flags incomplete prior
counts and omitted examples, and JSON includes retained examples. With
`--show-source-ips`, text also shows how many source details were omitted.
The private JSON keeps all reported rows.
