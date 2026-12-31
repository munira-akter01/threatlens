# ThreatLens

**Cut through raw IOC dumps before escalating an alert.**

During alert triage, analysts routinely receive messy TXT lists and CSV exports
mixing defanged URLs (`hxxps://`), duplicated IPs, RFC documentation addresses,
malformed strings, and raw hashes. Dumping those straight into a ticket wastes
time and blurs the line between *"this looks syntactically valid"* and *"we have
evidence this is malicious."*

ThreatLens cleans, validates, deduplicates, correlates, and scores indicators
locally on the Python 3.11+ standard library, keeping **syntax validation**,
**contextual triage priority**, and **evidence-backed verdicts** explicitly
separate.

---

## What It Does

- **Validates & classifies** IPv4/IPv6 (with RFC scope tags), domains, URLs
  (with defang/refang support, non-standard port & punycode checks), and
  MD5/SHA1/SHA256 hex digests.
- **Merges duplicates with provenance** across TXT and CSV inputs, retaining
  every source file, line number, tag, and analyst note.
- **Links related indicators**: URL -> standalone host/IP, shared URL hostname,
  shared apparent parent domain, and multi-source recurrence.
- **Scores context transparently**: itemized signal codes (`IP_LITERAL_URL`,
  `PUNYCODE_LABEL`, `CROSS_SOURCE_RECURRENCE`, etc.) explain every point.
- **Supports optional enrichment**: pluggable `VirusTotal` v3 and `AbuseIPDB`
  v2 providers disabled unless `--enrich` and env vars are explicitly set.
- **Outputs**: structured JSON/text logs plus JSON and flat CSV reports.

## Validation vs. Verdict

| Field | Question Answered |
| --- | --- |
| `validation_status` | Is the indicator syntactically well-formed (`valid` / `invalid`)? |
| `contextual_score` | How urgently should an analyst inspect it (0-100 triage heuristic)? |
| `maliciousness_verdict` | Does evidence back a verdict (`unknown`, `non_routable_reserved`, `no_detections_reported`, `suspicious_external`, or `likely_malicious`)? |

Offline validation alone **never** labels an indicator malicious.

## Install

```bash
git clone https://github.com/munira-akter01/threatlens.git
cd threatlens
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Quick Start

```bash
# Analyze included RFC 5737 / RFC 2606 sample feeds
threatlens analyze \
  -i sample_data/indicators.txt sample_data/indicators.csv \
  --json-out output/threatlens_report.json \
  --csv-out output/threatlens_report.csv

# Emit single-line JSON logs for pipeline testing
threatlens analyze -i sample_data/indicators.txt --json-logs --log-level INFO

# Opt-in external lookup (requires VT_API_KEY in environment)
export VT_API_KEY="your-key-here"
threatlens analyze -i sample_data/indicators.txt --enrich virustotal --json-out output/enriched.json
```

Module invocation (`python -m threatlens ...`) works identically.

## Docs & Testing

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) - pipeline layout & design notes
- [`docs/EXPECTED_OUTPUTS.md`](docs/EXPECTED_OUTPUTS.md) - captured CLI output
- [`docs/SECURITY_AND_ETHICS.md`](docs/SECURITY_AND_ETHICS.md) - handling guidelines & limitations
- [`CONTRIBUTING.md`](CONTRIBUTING.md) - contributor workflow

```bash
pytest
ruff check src tests
bandit -r src -q
```

## Limitations

- Parent-domain correlation uses a two-label apex heuristic rather than the
  full Public Suffix List (e.g., `.co.uk`).
- Hash checks validate hex length/alphabet only, not file origin.
- Does not push blocks to firewalls or SIEMs.

## License

MIT - see [`LICENSE`](LICENSE).
