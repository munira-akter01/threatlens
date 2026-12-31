# Expected Outputs - ThreatLens

The output below was captured directly from executing the documented command against the included sample dataset.

## Command

```bash
threatlens analyze -i sample_data/indicators.txt sample_data/indicators.csv --json-out output/threatlens_report.json --csv-out output/threatlens_report.csv
```

## Captured Output

```text
ThreatLens v1.0.0 - Analysis Summary
================================================
Raw inputs:          25
Unique indicators:   19
Duplicates merged:   6
Valid syntax:        16
Invalid syntax:      3
Defanged inputs:     3
Correlation groups:  11
By type:             {'domain': 4, 'ipv4': 5, 'ipv6': 1, 'md5': 1, 'sha1': 1, 'sha256': 1, 'unknown': 2, 'url': 4}
By verdict:          {'non_routable_reserved': 5, 'unknown': 14}
By risk band:        {'informational': 11, 'invalid_syntax': 3, 'low_triage_priority': 4, 'medium_triage_priority': 1}
------------------------------------------------
[Note] Triage scoring only - verify indicators against authoritative intel before blocking.
```
