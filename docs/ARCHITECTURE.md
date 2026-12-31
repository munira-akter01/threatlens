# ThreatLens Architecture

## Pipeline Overview

```text
TXT / CSV Inputs
       │
       ▼
  io_handler.py          (load raw indicator entries + provenance)
       │
       ▼
  normalizer.py          (refang, invoke validators, deduplicate)
       │
       ▼
  enrichment.py          (optional, opt-in VT / AbuseIPDB API lookup)
       │
       ▼
  correlator.py          (URL→host, shared apex, cross-source links)
       │
       ▼
  scorer.py              (explainable triage score + separate verdict)
       │
       ▼
  JSON / CSV Reports & Structured Logs
```

## Key Design Decisions

1. **Pure Standard Library Core**: Runtime requires zero third-party packages,
   minimizing supply-chain risk and keeping deployment simple on Python 3.11+.
2. **Explicit Verdict Separation**: `validation_status` answers *"is this
   syntactically valid?"*; `contextual_score` prioritizes analyst review; and
   `maliciousness_verdict` stays `unknown` or `non_routable_reserved` unless
   corroborated by an external intelligence source.
3. **Provenance Preservation**: Deduplication merges repeated IOCs on
   `(ioc_type, normalized_value)` while retaining every source file, line number,
   tag, and note.
4. **Opt-In Enrichment**: External API providers are disabled unless requested
   via `--enrich` and configured via environment variables (`VT_API_KEY`,
   `ABUSEIPDB_API_KEY`). No credentials are ever hardcoded or logged.
