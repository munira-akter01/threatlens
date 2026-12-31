# Security & Ethical Use Guidelines - ThreatLens

- **Authorized Use Only**: Analyze indicators collected from systems, logs,
  feeds, or training labs you own or are explicitly authorized to investigate.
- **Handling Potentially Malicious Indicators**: Do not click, browse, or
  resolve live suspicious URLs directly from an analysis workstation. ThreatLens
  accepts defanged inputs (`hxxps://`, `[.]`) and never fetches analyzed URLs.
- **API Credentials**: Store optional API keys solely in environment variables
  (`VT_API_KEY`, `ABUSEIPDB_API_KEY`). Never commit `.env` files or API keys.
- **No Automated Blocking**: ThreatLens outputs reports for human analyst
  review; do not wire raw triage scores directly into firewall blocklists.
- **Limitations**:
  - Heuristic registered-domain grouping uses a simple two-label apex heuristic
    and does not bundle the full Public Suffix List (e.g., `.co.uk`).
  - Hash validation confirms hex format/length only, not file identity.
  - Absence of external API detections does not prove an indicator is benign.
