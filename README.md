# aws-finops-idle-detector

Read-only Python CLI tool to detect common idle AWS spend and sanitize sensitive identifiers before sharing reports.

## What It Detects
- **Unattached EBS Volumes:** `state == "available"` (still incurring GB-month storage charges)
- **Idle NAT Gateways:** Active gateways with zero 30-day outbound traffic in fixture/inventory checks
- **Unassociated Elastic IPs:** Allocated IPs without an active association ID
- **CloudWatch Log Groups:** Log groups with `retention_days` set to `None` (never expire)

## Security & Safety Guarantees
- **Read-Only Operations Only:** Uses `describe_*` paginators/calls only — no delete, release, modify, or mutation actions.
- **PII & Secret Redaction:** Output is passed through `redact.py` to mask 12-digit AWS account IDs, ARNs, IPv4 addresses, emails, and key IDs (`AKIA`/`ASIA`).
- **Python 3.8+ Compatibility:** Uses `Optional` typing and local JSON fixtures so it runs cleanly without live AWS access.

## Repository Structure
- `detector.py` — CLI entry point supporting `--fixture` (offline) and `--live` (read-only `boto3`) modes
- `redact.py` — Regex-based sanitization helpers
- `sample_inventory.json` — Local test fixture for offline verification
- `.gitignore` — Ignores caches, `.env`, and local JSON dumps
- `requirements.txt` — Optional `boto3` dependency for live scans

## Quick Start

### 1. Offline Fixture Test (No AWS credentials needed)
```bash
python3 detector.py --fixture sample_inventory.json
