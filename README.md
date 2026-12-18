# AuthDiff
![CI](https://github.com/Ponnilavanwork/authdiff/actions/workflows/ci.yml/badge.svg)

**Automated HTTP Replay & Heuristic Diffing CLI for IDOR and Broken Access Control Detection.**

AuthDiff automates the manual Burp Suite Repeater cross-account testing workflow. Given a raw captured HTTP request (e.g., exported from Burp Suite) and a session profile configuration, it replays the request across three authorization contexts—**Victim (User A)**, **Attacker (User B)**, and **Unauthenticated**—and analyzes response status codes and normalized payload similarity to flag potential authorization bypasses.

## How It Works
1. **Request Parser (`parser.py`):** Parses raw HTTP request exports and YAML session headers.
2. **Replay Engine (`engine.py`):** Replays requests across Victim, Attacker, and Unauthenticated contexts using `httpx`.
3. **Heuristic Analyzer (`analyzer.py`):** Normalizes JSON payloads and computes structural similarity (`difflib`) to classify `HIGH_CONFIDENCE_IDOR`, `BROKEN_AUTH_PUBLIC`, `POTENTIAL_IDOR`, or `PROTECTED`.
4. **CLI Reporter (`reporter.py`):** Renders a color-coded terminal table via `rich`.

## Installation
```bash
git clone [https://github.com/Ponnilavanwork/authdiff.git](https://github.com/Ponnilavanwork/authdiff.git)
cd authdiff
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

## Usage
1. Save a raw HTTP request from Burp Suite into `request.txt`.
2. Create `profiles.yaml` (ignored by `.gitignore`):
```yaml
victim_headers:
  Authorization: "Bearer <victim_token>"
attacker_headers:
  Authorization: "Bearer <attacker_token>"

```

## Disclaimer
Built strictly for authorized penetration testing, bug bounty programs, and educational security research in isolated lab environments.

### Batch Scanning (Directory & Burp Suite XML)
```bash
# Scan all .txt / .req files inside a directory
python3 -m authdiff.cli -d ./captured_requests/ -p examples/profiles.yaml

# Scan items exported directly from Burp Suite ("Save items" -> XML)
python3 -m authdiff.cli -x burp_export.xml -p examples/profiles.yaml --ignore-keys timestamp,request_id

### Batch Scanning (Directory & Burp Suite XML)
```bash
# Scan all .txt / .req files inside a directory
authdiff -d ./captured_requests/ -p examples/profiles.yaml

# Scan items exported directly from Burp Suite ("Save items" -> XML)
authdiff -x burp_export.xml -p examples/profiles.yaml --ignore-keys timestamp,request_id

```

### Exporting Reports (JSON & Markdown)
```bash
# Export machine-readable JSON findings
authdiff -x burp_export.xml -p examples/profiles.yaml -o findings.json

# Export a Markdown table ready for pentest or bug bounty reports
authdiff -d ./captured_requests/ -p examples/profiles.yaml -o findings.md

```

```
