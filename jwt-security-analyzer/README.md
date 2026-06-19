```markdown
# JWT Security Analyzer

## Overview
Decodes JSON Web Tokens and audits them against common misconfiguration patterns — algorithm weaknesses, missing claims, overly long expiration windows, and sensitive data exposure in the payload.

## Features
- Header and payload decoding (no secret required)
- Detection of `alg=none` and embedded JWK header attacks
- Expiration (`exp`), issued-at (`iat`), issuer (`iss`), audience (`aud`) claim checks
- Sensitive data leakage detection in payload claims
- Severity-rated findings table (CRITICAL/HIGH/MEDIUM/LOW/INFO)
- JSON export of full findings

## Requirements
- Python 3.9+

## Installation
```bash
cd jwt-security-analyzer
pip install -r requirements.txt
```

Usage

```bash
python main.py "<jwt-token>" [-o findings.json]
```

Example

```bash
python main.py "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..." -o findings.json
```

Disclaimer

This tool decodes and analyzes JWT structure only — it does not attempt to crack signing secrets or bypass authentication. Use only on tokens you are authorized to review.

Author

Colly Kip — collykip.tech | GitHub

```