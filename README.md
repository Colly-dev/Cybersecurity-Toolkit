## Root `README.md`

```markdown
# CyberSecurity-Toolkit

A collection of standalone Python CLI tools built for security assessment workflows — covering network reconnaissance, attack surface mapping, evidence collection, token security review, and API security testing.

Each tool is self-contained, has its own `requirements.txt`, and can be run independently.

## Tools

| Tool | Description |
|---|---|
| [Nmap Automation Toolkit](./nmap-automation-toolkit) | Automates host discovery, port/service scanning, and HTML/JSON report generation |
| [Screenshot Reporter](./screenshot-reporter) | Captures visual evidence of web assets for assessment reports |
| [Subdomain Enumeration Suite](./subdomain-enum-suite) | Passive subdomain discovery via certificate transparency logs + DNS resolution |
| [JWT Security Analyzer](./jwt-security-analyzer) | Decodes and audits JSON Web Tokens for common misconfigurations |
| [API Fuzzer Pro](./api-fuzzer-pro) | Parses OpenAPI specs and tests endpoints for input-handling weaknesses |
| [Burp Payload Generator](./burp-payload-generator) | Generates and organizes categorized payloads for authorized web app testing |

## Skills Demonstrated

- Python automation & CLI tool design
- Network security & service enumeration
- OSINT and attack surface mapping
- API security testing
- Authentication/token security review
- Security reporting (HTML/JSON output)

## Setup

Each tool has its own dependencies. From the repo root:

```bash
cd tool-folder-name
pip install -r requirements.txt
python main.py --help
```

Or set up one shared virtual environment for the whole repo:

```bash
python -m venv venv
# Windows
.\venv\Scripts\Activate
# macOS/Linux
source venv/bin/activate
pip install -r nmap-automation-toolkit/requirements.txt -r screenshot-reporter/requirements.txt -r subdomain-enum-suite/requirements.txt -r jwt-security-analyzer/requirements.txt -r api-fuzzer-pro/requirements.txt -r burp-payload-generator/requirements.txt
```

## Disclaimer

These tools are intended strictly for **authorized security testing**. Always obtain written permission before scanning, fuzzing, or assessing any system you do not own. The author is not responsible for misuse.

## Author

**Colly Kip**
Cybersecurity Professional | Penetration Tester | SaaS Developer
[collykip.tech](https://collykip.tech) · [GitHub](https://github.com/collykip)

```

