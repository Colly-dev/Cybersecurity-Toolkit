```markdown
# Subdomain Enumeration Suite

## Overview
Discovers internet-facing subdomains belonging to a target organization using passive reconnaissance (certificate transparency logs), then resolves them to live IP addresses — a core first step in attack surface management and bug bounty recon.

## Features
- Passive subdomain discovery via crt.sh certificate transparency data
- Concurrent DNS resolution of discovered subdomains
- Console table output with resolved IPs
- Plaintext and JSON export of results

## Requirements
- Python 3.9+
- Internet access (queries crt.sh)

## Installation
```bash
cd subdomain-enum-suite
pip install -r requirements.txt
```

Usage

```bash
python main.py <domain> [options]

Options:
  -o, --output     Output file prefix (default: subdomains)
  --resolve         Resolve discovered subdomains to IP addresses
```

Example

```bash
python main.py example.com --resolve -o example_recon
```

Disclaimer

This tool only queries public certificate transparency logs and public DNS — no direct probing of target infrastructure occurs. Still, only use findings within the scope of work you're authorized to assess.

Author

Colly Kip — collykip.tech | GitHub

```