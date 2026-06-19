```markdown
# Nmap Automation Toolkit

## Overview
Automates network discovery and security assessment workflows by wrapping Nmap scans, classifying discovered services by risk level, and generating clean HTML/JSON reports — turning raw scan output into client-ready documentation.

## Features
- Host discovery and port/service enumeration
- Service version fingerprinting
- Automatic risk classification (high/medium/low) based on exposed services
- HTML report generation with styled tables
- JSON export for integration into other tooling
- Console table output via `rich`

## Requirements
- Python 3.9+
- Nmap binary installed and on PATH ([nmap.org](https://nmap.org/download.html))

## Installation
```bash
cd nmap-automation-toolkit
pip install -r requirements.txt
```

Usage

```bash
python main.py <target> [options]

Options:
  -p, --ports     Port range (default: 1-1000)
  -a, --args      Nmap arguments (default: "-sV -T4")
  -o, --output    Output file prefix (default: report)
  --html          Generate HTML report
  --json          Generate JSON report
```

Example

```bash
python main.py scanme.nmap.org --html --json -o scanme_report
```

Disclaimer

For use only against systems you own or have explicit written authorization to test.

Author

Colly Kip — collykip.tech | GitHub

```