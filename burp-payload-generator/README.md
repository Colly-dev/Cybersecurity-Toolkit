```markdown
# Burp Payload Generator

## Overview
A standalone CLI tool for generating and organizing categorized security testing payloads (XSS, SQLi, SSTI, path traversal, command injection, XXE) with optional encoding — useful for manual testing workflows alongside Burp Suite or any intercepting proxy.

## Features
- Categorized payload library (XSS, SQLi, SSTI, path traversal, command injection, XXE)
- URL, double-URL, and Base64 encoding options
- Console table output
- Export payloads to a plain text file for use in Burp Intruder or similar tools

## Requirements
- Python 3.9+

## Installation
```bash
cd burp-payload-generator
pip install -r requirements.txt
```

Usage

```bash
python main.py [options]

Options:
  -c, --category    Payload category: xss, sqli, ssti, path_traversal, command_injection, xxe, all (default: all)
  -e, --encoding     Encoding: none, url, base64, double-url (default: none)
  -o, --output       Save payloads to file (one per line)
```

Example

```bash
python main.py -c sqli -e url -o sqli_payloads.txt
```

Roadmap

A native Burp Suite extension (Montoya API) version is planned, integrating directly with Repeater and Intruder.

Disclaimer

For use only in authorized web application security testing engagements.

Author

Colly Kip — collykip.tech | GitHub

```