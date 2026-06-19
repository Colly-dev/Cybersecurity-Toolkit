```markdown
# Screenshot Reporter

## Overview
Automates visual evidence collection during security assessments. Takes a list of URLs, captures full-page screenshots headlessly, and compiles everything into a styled HTML report alongside raw JSON output — cutting down the most time-consuming part of client reporting.

## Features
- Headless full-page screenshot capture (Chromium via Playwright)
- Batch processing from a URL list file
- HTTP status and page title capture per target
- Error handling per-target (timeouts, unreachable hosts)
- Styled HTML report + JSON export

## Requirements
- Python 3.9+
- Playwright Chromium binary (installed separately, see below)

## Installation
```bash
cd screenshot-reporter
pip install -r requirements.txt
playwright install chromium
```

Usage

```bash
python main.py [-f urls.txt | -u https://target.com] [options]

Options:
  -f, --file       File with list of URLs (one per line)
  -u, --url        Single URL to capture
  -o, --output     Output directory (default: screenshots)
  -t, --timeout    Timeout in ms (default: 15000)
```

Example

```bash
python main.py -f targets.txt -o engagement_001
```

Disclaimer

For use only against systems you own or have explicit written authorization to assess.

Author

Colly Kip — collykip.tech | GitHub

```