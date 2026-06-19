#!/usr/bin/env python3
"""
Screenshot Reporter
Captures visual evidence of web assets for security assessment reports.
"""
import argparse
import asyncio
import os
import json
import datetime
from jinja2 import Template
from rich.console import Console
from playwright.async_api import async_playwright

console = Console()

REPORT_TEMPLATE = """
<!DOCTYPE html>
<html><head><title>Screenshot Evidence Report</title>
<style>
body{font-family:Arial;background:#0d1117;color:#c9d1d9;margin:30px;}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:15px;margin-bottom:20px;}
img{max-width:100%;border:1px solid #30363d;border-radius:4px;}
h2{color:#58a6ff;}
.meta{color:#8b949e;font-size:0.9em;}
</style></head><body>
<h1>Screenshot Evidence Report</h1>
<p class="meta">Generated: {{ timestamp }}</p>
{% for item in items %}
<div class="card">
<h2>{{ item.url }}</h2>
<p class="meta">Status: {{ item.status }} | Title: {{ item.title }}</p>
{% if item.screenshot %}<img src="{{ item.screenshot }}">{% endif %}
{% if item.error %}<p style="color:#f85149">Error: {{ item.error }}</p>{% endif %}
</div>
{% endfor %}
</body></html>
"""

async def capture(url, out_dir, timeout):
    filename = "".join(c if c.isalnum() else "_" for c in url) + ".png"
    path = os.path.join(out_dir, filename)
    result = {"url": url, "status": None, "title": None, "screenshot": None, "error": None}
    async with async_playwright() as p:
        browser = await p.chromium.launch()
        page = await browser.new_page(viewport={"width": 1280, "height": 800})
        try:
            response = await page.goto(url, timeout=timeout, wait_until="load")
            result["status"] = response.status if response else "N/A"
            result["title"] = await page.title()
            await page.screenshot(path=path, full_page=True)
            result["screenshot"] = filename
        except Exception as e:
            result["error"] = str(e)
        finally:
            await browser.close()
    return result

async def run(urls, out_dir, timeout):
    os.makedirs(out_dir, exist_ok=True)
    results = []
    for url in urls:
        console.print(f"[cyan]Capturing {url}...[/cyan]")
        res = await capture(url, out_dir, timeout)
        results.append(res)
    return results

def generate_report(results, out_dir):
    html = Template(REPORT_TEMPLATE).render(
        items=results, timestamp=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )
    path = os.path.join(out_dir, "report.html")
    with open(path, "w") as f:
        f.write(html)
    with open(os.path.join(out_dir, "report.json"), "w") as f:
        json.dump(results, f, indent=2)
    console.print(f"[green]Report saved to {path}[/green]")

def main():
    parser = argparse.ArgumentParser(description="Screenshot Reporter for security evidence collection")
    parser.add_argument("-f", "--file", help="File with list of URLs (one per line)")
    parser.add_argument("-u", "--url", help="Single URL to capture")
    parser.add_argument("-o", "--output", default="screenshots", help="Output directory")
    parser.add_argument("-t", "--timeout", type=int, default=15000, help="Timeout ms (default 15000)")
    args = parser.parse_args()

    if args.file:
        with open(args.file) as f:
            urls = [line.strip() for line in f if line.strip()]
    elif args.url:
        urls = [args.url]
    else:
        parser.error("Provide --file or --url")

    results = asyncio.run(run(urls, args.output, args.timeout))
    generate_report(results, args.output)

if __name__ == "__main__":
    main()