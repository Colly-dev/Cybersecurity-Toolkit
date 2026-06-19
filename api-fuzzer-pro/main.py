#!/usr/bin/env python3
"""
API Fuzzer Pro
Parses OpenAPI specs, builds an endpoint inventory, and tests input handling
for common API security weaknesses. Use only on APIs you are authorized to test.
"""
import argparse
import json
import requests
import yaml
from rich.console import Console
from rich.table import Table

console = Console()

INJECTION_PAYLOADS = [
    "' OR '1'='1",
    "<script>alert(1)</script>",
    "../../../../etc/passwd",
    "{{7*7}}",
    "' UNION SELECT NULL--",
    "A" * 5000,
]

def load_spec(path):
    with open(path) as f:
        if path.endswith((".yaml", ".yml")):
            return yaml.safe_load(f)
        return json.load(f)

def extract_endpoints(spec):
    endpoints = []
    base = spec.get("servers", [{}])[0].get("url", "") if "servers" in spec else spec.get("host", "")
    for path, methods in spec.get("paths", {}).items():
        for method, details in methods.items():
            if method.lower() not in ("get", "post", "put", "delete", "patch"):
                continue
            params = details.get("parameters", [])
            endpoints.append({
                "path": path,
                "method": method.upper(),
                "params": [p.get("name") for p in params],
                "base": base
            })
    return endpoints

def test_endpoint(base_url, endpoint, timeout):
    findings = []
    url = base_url.rstrip("/") + endpoint["path"]

    try:
        baseline = requests.request(endpoint["method"], url, timeout=timeout)
    except Exception as e:
        return [{"type": "CONNECTION", "detail": str(e)}]

    for payload in INJECTION_PAYLOADS:
        params = {p: payload for p in endpoint["params"]} if endpoint["params"] else {}
        try:
            resp = requests.request(endpoint["method"], url, params=params, timeout=timeout)
            if resp.status_code >= 500:
                findings.append({"type": "SERVER_ERROR", "payload": payload[:50], "status": resp.status_code})
            if payload.replace("'", "").replace('"', "") in resp.text and "<script>" in payload:
                findings.append({"type": "REFLECTED_INPUT", "payload": payload[:50], "status": resp.status_code})
            if resp.elapsed.total_seconds() > 5:
                findings.append({"type": "SLOW_RESPONSE", "payload": payload[:50], "seconds": resp.elapsed.total_seconds()})
        except requests.exceptions.Timeout:
            findings.append({"type": "TIMEOUT", "payload": payload[:50]})
        except Exception:
            continue

    if "authorization" not in [h.lower() for h in baseline.headers] and baseline.status_code == 200:
        findings.append({"type": "INFO", "detail": "Endpoint reachable without auth header check (manual review needed)"})

    return findings

def main():
    parser = argparse.ArgumentParser(description="API Fuzzer Pro - authorized API security testing")
    parser.add_argument("spec", help="Path to OpenAPI spec (json/yaml)")
    parser.add_argument("-b", "--base-url", help="Override base URL from spec")
    parser.add_argument("-t", "--timeout", type=int, default=10, help="Request timeout (s)")
    parser.add_argument("-o", "--output", default="api_fuzz_report.json", help="Output report file")
    args = parser.parse_args()

    spec = load_spec(args.spec)
    endpoints = extract_endpoints(spec)
    base_url = args.base_url or (endpoints[0]["base"] if endpoints else "")
    if not base_url:
        parser.error("No base URL found in spec; pass --base-url")

    console.print(f"[cyan]Discovered {len(endpoints)} endpoints[/cyan]")

    report = []
    for ep in endpoints:
        console.print(f"[cyan]Testing {ep['method']} {ep['path']}...[/cyan]")
        findings = test_endpoint(base_url, ep, args.timeout)
        report.append({"endpoint": ep, "findings": findings})

    table = Table(title="API Fuzz Results")
    table.add_column("Endpoint")
    table.add_column("Issues Found")
    for entry in report:
        ep = entry["endpoint"]
        table.add_row(f"{ep['method']} {ep['path']}", str(len(entry["findings"])))
    console.print(table)

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    console.print(f"[green]Full report saved to {args.output}[/green]")

if __name__ == "__main__":
    main()