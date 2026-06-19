#!/usr/bin/env python3
"""
Subdomain Enumeration Suite
Passive subdomain discovery via certificate transparency logs + DNS resolution.
Use only against domains you are authorized to assess.
"""
import argparse
import json
import requests
import dns.resolver
from concurrent.futures import ThreadPoolExecutor, as_completed
from rich.console import Console
from rich.table import Table

console = Console()

def fetch_crtsh(domain):
    subs = set()
    try:
        resp = requests.get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=20)
        if resp.status_code == 200:
            for entry in resp.json():
                name_value = entry.get("name_value", "")
                for name in name_value.split("\n"):
                    name = name.strip().lstrip("*.")
                    if name.endswith(domain):
                        subs.add(name)
    except Exception as e:
        console.print(f"[yellow]crt.sh lookup failed: {e}[/yellow]")
    return subs

def resolve(subdomain):
    try:
        answers = dns.resolver.resolve(subdomain, "A", lifetime=5)
        ips = [a.to_text() for a in answers]
        return subdomain, ips
    except Exception:
        return subdomain, None

def resolve_all(subdomains, workers=20):
    results = {}
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(resolve, s): s for s in subdomains}
        for future in as_completed(futures):
            sub, ips = future.result()
            if ips:
                results[sub] = ips
    return results

def main():
    parser = argparse.ArgumentParser(description="Subdomain Enumeration Suite - passive recon")
    parser.add_argument("domain", help="Target root domain (e.g. example.com)")
    parser.add_argument("-o", "--output", default="subdomains", help="Output file prefix")
    parser.add_argument("--resolve", action="store_true", help="Resolve discovered subdomains to IPs")
    args = parser.parse_args()

    console.print(f"[cyan]Enumerating subdomains for {args.domain} via crt.sh...[/cyan]")
    subs = fetch_crtsh(args.domain)
    console.print(f"[green]Found {len(subs)} unique subdomains[/green]")

    resolved = {}
    if args.resolve:
        console.print("[cyan]Resolving subdomains...[/cyan]")
        resolved = resolve_all(subs)

    table = Table(title=f"Subdomains: {args.domain}")
    table.add_column("Subdomain")
    table.add_column("IP Addresses")
    for sub in sorted(subs):
        table.add_row(sub, ", ".join(resolved.get(sub, ["-"])))
    console.print(table)

    with open(f"{args.output}.txt", "w") as f:
        f.write("\n".join(sorted(subs)))
    with open(f"{args.output}.json", "w") as f:
        json.dump({"domain": args.domain, "subdomains": sorted(subs), "resolved": resolved}, f, indent=2)
    console.print(f"[green]Saved results to {args.output}.txt / {args.output}.json[/green]")

if __name__ == "__main__":
    main()