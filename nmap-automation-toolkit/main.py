#!/usr/bin/env python3
"""
Nmap Automation Toolkit
Automates host discovery, port/service scanning, and HTML report generation.
Use only against targets you are authorized to test.
"""
import argparse
import json
import datetime
import nmap
from jinja2 import Template
from rich.console import Console
from rich.table import Table

console = Console()

REPORT_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
<title>Nmap Scan Report - {{ target }}</title>
<style>
body { font-family: Arial, sans-serif; margin: 40px; background:#0d1117; color:#c9d1d9; }
h1,h2 { color:#58a6ff; }
table { border-collapse: collapse; width: 100%; margin-bottom: 20px; }
th, td { border: 1px solid #30363d; padding: 8px; text-align: left; }
th { background: #161b22; }
.risk-high { color: #f85149; font-weight: bold; }
.risk-medium { color: #d29922; }
.risk-low { color: #3fb950; }
</style>
</head>
<body>
<h1>Nmap Scan Report</h1>
<p><b>Target:</b> {{ target }} | <b>Generated:</b> {{ timestamp }}</p>
{% for host in hosts %}
<h2>Host: {{ host.ip }} ({{ host.status }})</h2>
<table>
<tr><th>Port</th><th>Protocol</th><th>State</th><th>Service</th><th>Version</th><th>Risk</th></tr>
{% for p in host.ports %}
<tr>
<td>{{ p.port }}</td><td>{{ p.proto }}</td><td>{{ p.state }}</td>
<td>{{ p.service }}</td><td>{{ p.version }}</td>
<td class="risk-{{ p.risk }}">{{ p.risk|upper }}</td>
</tr>
{% endfor %}
</table>
{% endfor %}
</body>
</html>
"""

HIGH_RISK_SERVICES = {"telnet", "ftp", "rsh", "rlogin", "vnc", "ms-wbt-server"}
MEDIUM_RISK_SERVICES = {"ssh", "http", "smb", "ms-sql-s", "mysql"}

def classify_risk(service):
    if service in HIGH_RISK_SERVICES:
        return "high"
    if service in MEDIUM_RISK_SERVICES:
        return "medium"
    return "low"

def scan_target(target, ports, arguments):
    scanner = nmap.PortScanner()
    console.print(f"[bold cyan]Scanning {target} on ports {ports}...[/bold cyan]")
    scanner.scan(hosts=target, ports=ports, arguments=arguments)

    hosts_data = []
    for host in scanner.all_hosts():
        host_info = {
            "ip": host,
            "status": scanner[host].state(),
            "ports": []
        }
        for proto in scanner[host].all_protocols():
            for port in sorted(scanner[host][proto].keys()):
                entry = scanner[host][proto][port]
                service = entry.get("name", "unknown")
                host_info["ports"].append({
                    "port": port,
                    "proto": proto,
                    "state": entry.get("state"),
                    "service": service,
                    "version": entry.get("version", "") or entry.get("product", ""),
                    "risk": classify_risk(service)
                })
        hosts_data.append(host_info)
    return hosts_data

def print_console_table(hosts_data):
    for host in hosts_data:
        table = Table(title=f"Host: {host['ip']} ({host['status']})")
        for col in ["Port", "Proto", "State", "Service", "Version", "Risk"]:
            table.add_column(col)
        for p in host["ports"]:
            table.add_row(str(p["port"]), p["proto"], p["state"], p["service"], p["version"], p["risk"])
        console.print(table)

def generate_html_report(target, hosts_data, output_file):
    template = Template(REPORT_TEMPLATE)
    html = template.render(
        target=target,
        timestamp=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        hosts=hosts_data
    )
    with open(output_file, "w") as f:
        f.write(html)
    console.print(f"[green]HTML report saved to {output_file}[/green]")

def generate_json_report(target, hosts_data, output_file):
    with open(output_file, "w") as f:
        json.dump({"target": target, "scan_time": str(datetime.datetime.now()), "hosts": hosts_data}, f, indent=2)
    console.print(f"[green]JSON report saved to {output_file}[/green]")

def main():
    parser = argparse.ArgumentParser(description="Nmap Automation Toolkit - authorized scans only")
    parser.add_argument("target", help="Target IP, hostname, or CIDR range")
    parser.add_argument("-p", "--ports", default="1-1000", help="Port range (default: 1-1000)")
    parser.add_argument("-a", "--args", default="-sV -T4", help="Nmap arguments (default: -sV -T4)")
    parser.add_argument("-o", "--output", default="report", help="Output file prefix")
    parser.add_argument("--html", action="store_true", help="Generate HTML report")
    parser.add_argument("--json", action="store_true", help="Generate JSON report")
    args = parser.parse_args()

    hosts_data = scan_target(args.target, args.ports, args.args)
    print_console_table(hosts_data)

    if args.html:
        generate_html_report(args.target, hosts_data, f"{args.output}.html")
    if args.json:
        generate_json_report(args.target, hosts_data, f"{args.output}.json")

if __name__ == "__main__":
    main()