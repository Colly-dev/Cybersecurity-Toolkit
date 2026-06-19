#!/usr/bin/env python3
"""
JWT Security Analyzer
Decodes and audits JSON Web Tokens for common misconfigurations.
"""
import argparse
import json
import base64
import datetime
import jwt
from rich.console import Console
from rich.table import Table

console = Console()

WEAK_ALGOS = {"none", "HS256"}  # HS256 flagged only if secret guessing is feasible / not inherently weak, noted contextually

def b64_decode(segment):
    segment += "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment)

def decode_parts(token):
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Token does not have 3 parts (header.payload.signature)")
    header = json.loads(b64_decode(parts[0]))
    payload = json.loads(b64_decode(parts[1]))
    signature = parts[2]
    return header, payload, signature

def audit(header, payload):
    findings = []

    alg = header.get("alg", "")
    if alg.lower() == "none":
        findings.append(("CRITICAL", "alg=none accepted — signature bypass possible if server doesn't reject it"))
    if alg.upper() == "HS256":
        findings.append(("INFO", "HS256 in use — verify the signing secret is strong; weak secrets are brute-forceable"))
    if alg.upper().startswith("RS") and "jwk" in header:
        findings.append(("HIGH", "Embedded JWK in header — check server validates against trusted key, not attacker-supplied key"))
    if not alg:
        findings.append(("HIGH", "Missing 'alg' field in header"))

    if "exp" not in payload:
        findings.append(("HIGH", "No 'exp' (expiration) claim — token may never expire"))
    else:
        exp = datetime.datetime.fromtimestamp(payload["exp"], tz=datetime.timezone.utc)
        now = datetime.datetime.now(tz=datetime.timezone.utc)
        if exp < now:
            findings.append(("INFO", f"Token expired at {exp.isoformat()}"))
        elif (exp - now).days > 30:
            findings.append(("MEDIUM", f"Long expiration window: expires {exp.isoformat()} (>30 days)"))

    if "iat" not in payload:
        findings.append(("LOW", "No 'iat' (issued-at) claim"))
    if "iss" not in payload:
        findings.append(("LOW", "No 'iss' (issuer) claim — harder to validate token origin"))
    if "aud" not in payload:
        findings.append(("LOW", "No 'aud' (audience) claim — token may be replayable across services"))

    sensitive_keys = {"password", "secret", "ssn", "credit_card", "api_key"}
    for key in payload:
        if key.lower() in sensitive_keys:
            findings.append(("CRITICAL", f"Sensitive data in payload claim '{key}' — JWT payloads are NOT encrypted"))

    return findings

def main():
    parser = argparse.ArgumentParser(description="JWT Security Analyzer")
    parser.add_argument("token", help="JWT to analyze")
    parser.add_argument("-o", "--output", help="Save findings to JSON file")
    args = parser.parse_args()

    try:
        header, payload, signature = decode_parts(args.token)
    except Exception as e:
        console.print(f"[red]Failed to decode token: {e}[/red]")
        return

    console.print("[bold cyan]Header:[/bold cyan]")
    console.print(json.dumps(header, indent=2))
    console.print("[bold cyan]Payload:[/bold cyan]")
    console.print(json.dumps(payload, indent=2))

    findings = audit(header, payload)
    table = Table(title="Security Findings")
    table.add_column("Severity")
    table.add_column("Finding")
    severity_color = {"CRITICAL": "red", "HIGH": "orange3", "MEDIUM": "yellow", "LOW": "cyan", "INFO": "white"}
    for severity, finding in findings:
        table.add_row(f"[{severity_color.get(severity,'white')}]{severity}[/]", finding)
    console.print(table)

    if args.output:
        with open(args.output, "w") as f:
            json.dump({"header": header, "payload": payload, "findings": findings}, f, indent=2)
        console.print(f"[green]Findings saved to {args.output}[/green]")

if __name__ == "__main__":
    main()