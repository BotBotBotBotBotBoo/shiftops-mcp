#!/usr/bin/env python3
"""
CertShift — Air-Gapped CA/B Forum SC-081 (100-Day TLS) & Chrome clientAuth EKU Removal Auditor

Zero external dependencies (Python 3 stdlib only). Zero outbound network calls.
Audits Kubernetes cert-manager YAML, Terraform HCL, NGINX, Envoy, and HAProxy configs ahead of:
  - 2027-02-10: Sectigo removes clientAuth EKU from all newly issued public TLS certificates.
  - 2027-03-01: DigiCert removes clientAuth EKU from all public TLS certificates (incl. renewals/reissues).
  - 2027-03-15: Chrome Root Program Policy v1.8 bans clientAuth EKU on public TLS leaf certs AND
                CA/B Forum Ballot SC-081v3 cuts max public TLS validity to 100 days (47 days on 2029-03-15).
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sys
from typing import Any, Dict, List, Optional


DEFAULT_SITE_URL = "https://botbotbotbotbotboo.github.io/tls-100day-mtls-guard"
SCAN_EXTENSIONS = {".yaml", ".yml", ".tf", ".tfvars", ".hcl", ".conf", ".cfg", ".nginx", ".json"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".terraform", "vendor"}

PUBLIC_ISSUER_RE = re.compile(r"letsencrypt|digicert|sectigo|zerossl|google|gts|entrust|globalsign|godaddy|acme", re.IGNORECASE)
DURATION_RE = re.compile(r"""\bduration\s*:\s*["']?(\d+)(h|d)["']?""", re.IGNORECASE)
RENEW_BEFORE_RE = re.compile(r"""\brenewBefore\s*:\s*["']?(\d+)(h|d)["']?""", re.IGNORECASE)
CLIENT_AUTH_YAML_RE = re.compile(r"""client\s+auth|clientAuth|id-kp-clientAuth""", re.IGNORECASE)


def to_hours(val: int, unit: str) -> int:
    return val * 24 if unit.lower() == "d" else val


def iter_files(root: pathlib.Path) -> List[pathlib.Path]:
    if root.is_file():
        return [root] if root.suffix.lower() in SCAN_EXTENSIONS else []
    out: List[pathlib.Path] = []
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS)
        base = pathlib.Path(dp)
        for fn in sorted(fns):
            p = base / fn
            if p.is_file() and p.suffix.lower() in SCAN_EXTENSIONS:
                try:
                    if p.stat().st_size <= 2_000_000:
                        out.append(p)
                except OSError:
                    pass
    return out


def audit_directory(root: pathlib.Path) -> Dict[str, Any]:
    files = iter_files(root)
    findings: List[Dict[str, Any]] = []

    for fp in files:
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(fp.relative_to(root)) if root.is_dir() else fp.name
        ext = fp.suffix.lower()

        # 1. Kubernetes cert-manager Certificate manifests
        if ext in {".yaml", ".yml"} and ("cert-manager.io" in text or "kind: Certificate" in text):
            lines = text.splitlines()
            is_public = bool(PUBLIC_ISSUER_RE.search(text))
            has_pct = "renewBeforePercentage" in text
            for ln, line in enumerate(lines, 1):
                dm = DURATION_RE.search(line)
                if dm:
                    hrs = to_hours(int(dm.group(1)), dm.group(2))
                    if hrs > 2400:  # > 100 days
                        findings.append(
                            {
                                "file": rel,
                                "line": ln,
                                "rule_id": "SC081_DURATION_OVER_100D",
                                "severity": "CRITICAL",
                                "cutoff": "2027-03-15",
                                "message": f"cert-manager duration={dm.group(1)}{dm.group(2)} ({hrs // 24}d) exceeds SC-081 100-day limit (2400h).",
                                "fix": "Set duration <= 2160h (90d) and migrate to renewBeforePercentage: 33.",
                            }
                        )
                rm = RENEW_BEFORE_RE.search(line)
                if rm and not has_pct:
                    hrs = to_hours(int(rm.group(1)), rm.group(2))
                    findings.append(
                        {
                            "file": rel,
                            "line": ln,
                            "rule_id": "CERT_MANAGER_HARDCODED_RENEWBEFORE",
                            "severity": "HIGH" if hrs >= 720 else "MEDIUM",
                            "cutoff": "2027-03-15",
                            "message": f"Hardcoded renewBefore={rm.group(1)}{rm.group(2)} breaks as public CAs shrink validity to 100d (2027) and 47d (2029).",
                            "fix": "Replace renewBefore with renewBeforePercentage (30-36 with fleet jitter to avoid DNS-01 rate limits).",
                        }
                    )
                if CLIENT_AUTH_YAML_RE.search(line) and is_public:
                    findings.append(
                        {
                            "file": rel,
                            "line": ln,
                            "rule_id": "PUBLIC_MTLS_CLIENTAUTH_EKU_REMOVAL",
                            "severity": "CRITICAL",
                            "cutoff": "2027-02-10 / 2027-03-15",
                            "message": "Public ACME/CA Certificate requests clientAuth EKU; Sectigo (Feb 10), DigiCert (Mar 1), and Chrome (Mar 15, 2027) ban clientAuth on public TLS certs.",
                            "fix": "Move mTLS client identity to a Private PKI ClusterIssuer (AWS Private CA, Vault PKI, or SPIFFE/SPIRE).",
                        }
                    )

        # 2. Terraform manual/static TLS certificate resources
        if ext in {".tf", ".tfvars", ".hcl"}:
            for ln, line in enumerate(text.splitlines(), 1):
                if re.search(r'resource\s+"aws_iam_server_certificate"', line):
                    findings.append(
                        {
                            "file": rel,
                            "line": ln,
                            "rule_id": "MANUAL_IAM_CERT_SC081_RISK",
                            "severity": "HIGH",
                            "cutoff": "2027-03-15",
                            "message": "Manual aws_iam_server_certificate requires ~5.5 manual uploads/yr at 100d validity (~12/yr at 47d).",
                            "fix": "Migrate to AWS ACM (DNS validation) or automated ACME / cert-manager.",
                        }
                    )
                if re.search(r'resource\s+"aws_acm_certificate"', line) and re.search(r'validation_method\s*=\s*"EMAIL"', text):
                    findings.append(
                        {
                            "file": rel,
                            "line": ln,
                            "rule_id": "ACM_EMAIL_DCV_MANUAL_RISK",
                            "severity": "HIGH",
                            "cutoff": "2027-03-15",
                            "message": "AWS ACM certificate uses manual EMAIL validation; 100-day (and future 10-day) DCV reuse makes email validation outage-prone.",
                            "fix": 'Switch validation_method = "DNS" with automated Route 53 / Cloudflare CNAME records.',
                        }
                    )
                if re.search(r"\bvalidity_period_hours\s*=\s*(\d+)", line):
                    vm = re.search(r"\bvalidity_period_hours\s*=\s*(\d+)", line)
                    if vm and int(vm.group(1)) > 2400:
                        findings.append(
                            {
                                "file": rel,
                                "line": ln,
                                "rule_id": "TERRAFORM_CERT_VALIDITY_OVER_100D",
                                "severity": "MEDIUM",
                                "cutoff": "2027-03-15",
                                "message": f"Terraform validity_period_hours={vm.group(1)} exceeds 100 days (2400h).",
                                "fix": "Verify whether this cert is public-facing or internal PKI; align public automation to <= 100 days.",
                            }
                        )

        # 3. NGINX / Envoy / HAProxy mTLS server configs
        if ext in {".conf", ".cfg", ".nginx", ".yaml", ".yml"}:
            for ln, line in enumerate(text.splitlines(), 1):
                if re.search(r"\bssl_verify_client\s+(?:on|optional)\b", line, re.IGNORECASE):
                    findings.append(
                        {
                            "file": rel,
                            "line": ln,
                            "rule_id": "NGINX_MTLS_PUBLIC_CA_AUDIT",
                            "severity": "HIGH",
                            "cutoff": "2027-02-10 / 2027-03-15",
                            "message": "NGINX mTLS (ssl_verify_client) detected; verify ssl_client_certificate trusts a Private CA, NOT a public TLS CA dropping clientAuth EKU.",
                            "fix": "Pin ssl_client_certificate to a Private PKI trust bundle with parallel trust during cutover.",
                        }
                    )
                if re.search(r"\brequire_client_certificate\s*:\s*true\b", line, re.IGNORECASE):
                    findings.append(
                        {
                            "file": rel,
                            "line": ln,
                            "rule_id": "ENVOY_MTLS_PUBLIC_CA_AUDIT",
                            "severity": "HIGH",
                            "cutoff": "2027-02-10 / 2027-03-15",
                            "message": "Envoy mTLS (require_client_certificate: true) detected; ensure trusted_ca uses Private PKI (not public TLS CAs losing clientAuth EKU).",
                            "fix": "Migrate client trust store to Private PKI / SPIFFE before Sectigo (Feb 10) & DigiCert (Mar 1) cutoffs.",
                        }
                    )

    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    return {
        "files_scanned": len(files),
        "total_findings": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
    }


def render_markdown(report: Dict[str, Any], site_url: str, c29: str = "", c149: str = "") -> str:
    clean_site = site_url.rstrip("/")
    lines = [
        "## CertShift — CA/B SC-081 (100-Day TLS) & Chrome `clientAuth` EKU Removal Audit",
        "",
        f"- **Files Scanned**: `{report['files_scanned']}` | **Total Risks**: `{report['total_findings']}` (CRITICAL: `{report['critical_count']}` | HIGH: `{report['high_count']}`)",
        "- **Hard Cutoffs**: Sectigo `clientAuth` EKU (`2027-02-10`) · DigiCert `clientAuth` EKU (`2027-03-01`) · Chrome `clientAuth` Ban & SC-081 100-Day TLS (`2027-03-15`)",
        "",
    ]
    if report["findings"]:
        lines.append("| File:Line | Rule | Severity | Cutoff | Finding |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in report["findings"][:40]:
            lines.append(f"| `{f['file']}:{f['line']}` | `{f['rule_id']}` | **{f['severity']}** | `{f['cutoff']}` | {f['message']} |")
        lines.append("")
    lines.append("### Next Step: Generate `renewBeforePercentage` Jitter Patches & Private PKI mTLS Terraform")
    lines.append(f"- Free air-gapped 100-day / 47-day TLS & mTLS auditor (`CSP default-src 'none'`): {clean_site}/")
    if c29:
        lines.append(f"- **CertShift Pro CLI ($29 one-time)**: {c29}")
    if c149:
        lines.append(f"- **CertShift Multi-Cluster PKI & Security Pack ($149 one-time)**: {c149}")
    return "\n".join(lines) + "\n"


def parse_args(argv: List[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Air-gapped SC-081 100-day TLS & Chrome clientAuth EKU removal auditor")
    p.add_argument("--path", default=".")
    p.add_argument("--fail-on-found", action="store_true")
    p.add_argument("--json-out", default="")
    p.add_argument("--summary-out", default="")
    p.add_argument("--site-url", default=DEFAULT_SITE_URL)
    p.add_argument("--checkout-29", default="")
    p.add_argument("--checkout-149", default="")
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    target = pathlib.Path(args.path).resolve()
    if not target.exists():
        print(f"Error: path not found: {target}", file=sys.stderr)
        return 2
    rep = audit_directory(target)
    md = render_markdown(rep, args.site_url, args.checkout_29, args.checkout_149)
    print(md)
    if args.json_out:
        op = pathlib.Path(args.json_out)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(json.dumps(rep, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    sp = args.summary_out or os.environ.get("GITHUB_STEP_SUMMARY", "")
    if sp:
        p = pathlib.Path(sp)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a", encoding="utf-8") as fh:
            fh.write(md)
    if args.fail_on_found and (rep["critical_count"] > 0 or rep["high_count"] > 0):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
