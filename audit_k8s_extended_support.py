#!/usr/bin/env python3
"""
EKSGuard — Air-Gapped Kubernetes (EKS / GKE / AKS) 6x Extended Support Tax Auditor

Zero external dependencies (Python 3 stdlib only). Zero outbound network calls.
Detects Terraform/IaC Kubernetes clusters silently paying (or about to pay) the
6x Extended Support surcharge ($0.60/hr = $438/month vs $0.10/hr = $73/month,
a +$365/month = +$4,380/year penalty per cluster).

Verified AWS EKS / GKE / AKS 2026-2027 lifecycle calendar:
  - 1.31: Extended support ended 2026-11-26 (forced auto-upgrade)
  - 1.32: Extended support ($438/mo) until 2027-03-23 (then forced auto-upgrade)
  - 1.33: Extended support ($438/mo) since 2026-07-29 (until 2027-07-29)
  - 1.34: Extended support ($438/mo) since 2026-12-02 (until 2027-12-02)
  - 1.35: Standard support ($73/mo) until 2027-03-27 (then $438/mo)
  - 1.36: Standard support ($73/mo) until 2027-08-02
  - 1.37: Standard support ($73/mo) until 2027-12-01 (latest)
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import pathlib
import re
import sys
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_SITE_URL = "https://botbotbotbotbotboo.github.io/eks-extended-support-guard"
STANDARD_MONTHLY = 73.0
EXTENDED_MONTHLY = 438.0
SURCHARGE_MONTHLY = 365.0
SURCHARGE_ANNUAL = 4380.0

SCAN_EXTENSIONS = {".tf", ".tfvars", ".yaml", ".yml", ".json", ".hcl", ".toml"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".terraform", "vendor"}

K8S_CALENDAR: Dict[str, Dict[str, Any]] = {
    "1.31": {"standard_end": "2025-11-26", "extended_end": "2026-11-26", "target_latest": "1.37"},
    "1.32": {"standard_end": "2026-03-23", "extended_end": "2027-03-23", "target_latest": "1.37"},
    "1.33": {"standard_end": "2026-07-29", "extended_end": "2027-07-29", "target_latest": "1.37"},
    "1.34": {"standard_end": "2026-12-02", "extended_end": "2027-12-02", "target_latest": "1.37"},
    "1.35": {"standard_end": "2027-03-27", "extended_end": "2028-03-27", "target_latest": "1.37"},
    "1.36": {"standard_end": "2027-08-02", "extended_end": "2028-08-02", "target_latest": "1.37"},
    "1.37": {"standard_end": "2027-12-01", "extended_end": "2028-12-01", "target_latest": "1.37"},
}

VERSION_RE = re.compile(
    r"""(?:cluster_version|kubernetes_version|min_master_version|version)\s*[:=]\s*["']?v?(1\.(?:3[1-7]))(?:\.\d+)?["']?""",
    re.IGNORECASE,
)
EKS_CONTEXT_RE = re.compile(
    r"""aws_eks_cluster|terraform-aws-modules/eks/aws|eksctl\.io|google_container_cluster|azurerm_kubernetes_cluster""",
    re.IGNORECASE,
)
KARPENTER_VER_RE = re.compile(
    r"""karpenter[^\n]{0,60}?(?:version|tag)\s*[:=]\s*["']?v?(\d+)\.(\d+)(?:\.(\d+))?["']?""",
    re.IGNORECASE,
)


def days_until(date_str: str, today: Optional[datetime.date] = None) -> int:
    ref = today or datetime.date.today()
    return (datetime.date.fromisoformat(date_str) - ref).days


def build_upgrade_path(cur: str, target: str = "1.37") -> List[str]:
    try:
        c_minor = int(cur.split(".")[1])
        t_minor = int(target.split(".")[1])
    except (IndexError, ValueError):
        return [cur, target]
    if c_minor >= t_minor:
        return [cur]
    return [f"1.{m}" for m in range(c_minor, t_minor + 1)]


def classify_cluster_version(ver: str, today: Optional[datetime.date] = None) -> Dict[str, Any]:
    ref = today or datetime.date.today()
    info = K8S_CALENDAR[ver]
    d_std = days_until(info["standard_end"], ref)
    d_ext = days_until(info["extended_end"], ref)

    if d_ext < 0:
        status = "FORCED_AUTO_UPGRADE"
        monthly_surcharge = SURCHARGE_MONTHLY
        severity = "CRITICAL"
    elif d_std <= 0:
        status = "EXTENDED_BILLING_NOW"
        monthly_surcharge = SURCHARGE_MONTHLY
        severity = "CRITICAL"
    elif d_std <= 120:
        status = "STANDARD_EXPIRING_SOON"
        monthly_surcharge = 0.0
        severity = "HIGH"
    else:
        status = "STANDARD_OK"
        monthly_surcharge = 0.0
        severity = "INFO"

    return {
        "version": ver,
        "status": status,
        "severity": severity,
        "standard_end": info["standard_end"],
        "extended_end": info["extended_end"],
        "days_to_standard_end": d_std,
        "days_to_extended_end": d_ext,
        "monthly_surcharge_usd": monthly_surcharge,
        "annual_surcharge_usd": monthly_surcharge * 12.0,
        "sequential_upgrade_path": build_upgrade_path(ver, info["target_latest"]),
    }


def detect_cloud(text: str) -> str:
    low = text.lower()
    if "google_container_cluster" in low:
        return "GKE"
    if "azurerm_kubernetes_cluster" in low:
        return "AKS"
    return "EKS"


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


def audit_directory(root: pathlib.Path, today: Optional[datetime.date] = None) -> Dict[str, Any]:
    files = iter_files(root)
    clusters: List[Dict[str, Any]] = []
    traps: List[Dict[str, Any]] = []

    for fp in files:
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not EKS_CONTEXT_RE.search(text) and "kubernetes_version" not in text.lower() and "cluster_version" not in text.lower():
            continue

        rel = str(fp.relative_to(root)) if root.is_dir() else fp.name
        cloud = detect_cloud(text)
        has_standard_policy = bool(re.search(r"""support_type\s*=\s*["']STANDARD["']""", text, re.IGNORECASE))

        for lineno, line in enumerate(text.splitlines(), start=1):
            m = VERSION_RE.search(line)
            if m:
                ver = m.group(1)
                if ver in K8S_CALENDAR:
                    cinfo = classify_cluster_version(ver, today)
                    clusters.append(
                        {
                            "file": rel,
                            "line": lineno,
                            "cloud": cloud,
                            "explicit_standard_support_policy": has_standard_policy,
                            **cinfo,
                        }
                    )

            km = KARPENTER_VER_RE.search(line)
            if km:
                maj, min_v = int(km.group(1)), int(km.group(2))
                if (maj, min_v) < (1, 15):
                    traps.append(
                        {
                            "file": rel,
                            "line": lineno,
                            "trap_id": "KARPENTER_VERSION_SKEW",
                            "message": f"Karpenter {maj}.{min_v} detected; Kubernetes 1.37 requires Karpenter >= 1.15.x.",
                        }
                    )

        if cloud == "EKS" and re.search(r"aws_eks_cluster|terraform-aws-modules/eks/aws", text) and not has_standard_policy:
            traps.append(
                {
                    "file": rel,
                    "line": 1,
                    "trap_id": "EKS_SILENT_EXTENDED_DEFAULT",
                    "message": "Terraform EKS cluster omits upgrade_policy { support_type = \"STANDARD\" }; AWS silently bills $438/mo (+$365/mo) at month 15.",
                }
            )

    billing_now = [c for c in clusters if c["monthly_surcharge_usd"] > 0]
    expiring_soon = [c for c in clusters if c["status"] == "STANDARD_EXPIRING_SOON"]
    total_monthly_surcharge = sum(c["monthly_surcharge_usd"] for c in clusters)
    projected_12m_surcharge = total_monthly_surcharge * 12.0 + len(expiring_soon) * SURCHARGE_MONTHLY * 9.0

    return {
        "files_scanned": len(files),
        "clusters_detected": len(clusters),
        "clusters_billing_extended_now": len(billing_now),
        "clusters_expiring_within_120d": len(expiring_soon),
        "current_monthly_surcharge_usd": round(total_monthly_surcharge, 2),
        "current_annual_surcharge_usd": round(total_monthly_surcharge * 12.0, 2),
        "projected_12m_surcharge_usd": round(projected_12m_surcharge, 2),
        "clusters": clusters,
        "traps": traps,
    }


def render_markdown(report: Dict[str, Any], site_url: str, c29: str = "", c149: str = "") -> str:
    clean_site = site_url.rstrip("/")
    lines = [
        "## EKSGuard — Kubernetes 6x Extended Support Tax Audit ($438/mo vs $73/mo)",
        "",
        f"- **Clusters Detected**: `{report['clusters_detected']}` (Billing Extended NOW: `{report['clusters_billing_extended_now']}` | Expiring <=120d: `{report['clusters_expiring_within_120d']}`)",
        f"- **Active Extended Support Surcharge**: **`${report['current_monthly_surcharge_usd']:,.0f}/month` (`${report['current_annual_surcharge_usd']:,.0f}/year`)**",
        f"- **Silent Terraform / Add-on Traps**: `{len(report['traps'])}`",
        "",
    ]
    if report["clusters"]:
        lines.append("| File:Line | Cloud | Version | Billing Status | Extra Tax / Yr | Required Sequential Upgrade Path |")
        lines.append("| --- | --- | --- | --- | ---: | --- |")
        for c in report["clusters"][:40]:
            path_str = " -> ".join(c["sequential_upgrade_path"])
            lines.append(
                f"| `{c['file']}:{c['line']}` | {c['cloud']} | `{c['version']}` | **{c['status']}** | `${c['annual_surcharge_usd']:,.0f}` | `{path_str}` |"
            )
        lines.append("")
    if report["traps"]:
        lines.append("### Silent IaC & Add-On Compatibility Traps")
        lines.append("")
        for t in report["traps"][:25]:
            lines.append(f"- `{t['file']}:{t['line']}` **`{t['trap_id']}`**: {t['message']}")
        lines.append("")

    lines.append("### Next Step: Generate Terraform `STANDARD` Support Patches & Sequential Upgrade Plan")
    lines.append(f"- Free air-gapped 6x tax calculator & HCL patch preview (`CSP default-src 'none'`): {clean_site}/")
    if c29:
        lines.append(f"- **EKSGuard Pro Upgrade & FinOps CLI ($29 one-time — pays back in 2.4 days)**: {c29}")
    if c149:
        lines.append(f"- **EKSGuard Multi-Cluster Platform & Agency Pack ($149 one-time)**: {c149}")
    return "\n".join(lines) + "\n"


def parse_args(argv: List[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Air-gapped Kubernetes EKS/GKE/AKS 6x Extended Support Tax auditor")
    p.add_argument("--path", default=".")
    p.add_argument("--fail-on-surcharge", action="store_true", help="Exit 1 if any cluster is billing extended support or expiring <=120d")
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
    if args.fail_on_surcharge and (rep["clusters_billing_extended_now"] > 0 or rep["clusters_expiring_within_120d"] > 0):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
