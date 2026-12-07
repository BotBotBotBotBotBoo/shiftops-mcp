#!/usr/bin/env python3
"""
ShiftOps Infra 2027 Auditor (audit_infra_2027.py)

Zero external dependencies (Python 3 stdlib only). Zero outbound network calls.
Detects Q1 2027 infrastructure & API cutoffs carrying direct financial surcharges
or hard HTTP 400/403 outages:
  1. Kubernetes 1.34 (already EOL) & 1.35 (EOL 2027-02-28) — triggers AWS EKS
     Extended Support surcharge ($0.60/hr = $438/mo = $5,256/yr per cluster).
  2. PostgreSQL 11 Extended Support EOL on AWS RDS & Azure (2027-03-31).
  3. Slack Web API GET/HEAD requests with a request body (2027-02-17 -> HTTP 400/403).
"""

from __future__ import annotations

import datetime
import os
import pathlib
import re
from typing import Any, Dict, List, Optional


SCAN_EXTENSIONS = {
    ".tf", ".tfvars", ".yaml", ".yml", ".json", ".toml",
    ".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".rb", ".sh",
}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".terraform", "vendor"}

INFRA_RULES: List[Dict[str, Any]] = [
    {
        "id": "K8S_134_135_EKS_SURCHARGE",
        "vendor": "Kubernetes / AWS EKS / GKE / AKS",
        "pattern": re.compile(
            r"""(?:kubernetes_version|cluster_version|k8s_version|eks_version)\s*[:=]\s*["']?(?:v?1\.(?:34|35)(?:\.\d+)?)["']?""",
            re.IGNORECASE,
        ),
        "cutoff": "2027-02-28",
        "severity": "HIGH",
        "financial_impact": "AWS EKS Extended Support adds $0.60/hr ($5,256/yr per cluster) past standard support.",
        "replacement": "Upgrade sequentially one minor version at a time toward Kubernetes 1.36 / 1.37.",
    },
    {
        "id": "POSTGRES_11_EXTENDED_EOL",
        "vendor": "AWS RDS / Azure PostgreSQL",
        "pattern": re.compile(
            r"""(?:postgres:11(?:\.\d+)?|engine_version\s*[:=]\s*["']11(?:\.\d+)?["']|POSTGRES_VERSION\s*=\s*["']?11(?:\.\d+)?["']?)""",
            re.IGNORECASE,
        ),
        "cutoff": "2027-03-31",
        "severity": "HIGH",
        "financial_impact": "Extended support ends March 31, 2027 on AWS RDS and Azure.",
        "replacement": "Upgrade to PostgreSQL 16 or 17 before March 31, 2027.",
    },
    {
        "id": "SLACK_GET_WITH_BODY",
        "vendor": "Slack Web API",
        "pattern": re.compile(
            r"""(?:requests\.(?:get|head)\([^\n]*slack\.com/api/[^\n]*(?:json|data)\s*=|slack\.com/api/[^\n]*method\s*[:=]\s*["'](?:GET|HEAD)["'][^\n]*(?:body|json|data)\s*[:=])""",
            re.IGNORECASE,
        ),
        "cutoff": "2027-02-17",
        "severity": "CRITICAL",
        "financial_impact": "Slack rejects GET/HEAD with body starting Feb 17, 2027 (HTTP 400 / CloudFront 403).",
        "replacement": "Switch to HTTP POST or move parameters into query string.",
    },
]


def days_until(date_str: str, today: Optional[datetime.date] = None) -> int:
    ref = today or datetime.date.today()
    return (datetime.date.fromisoformat(date_str) - ref).days


def audit_infra(root: pathlib.Path, today: Optional[datetime.date] = None) -> Dict[str, Any]:
    files: List[pathlib.Path] = []
    if root.is_file():
        files = [root]
    else:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            base = pathlib.Path(dirpath)
            for fn in sorted(filenames):
                p = base / fn
                if p.is_file() and (p.suffix.lower() in SCAN_EXTENSIONS or p.name.startswith("Dockerfile")):
                    try:
                        if p.stat().st_size <= 2_000_000:
                            files.append(p)
                    except OSError:
                        pass

    findings: List[Dict[str, Any]] = []
    eks_clusters = 0
    for fp in files:
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(fp.relative_to(root)) if root.is_dir() else fp.name
        for lineno, line in enumerate(text.splitlines(), start=1):
            for rule in INFRA_RULES:
                if rule["pattern"].search(line):
                    if rule["id"] == "K8S_134_135_EKS_SURCHARGE":
                        eks_clusters += 1
                    findings.append(
                        {
                            "file": rel,
                            "line": lineno,
                            "rule_id": rule["id"],
                            "vendor": rule["vendor"],
                            "cutoff": rule["cutoff"],
                            "days_remaining": days_until(rule["cutoff"], today),
                            "severity": rule["severity"],
                            "financial_impact": rule["financial_impact"],
                            "replacement": rule["replacement"],
                            "snippet": line.strip()[:100],
                        }
                    )

    return {
        "files_scanned": len(files),
        "total_findings": len(findings),
        "estimated_annual_eks_surcharge_usd": eks_clusters * 5256,
        "findings": findings,
    }
