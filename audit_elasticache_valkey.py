#!/usr/bin/env python3
"""
ValkeyShift — Air-Gapped AWS ElastiCache (Redis OSS -> Valkey) & OpenSearch Extended Support Auditor

Zero external dependencies (Python 3 stdlib only). Zero outbound network calls.
Audits Terraform HCL (.tf / .tfvars) for:
  1. aws_elasticache_replication_group / aws_elasticache_cluster / aws_elasticache_serverless_cache
     - Redis OSS 4 & 5: Actively billing +80% Extended Support surcharge since 2026-02-01 (+160% Y3).
     - Redis OSS 6    : Standard support ends 2027-01-31 -> +80% surcharge starts 2027-02-01!
     - Redis OSS 7    : Instant 20% node cost reduction (33% Serverless) by switching in-place to Valkey 8.
  2. aws_opensearch_domain / aws_elasticsearch_domain
     - Elasticsearch 1.5-7.8 (except 5.6) & OpenSearch 1.0-1.2 / 2.3-2.9: +100% (2x instance cost) since 2026-11-07!
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import pathlib
import re
import sys
from typing import Any, Dict, List, Optional


DEFAULT_SITE_URL = "https://botbotbotbotbotboo.github.io/elasticache-valkey-guard"
HOURS_PER_MONTH = 730.0
HOURS_PER_YEAR = 8760.0

SCAN_EXTENSIONS = {".tf", ".tfvars", ".hcl"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".terraform", "vendor"}

# Approximate US East On-Demand hourly prices per node (USD/hr, Nov 2026 AWS Price List baseline)
CACHE_NODE_HOURLY_USD: Dict[str, float] = {
    "micro": 0.017,
    "small": 0.034,
    "medium": 0.068,
    "large": 0.182,
    "xlarge": 0.364,
    "2xlarge": 0.728,
    "4xlarge": 1.456,
    "8xlarge": 2.912,
    "12xlarge": 4.368,
    "16xlarge": 5.824,
}

OPENSEARCH_NODE_HOURLY_USD: Dict[str, float] = {
    "small": 0.036,
    "medium": 0.073,
    "large": 0.167,
    "xlarge": 0.334,
    "2xlarge": 0.668,
    "4xlarge": 1.336,
    "8xlarge": 2.672,
    "12xlarge": 4.008,
    "16xlarge": 5.344,
}


def estimate_hourly(node_type: str, table: Dict[str, float], default: float) -> float:
    low = (node_type or "").lower()
    m = re.search(r"\.(\d*x?large|micro|small|medium)\b", low)
    if m and m.group(1) in table:
        return table[m.group(1)]
    return default


def parse_attr(body: str, names: List[str]) -> str:
    for nm in names:
        m = re.search(rf"""\b{re.escape(nm)}\s*=\s*"([^"]+)" """, body, re.VERBOSE)
        if m:
            return m.group(1).strip()
        m2 = re.search(rf"""\b{re.escape(nm)}\s*=\s*(true|false|\d+)""", body, re.IGNORECASE)
        if m2:
            return m2.group(1).strip().lower()
    return ""


def extract_hcl_blocks(text: str) -> List[Dict[str, Any]]:
    header_re = re.compile(
        r"""^\s*(resource|module)\s+"([^"]+)"(?:\s+"([^"]+)")?\s*\{""",
        re.MULTILINE,
    )
    allowed = {
        "aws_elasticache_replication_group",
        "aws_elasticache_cluster",
        "aws_elasticache_serverless_cache",
        "aws_opensearch_domain",
        "aws_elasticsearch_domain",
    }
    blocks: List[Dict[str, Any]] = []
    for m in header_re.finditer(text):
        kind = m.group(1)
        btype = m.group(2)
        bname = m.group(3) or btype
        if kind == "resource" and btype not in allowed:
            continue
        start_idx = m.end()
        depth = 1
        i = start_idx
        n = len(text)
        while i < n and depth > 0:
            ch = text[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1
        body = text[start_idx : i - 1]
        if kind == "module" and not re.search(
            r"elasticache|valkey|opensearch|node_type|engine_version", body, re.IGNORECASE
        ):
            continue
        if kind == "module" and not re.search(r"elasticache|redis|valkey|opensearch", body, re.IGNORECASE):
            continue
        lineno = text.count("\n", 0, m.start()) + 1
        blocks.append({"kind": kind, "type": btype, "name": bname, "line": lineno, "body": body})
    return blocks


def is_opensearch_extended(ver: str) -> bool:
    v = ver.strip().lower()
    m = re.search(r"(elasticsearch|opensearch)[_\s-]*(\d+)\.(\d+)", v)
    if not m:
        return False
    kind, maj, min_v = m.group(1), int(m.group(2)), int(m.group(3))
    if kind == "elasticsearch":
        if (maj, min_v) == (5, 6):
            return False
        return (maj, min_v) <= (7, 8)
    if kind == "opensearch":
        if maj == 1 and min_v <= 2:
            return True
        if maj == 2 and 3 <= min_v <= 9:
            return True
    return False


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
    ref = today or datetime.date.today()
    files = iter_files(root)
    findings: List[Dict[str, Any]] = []
    traps: List[Dict[str, Any]] = []

    for fp in files:
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        blocks = extract_hcl_blocks(text)
        if not blocks:
            continue
        rel = str(fp.relative_to(root)) if root.is_dir() else fp.name

        for blk in blocks:
            body = blk["body"]
            btype = blk["type"]
            res_id = f"{btype}.{blk['name']}"

            # OpenSearch / Elasticsearch 2x Extended Support check (effective 2026-11-07)
            if btype in {"aws_opensearch_domain", "aws_elasticsearch_domain"}:
                ver = parse_attr(body, ["engine_version", "elasticsearch_version"])
                if not ver:
                    continue
                inst = parse_attr(body, ["instance_type"]) or "r6g.large.search"
                cnt = int(parse_attr(body, ["instance_count"]) or "3")
                hr = estimate_hourly(inst, OPENSEARCH_NODE_HOURLY_USD, 0.167)
                base_annual = hr * cnt * HOURS_PER_YEAR
                if is_opensearch_extended(ver):
                    findings.append(
                        {
                            "file": rel,
                            "line": blk["line"],
                            "resource": res_id,
                            "service": "OpenSearch",
                            "engine": ver,
                            "node_type": inst,
                            "nodes": cnt,
                            "status": "OPENSEARCH_2X_BILLING_NOW",
                            "severity": "CRITICAL",
                            "active_annual_surcharge_usd": round(base_annual, 2),
                            "projected_annual_valkey_or_upgrade_savings_usd": round(base_annual, 2),
                            "recommended_target": "OpenSearch_2.17+",
                        }
                    )
                    traps.append(
                        {
                            "file": rel,
                            "line": blk["line"],
                            "trap_id": "OPENSEARCH_100PCT_SURCHARGE_NOW",
                            "message": f"{res_id} ({ver}) is paying +100% (2x instance price) Extended Support since 2026-11-07.",
                        }
                    )
                continue

            # ElastiCache Redis / Valkey check
            engine = (parse_attr(body, ["engine"]) or "redis").lower()
            if engine == "memcached":
                continue
            ver = parse_attr(body, ["engine_version", "major_engine_version"]) or ("7.1" if engine == "redis" else "8.0")
            node_type = parse_attr(body, ["node_type", "cache_node_type"]) or "cache.r7g.xlarge"
            num_groups = int(parse_attr(body, ["num_node_groups"]) or "0")
            replicas = int(parse_attr(body, ["replicas_per_node_group"]) or "0")
            num_clusters = int(parse_attr(body, ["num_cache_clusters", "num_cache_nodes"]) or "0")
            if num_groups > 0:
                nodes = num_groups * (1 + replicas)
            elif num_clusters > 0:
                nodes = num_clusters
            else:
                nodes = 2 if btype == "aws_elasticache_replication_group" else 1

            is_serverless = btype == "aws_elasticache_serverless_cache"
            base_annual = 3600.0 if is_serverless else estimate_hourly(node_type, CACHE_NODE_HOURLY_USD, 0.364) * nodes * HOURS_PER_YEAR
            major = int(ver.split(".")[0]) if ver and ver[0].isdigit() else 7

            if engine == "valkey":
                findings.append(
                    {
                        "file": rel,
                        "line": blk["line"],
                        "resource": res_id,
                        "service": "ElastiCache",
                        "engine": f"valkey {ver}",
                        "node_type": "serverless" if is_serverless else node_type,
                        "nodes": nodes,
                        "status": "VALKEY_OPTIMIZED",
                        "severity": "INFO",
                        "active_annual_surcharge_usd": 0.0,
                        "projected_annual_valkey_or_upgrade_savings_usd": 0.0,
                        "recommended_target": "valkey 8.0",
                    }
                )
                continue

            valkey_cut = base_annual * (0.33 if is_serverless else 0.20)
            surcharge_active = 0.0
            surcharge_feb1 = 0.0
            if major in (4, 5):
                status = "REDIS_4_5_80PCT_BILLING_NOW"
                severity = "CRITICAL"
                surcharge_active = base_annual * 0.80
                total_savings = surcharge_active + valkey_cut
            elif major == 6:
                d_feb1 = (datetime.date(2027, 2, 1) - ref).days
                if d_feb1 <= 0:
                    status = "REDIS_6_80PCT_BILLING_NOW"
                    severity = "CRITICAL"
                    surcharge_active = base_annual * 0.80
                    total_savings = surcharge_active + valkey_cut
                else:
                    status = "REDIS_6_80PCT_STARTS_2027_02_01"
                    severity = "HIGH"
                    surcharge_feb1 = base_annual * 0.80
                    total_savings = surcharge_feb1 + valkey_cut
            else:
                status = "REDIS_7_VALKEY_20PCT_SAVINGS_READY"
                severity = "MEDIUM"
                total_savings = valkey_cut

            findings.append(
                {
                    "file": rel,
                    "line": blk["line"],
                    "resource": res_id,
                    "service": "ElastiCache",
                    "engine": f"redis {ver}",
                    "node_type": "serverless" if is_serverless else node_type,
                    "nodes": nodes,
                    "status": status,
                    "severity": severity,
                    "active_annual_surcharge_usd": round(surcharge_active, 2),
                    "projected_annual_valkey_or_upgrade_savings_usd": round(total_savings, 2),
                    "recommended_target": "valkey 8.0",
                }
            )

            pg = parse_attr(body, ["parameter_group_name"])
            if pg and "redis" in pg.lower():
                traps.append(
                    {
                        "file": rel,
                        "line": blk["line"],
                        "trap_id": "VALKEY_PARAM_GROUP_SWAP_REQUIRED",
                        "message": f"{res_id} uses parameter_group_name='{pg}'; switching engine='valkey' requires a valkey8/valkey7 parameter group (keep .cluster.on if cluster mode is enabled).",
                    }
                )
            if parse_attr(body, ["apply_immediately"]) != "true" and btype == "aws_elasticache_replication_group":
                traps.append(
                    {
                        "file": rel,
                        "line": blk["line"],
                        "trap_id": "ELASTICACHE_DEFERRED_APPLY_DRIFT",
                        "message": f"{res_id} omits apply_immediately = true; Terraform engine='redis'->'valkey' changes may defer silently until maintenance window (provider-aws #44632).",
                    }
                )

    active_yr = sum(f["active_annual_surcharge_usd"] for f in findings)
    savings_yr = sum(f["projected_annual_valkey_or_upgrade_savings_usd"] for f in findings)
    critical_or_high = [f for f in findings if f["severity"] in {"CRITICAL", "HIGH"}]

    return {
        "files_scanned": len(files),
        "resources_detected": len(findings),
        "critical_or_high_count": len(critical_or_high),
        "active_annual_surcharge_usd": round(active_yr, 2),
        "projected_annual_savings_with_valkey_usd": round(savings_yr, 2),
        "findings": findings,
        "traps": traps,
    }


def render_markdown(report: Dict[str, Any], site_url: str, c29: str = "", c69: str = "", c149: str = "") -> str:
    clean_site = site_url.rstrip("/")
    lines = [
        "## ValkeyShift — AWS ElastiCache (+80% Redis Tax / -20% Valkey) & OpenSearch 2x Auditor",
        "",
        f"- **Resources Audited**: `{report['resources_detected']}` (Critical/High: `{report['critical_or_high_count']}`)",
        f"- **Active Extended Support Surcharge NOW**: **`${report['active_annual_surcharge_usd']:,.0f}/year`**",
        f"- **Annual Savings by Switching to Valkey 8 / Upgrading**: **`${report['projected_annual_savings_with_valkey_usd']:,.0f}/year`**",
        f"- **Terraform Migration Traps**: `{len(report['traps'])}`",
        "",
    ]
    if report["findings"]:
        lines.append("| File:Line | Resource | Engine | Nodes | Status | Annual Savings | Target |")
        lines.append("| --- | --- | --- | --- | --- | ---: | --- |")
        for f in report["findings"][:40]:
            lines.append(
                f"| `{f['file']}:{f['line']}` | `{f['resource']}` | `{f['engine']}` | `{f['nodes']}x {f['node_type']}` | **{f['status']}** | `${f['projected_annual_valkey_or_upgrade_savings_usd']:,.0f}` | `{f['recommended_target']}` |"
            )
        lines.append("")
    if report["traps"]:
        lines.append("### Terraform Valkey & OpenSearch Upgrade Traps")
        lines.append("")
        for t in report["traps"][:25]:
            lines.append(f"- `{t['file']}:{t['line']}` **`{t['trap_id']}`**: {t['message']}")
        lines.append("")

    lines.append("### Next Step: Generate In-Place Valkey 8 HCL Patches, Rollback Snapshots & FinOps CSV")
    lines.append(f"- Free air-gapped ElastiCache +80% / Valkey -20% calculator (`CSP default-src 'none'`): {clean_site}/")
    if c29:
        lines.append(f"- **ValkeyShift Pro CLI ($29 one-time)**: {c29}")
    if c69:
        lines.append(f"- **AWS Extended Support FinOps Trifecta Bundle — EKS + RDS + ValkeyShift ($69 one-time, 3 ZIPs)**: {c69}")
    if c149:
        lines.append(f"- **ValkeyShift Multi-Account FinOps & Platform Pack ($149 one-time)**: {c149}")
    return "\n".join(lines) + "\n"


def parse_args(argv: List[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Air-gapped AWS ElastiCache Redis->Valkey & OpenSearch 2x Extended Support auditor")
    p.add_argument("--path", default=".")
    p.add_argument("--fail-on-surcharge", action="store_true")
    p.add_argument("--json-out", default="")
    p.add_argument("--summary-out", default="")
    p.add_argument("--site-url", default=DEFAULT_SITE_URL)
    p.add_argument("--checkout-29", default="")
    p.add_argument("--checkout-69", default="")
    p.add_argument("--checkout-149", default="")
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    target = pathlib.Path(args.path).resolve()
    if not target.exists():
        print(f"Error: path not found: {target}", file=sys.stderr)
        return 2
    rep = audit_directory(target)
    md = render_markdown(rep, args.site_url, args.checkout_29, args.checkout_69, args.checkout_149)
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
    if args.fail_on_surcharge and rep["critical_or_high_count"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
