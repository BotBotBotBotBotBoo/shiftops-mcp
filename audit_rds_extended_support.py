#!/usr/bin/env python3
"""
RDSGuard — Air-Gapped AWS RDS / Aurora & Azure PostgreSQL Extended Support vCPU Tax Auditor

Zero external dependencies (Python 3 stdlib only). Zero outbound network calls.
Parses Terraform HCL (.tf / .tfvars) for aws_db_instance, aws_rds_cluster,
terraform-aws-modules/rds/aws, and azurerm_postgresql_flexible_server resources,
resolves exact vCPU counts from instance_class x Multi-AZ standby multiplier,
and calculates active & imminent Extended Support surcharges:
  - AWS RDS/Aurora Years 1-2: $0.10/vCPU-hr = $876/vCPU/year (NOT discounted by RIs)
  - AWS RDS/Aurora Year 3   : $0.20/vCPU-hr = $1,752/vCPU/year (Multi-AZ bills 2x!)
  - Azure PostgreSQL Flex   : $613.20/vCore/year (PG 11-13 now; PG 14 on 2027-02-01)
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


DEFAULT_SITE_URL = "https://botbotbotbotbotboo.github.io/rds-extended-support-guard"
HOURS_PER_MONTH = 730.0
HOURS_PER_YEAR = 8760.0
AZURE_VCORE_ANNUAL = 613.20

SCAN_EXTENSIONS = {".tf", ".tfvars", ".hcl"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".terraform", "vendor"}

# Verified US East list pricing & lifecycle calendar (as of Dec 2026)
AWS_RDS_CALENDAR: Dict[Tuple[str, str], Dict[str, Any]] = {
    ("mysql", "5.7"): {
        "standard_end": "2024-02-29",
        "y3_start": "2026-03-01",
        "extended_end": "2029-06-30",
        "target_lts": "8.4",
        "upgrade_path": ["5.7", "8.0", "8.4"],
    },
    ("mysql", "8.0"): {
        "standard_end": "2026-07-31",
        "y3_start": "2028-08-01",
        "extended_end": "2029-07-31",
        "target_lts": "8.4",
        "upgrade_path": ["8.0", "8.4"],
    },
    ("mysql", "8.4"): {
        "standard_end": "2029-07-31",
        "y3_start": "2031-08-01",
        "extended_end": "2032-07-31",
        "target_lts": "8.4",
        "upgrade_path": ["8.4"],
    },
    ("postgres", "11"): {
        "standard_end": "2024-02-29",
        "y3_start": "2026-04-01",
        "extended_end": "2027-03-31",
        "target_lts": "16",
        "upgrade_path": ["11", "16"],
    },
    ("postgres", "12"): {
        "standard_end": "2025-02-28",
        "y3_start": "2027-03-01",
        "extended_end": "2028-02-29",
        "target_lts": "16",
        "upgrade_path": ["12", "16"],
    },
    ("postgres", "13"): {
        "standard_end": "2026-02-28",
        "y3_start": "2028-03-01",
        "extended_end": "2029-02-28",
        "target_lts": "16",
        "upgrade_path": ["13", "16"],
    },
    ("postgres", "14"): {
        "standard_end": "2027-02-28",
        "y3_start": "2029-03-01",
        "extended_end": "2030-02-28",
        "target_lts": "16",
        "upgrade_path": ["14", "16"],
    },
    ("postgres", "15"): {
        "standard_end": "2028-02-29",
        "y3_start": "2030-03-01",
        "extended_end": "2031-02-28",
        "target_lts": "16",
        "upgrade_path": ["15"],
    },
    ("postgres", "16"): {
        "standard_end": "2029-02-28",
        "y3_start": "2031-03-01",
        "extended_end": "2032-02-28",
        "target_lts": "16",
        "upgrade_path": ["16"],
    },
    ("postgres", "17"): {
        "standard_end": "2030-02-28",
        "y3_start": "2032-03-01",
        "extended_end": "2033-02-28",
        "target_lts": "17",
        "upgrade_path": ["17"],
    },
}

SIZE_TO_VCPU: Dict[str, int] = {
    "micro": 2,
    "small": 2,
    "medium": 2,
    "large": 2,
    "xlarge": 4,
    "2xlarge": 8,
    "3xlarge": 12,
    "4xlarge": 16,
    "6xlarge": 24,
    "8xlarge": 32,
    "10xlarge": 40,
    "12xlarge": 48,
    "16xlarge": 64,
    "24xlarge": 96,
    "32xlarge": 128,
    "48xlarge": 192,
}


def resolve_vcpus(instance_class: str) -> int:
    if not instance_class:
        return 2
    low = instance_class.lower().strip()
    # AWS format: db.r6g.4xlarge / db.m6i.2xlarge / db.t4g.medium
    m = re.search(r"\.(\d*x?large|micro|small|medium)\b", low)
    if m and m.group(1) in SIZE_TO_VCPU:
        return SIZE_TO_VCPU[m.group(1)]
    # Azure format: GP_Standard_D4s_v3 / MO_Standard_E16ds_v4 / B_Standard_B2s
    am = re.search(r"_(?:b|d|e|f)(\d+)", low)
    if am:
        return max(1, int(am.group(1)))
    # GCP Cloud SQL format: db-custom-8-32768 / db-n1-standard-4 / db-perf-optimized-N-16
    gm = re.search(r"db-custom-(\d+)-", low)
    if gm:
        return max(1, int(gm.group(1)))
    gm2 = re.search(r"db-(?:n1-(?:standard|highmem)|perf-optimized-n)-(\d+)\b", low)
    if gm2:
        return max(1, int(gm2.group(1)))
    return 2


def normalize_engine(raw_engine: str) -> str:
    low = raw_engine.lower().strip()
    if "postgres" in low:
        return "postgres"
    if "mysql" in low:
        return "mysql"
    return low


def normalize_major(engine: str, version: str) -> str:
    clean = version.strip().lstrip("v")
    parts = clean.split(".")
    if engine == "mysql":
        if len(parts) >= 2:
            # Aurora MySQL 2.x -> MySQL 5.7; Aurora MySQL 3.x -> MySQL 8.0
            if parts[0] == "2":
                return "5.7"
            if parts[0] == "3":
                return "8.0"
            return f"{parts[0]}.{parts[1]}"
        return clean
    if engine == "postgres":
        return parts[0]
    return clean


def extract_hcl_blocks(text: str) -> List[Dict[str, Any]]:
    """Lightweight brace-balanced HCL block extractor for RDS/Aurora/Azure PG/GCP Cloud SQL resources & modules."""
    header_re = re.compile(
        r"""^\s*(resource|module)\s+"([^"]+)"(?:\s+"([^"]+)")?\s*\{""",
        re.MULTILINE,
    )
    blocks: List[Dict[str, Any]] = []
    for m in header_re.finditer(text):
        kind = m.group(1)
        btype = m.group(2)
        bname = m.group(3) or btype
        if kind == "resource" and btype not in {
            "aws_db_instance",
            "aws_rds_cluster",
            "azurerm_postgresql_flexible_server",
            "google_sql_database_instance",
        }:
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
            r"terraform-aws-modules/rds|rds-aurora|engine_version", body, re.IGNORECASE
        ):
            continue
        lineno = text.count("\n", 0, m.start()) + 1
        blocks.append(
            {
                "kind": kind,
                "type": btype,
                "name": bname,
                "line": lineno,
                "body": body,
            }
        )
    return blocks


def parse_attr(body: str, names: List[str]) -> str:
    for nm in names:
        m = re.search(rf"""\b{re.escape(nm)}\s*=\s*"([^"]+)" """, body, re.VERBOSE)
        if m:
            return m.group(1).strip()
        m2 = re.search(rf"""\b{re.escape(nm)}\s*=\s*(true|false|\d+)""", body, re.IGNORECASE)
        if m2:
            return m2.group(1).strip().lower()
    return ""


def classify_db(
    cloud: str,
    engine: str,
    major: str,
    vcpus_per_node: int,
    multi_az: bool,
    disabled_opt_out: bool,
    today: datetime.date,
) -> Dict[str, Any]:
    billed_vcpus = vcpus_per_node * (2 if multi_az else 1)

    if cloud == "AZURE":
        if major in {"11", "12", "13"}:
            status = "AZURE_EXTENDED_BILLING_NOW"
            severity = "CRITICAL"
            annual_usd = billed_vcpus * AZURE_VCORE_ANNUAL
            monthly_usd = annual_usd / 12.0
            std_end = "2026-02-01"
        elif major == "14":
            std_end = "2027-02-01"
            d = (datetime.date.fromisoformat(std_end) - today).days
            status = "AZURE_EXTENDED_BILLING_NOW" if d <= 0 else "STANDARD_EXPIRING_SOON"
            severity = "CRITICAL" if d <= 0 else "HIGH"
            annual_usd = billed_vcpus * AZURE_VCORE_ANNUAL if d <= 0 else 0.0
            monthly_usd = annual_usd / 12.0
        else:
            status = "STANDARD_OK"
            severity = "INFO"
            annual_usd = 0.0
            monthly_usd = 0.0
            std_end = "2028-11-01"
        return {
            "status": status,
            "severity": severity,
            "standard_end": std_end,
            "y3_start": "N/A",
            "rate_per_vcpu_hr_usd": round(AZURE_VCORE_ANNUAL / HOURS_PER_YEAR, 4) if annual_usd > 0 else 0.0,
            "billed_vcpus": billed_vcpus,
            "monthly_surcharge_usd": round(monthly_usd, 2),
            "annual_surcharge_usd": round(annual_usd, 2),
            "projected_12m_surcharge_usd": round(annual_usd if annual_usd > 0 else (billed_vcpus * AZURE_VCORE_ANNUAL if status == "STANDARD_EXPIRING_SOON" else 0.0), 2),
            "target_lts": "16",
            "upgrade_path": [major, "16"] if major != "16" else [major],
        }

    if cloud == "GCP":
        gcp_cal = {
            ("mysql", "5.7"): ("2025-05-01", "2027-02-01", "8.4", ["5.7", "8.0", "8.4"]),
            ("mysql", "8.0"): ("2027-01-01", "2029-01-01", "8.4", ["8.0", "8.4"]),
            ("postgres", "11"): ("2025-05-01", "2027-02-01", "16", ["11", "16"]),
            ("postgres", "12"): ("2025-05-01", "2027-02-01", "16", ["12", "16"]),
            ("postgres", "13"): ("2026-05-01", "2028-05-01", "16", ["13", "16"]),
            ("postgres", "14"): ("2027-05-01", "2029-05-01", "16", ["14", "16"]),
        }
        ginfo = gcp_cal.get((engine, major))
        if not ginfo:
            return {
                "status": "STANDARD_OK",
                "severity": "INFO",
                "standard_end": "2028-11-01",
                "y3_start": "N/A",
                "rate_per_vcpu_hr_usd": 0.0,
                "billed_vcpus": billed_vcpus,
                "monthly_surcharge_usd": 0.0,
                "annual_surcharge_usd": 0.0,
                "projected_12m_surcharge_usd": 0.0,
                "target_lts": "8.4" if engine == "mysql" else "16",
                "upgrade_path": [major],
            }
        paid_from, y3_dt, tgt, upath = ginfo
        d_paid = (datetime.date.fromisoformat(paid_from) - today).days
        d_y3 = (datetime.date.fromisoformat(y3_dt) - today).days
        if d_y3 <= 0:
            status, sev, rate = "GCP_EXTENDED_Y3_BILLING_NOW", "CRITICAL", 0.20
        elif d_paid <= 0:
            status = "GCP_EXTENDED_DOUBLING_FEB_2027" if d_y3 <= 120 else "GCP_EXTENDED_BILLING_NOW"
            sev, rate = "CRITICAL", 0.10
        elif d_paid <= 120:
            status, sev, rate = "STANDARD_EXPIRING_SOON", "HIGH", 0.0
        else:
            status, sev, rate = "STANDARD_OK", "INFO", 0.0
        mo = billed_vcpus * rate * HOURS_PER_MONTH
        yr = billed_vcpus * rate * HOURS_PER_YEAR
        proj = yr if yr > 0 else (billed_vcpus * 0.10 * HOURS_PER_YEAR if status == "STANDARD_EXPIRING_SOON" else 0.0)
        return {
            "status": status,
            "severity": sev,
            "standard_end": paid_from,
            "y3_start": y3_dt,
            "rate_per_vcpu_hr_usd": rate,
            "billed_vcpus": billed_vcpus,
            "monthly_surcharge_usd": round(mo, 2),
            "annual_surcharge_usd": round(yr, 2),
            "projected_12m_surcharge_usd": round(proj, 2),
            "target_lts": tgt,
            "upgrade_path": upath,
        }

    cal = AWS_RDS_CALENDAR.get((engine, major))
    if not cal:
        return {
            "status": "UNKNOWN_VERSION",
            "severity": "INFO",
            "standard_end": "unknown",
            "y3_start": "unknown",
            "rate_per_vcpu_hr_usd": 0.0,
            "billed_vcpus": billed_vcpus,
            "monthly_surcharge_usd": 0.0,
            "annual_surcharge_usd": 0.0,
            "projected_12m_surcharge_usd": 0.0,
            "target_lts": "latest",
            "upgrade_path": [major],
        }

    d_std = (datetime.date.fromisoformat(cal["standard_end"]) - today).days
    d_y3 = (datetime.date.fromisoformat(cal["y3_start"]) - today).days

    if d_y3 <= 0:
        status = "EXTENDED_YEAR3_BILLING_NOW"
        severity = "CRITICAL"
        rate_hr = 0.20
    elif d_std <= 0:
        if d_y3 <= 120:
            status = "EXTENDED_DOUBLING_TO_Y3_SOON"
        else:
            status = "EXTENDED_Y1_Y2_BILLING_NOW"
        severity = "CRITICAL"
        rate_hr = 0.10
    elif d_std <= 120:
        status = "STANDARD_EXPIRING_SOON"
        severity = "HIGH"
        rate_hr = 0.0
    else:
        status = "STANDARD_OK"
        severity = "INFO"
        rate_hr = 0.0

    monthly_usd = billed_vcpus * rate_hr * HOURS_PER_MONTH
    annual_usd = billed_vcpus * rate_hr * HOURS_PER_YEAR

    # Projected 12m surcharge accounts for upcoming PG 14 start or PG 12 Year-3 doubling
    if status == "EXTENDED_DOUBLING_TO_Y3_SOON":
        projected_12m = billed_vcpus * (0.10 * 3.0 + 0.20 * 9.0) * HOURS_PER_MONTH
    elif status == "STANDARD_EXPIRING_SOON" and not disabled_opt_out:
        projected_12m = billed_vcpus * 0.10 * 9.0 * HOURS_PER_MONTH
    else:
        projected_12m = annual_usd

    return {
        "status": status,
        "severity": severity,
        "standard_end": cal["standard_end"],
        "y3_start": cal["y3_start"],
        "rate_per_vcpu_hr_usd": rate_hr,
        "billed_vcpus": billed_vcpus,
        "monthly_surcharge_usd": round(monthly_usd, 2),
        "annual_surcharge_usd": round(annual_usd, 2),
        "projected_12m_surcharge_usd": round(projected_12m, 2),
        "target_lts": cal["target_lts"],
        "upgrade_path": cal["upgrade_path"],
    }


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
    databases: List[Dict[str, Any]] = []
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
            if blk["type"] == "azurerm_postgresql_flexible_server":
                cloud = "AZURE"
            elif blk["type"] == "google_sql_database_instance":
                cloud = "GCP"
            else:
                cloud = "AWS"

            if cloud == "GCP":
                db_ver = parse_attr(body, ["database_version"]).upper()
                if not db_ver:
                    continue
                if db_ver.startswith("MYSQL_"):
                    raw_engine = "mysql"
                    raw_ver = db_ver.replace("MYSQL_", "").replace("_", ".")
                elif db_ver.startswith("POSTGRES_"):
                    raw_engine = "postgres"
                    raw_ver = db_ver.replace("POSTGRES_", "").replace("_", ".")
                else:
                    continue
            else:
                raw_engine = "postgres" if cloud == "AZURE" else parse_attr(body, ["engine"])
                raw_ver = parse_attr(body, ["engine_version", "version"])
                if not raw_ver:
                    continue
                if not raw_engine:
                    raw_engine = "mysql" if "." in raw_ver and raw_ver.startswith(("5.", "8.")) else "postgres"

            engine = normalize_engine(raw_engine)
            if engine not in {"mysql", "postgres"}:
                continue
            major = normalize_major(engine, raw_ver)
            inst_class = parse_attr(body, ["instance_class", "sku_name", "tier"]) or "db.m6g.large"
            vcpus = resolve_vcpus(inst_class)
            multi_az = (
                parse_attr(body, ["multi_az"]) == "true"
                or blk["type"] == "aws_rds_cluster"
                or parse_attr(body, ["availability_type"]).upper() == "REGIONAL"
            )
            lifecycle = parse_attr(body, ["engine_lifecycle_support"])
            disabled_opt_out = lifecycle == "open-source-rds-extended-support-disabled"

            info = classify_db(cloud, engine, major, vcpus, multi_az, disabled_opt_out, ref)
            databases.append(
                {
                    "file": rel,
                    "line": blk["line"],
                    "resource": f"{blk['type']}.{blk['name']}",
                    "cloud": cloud,
                    "engine": engine,
                    "engine_version": raw_ver,
                    "major": major,
                    "instance_class": inst_class,
                    "vcpus_per_node": vcpus,
                    "multi_az": multi_az,
                    "engine_lifecycle_support": lifecycle or "(unset -> EXTENDED default)",
                    **info,
                }
            )

            if cloud == "AWS" and not disabled_opt_out:
                traps.append(
                    {
                        "file": rel,
                        "line": blk["line"],
                        "trap_id": "RDS_SILENT_EXTENDED_DEFAULT",
                        "message": f"{blk['type']}.{blk['name']} omits engine_lifecycle_support = \"open-source-rds-extended-support-disabled\"; AWS enrolls it automatically at end of standard support.",
                    }
                )
            if cloud == "AWS" and info["annual_surcharge_usd"] > 0:
                traps.append(
                    {
                        "file": rel,
                        "line": blk["line"],
                        "trap_id": "RDS_IMMUTABLE_ENROLLMENT_TRAP",
                        "message": f"{blk['type']}.{blk['name']} ({engine} {major}) is already in Extended Support; toggling engine_lifecycle_support in-place does NOT opt out on existing instances (provider-aws #44552/#51081). Must run major version upgrade to {info['target_lts']}.",
                    }
                )
            if engine == "mysql" and major == "5.7":
                traps.append(
                    {
                        "file": rel,
                        "line": blk["line"],
                        "trap_id": "MYSQL_57_TO_80_STILL_BILLED",
                        "message": f"{blk['type']}.{blk['name']} on MySQL 5.7: upgrading to MySQL 8.0 does NOT stop Extended Support (8.0 left standard support 2026-07-31). Must perform two-step upgrade 5.7 -> 8.0 -> 8.4.",
                    }
                )
            if info["status"] == "EXTENDED_DOUBLING_TO_Y3_SOON":
                traps.append(
                    {
                        "file": rel,
                        "line": blk["line"],
                        "trap_id": "PG_12_YEAR3_DOUBLING_SOON",
                        "message": f"{blk['type']}.{blk['name']} on PostgreSQL 12 doubles from $0.10 to $0.20/vCPU-hr ($1,752/vCPU/yr) on 2027-03-01.",
                    }
                )

    billing_now = [d for d in databases if d["monthly_surcharge_usd"] > 0]
    expiring_soon = [d for d in databases if d["status"] == "STANDARD_EXPIRING_SOON"]
    total_mo = sum(d["monthly_surcharge_usd"] for d in databases)
    total_yr = sum(d["annual_surcharge_usd"] for d in databases)
    proj_12m = sum(d["projected_12m_surcharge_usd"] for d in databases)

    return {
        "files_scanned": len(files),
        "databases_detected": len(databases),
        "databases_billing_extended_now": len(billing_now),
        "databases_expiring_within_120d": len(expiring_soon),
        "current_monthly_surcharge_usd": round(total_mo, 2),
        "current_annual_surcharge_usd": round(total_yr, 2),
        "projected_12m_surcharge_usd": round(proj_12m, 2),
        "databases": databases,
        "traps": traps,
    }


def render_markdown(report: Dict[str, Any], site_url: str, c29: str = "", c149: str = "") -> str:
    clean_site = site_url.rstrip("/")
    lines = [
        "## RDSGuard — AWS RDS / Aurora & Azure PG Extended Support vCPU Tax Audit",
        "",
        f"- **Databases Detected**: `{report['databases_detected']}` (Billing NOW: `{report['databases_billing_extended_now']}` | Expiring <=120d: `{report['databases_expiring_within_120d']}`)",
        f"- **Active Extended Support Bleed**: **`${report['current_monthly_surcharge_usd']:,.0f}/month` (`${report['current_annual_surcharge_usd']:,.0f}/year`)**",
        f"- **Projected Next-12-Month Surcharge (incl. PG 14 & PG 12 Y3 Doubling)**: **`${report['projected_12m_surcharge_usd']:,.0f}/year`**",
        f"- **Silent Terraform & Upgrade Traps**: `{len(report['traps'])}`",
        "",
    ]
    if report["databases"]:
        lines.append("| File:Line | Resource | Engine | Class (Billed vCPUs) | Status | Active Tax / Yr | Upgrade Path |")
        lines.append("| --- | --- | --- | --- | --- | ---: | --- |")
        for d in report["databases"][:40]:
            maz = " Multi-AZ" if d["multi_az"] else ""
            path_str = " -> ".join(d["upgrade_path"])
            lines.append(
                f"| `{d['file']}:{d['line']}` | `{d['resource']}` | `{d['engine']} {d['major']}` | `{d['instance_class']}` (`{d['billed_vcpus']}`{maz}) | **{d['status']}** | `${d['annual_surcharge_usd']:,.0f}` | `{path_str}` |"
            )
        lines.append("")
    if report["traps"]:
        lines.append("### Critical Terraform & Major Upgrade Traps")
        lines.append("")
        for t in report["traps"][:25]:
            lines.append(f"- `{t['file']}:{t['line']}` **`{t['trap_id']}`**: {t['message']}")
        lines.append("")

    lines.append("### Next Step: Generate Blue/Green Upgrade Plans, FinOps CSV & CUR Billing Queries")
    lines.append(f"- Free air-gapped vCPU & Multi-AZ tax calculator (`CSP default-src 'none'`): {clean_site}/")
    if c29:
        lines.append(f"- **RDSGuard Pro FinOps & Blue/Green Upgrade CLI ($29 one-time)**: {c29}")
    if c149:
        lines.append(f"- **RDSGuard Multi-Account FinOps & Consultancy Pack ($149 one-time)**: {c149}")
    return "\n".join(lines) + "\n"


def parse_args(argv: List[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Air-gapped AWS RDS / Aurora & Azure PG Extended Support vCPU Tax auditor")
    p.add_argument("--path", default=".")
    p.add_argument("--fail-on-surcharge", action="store_true", help="Exit 1 if any DB is billing extended support or expiring <=120d")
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
    if args.fail_on_surcharge and (rep["databases_billing_extended_now"] > 0 or rep["databases_expiring_within_120d"] > 0):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
