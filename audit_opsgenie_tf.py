#!/usr/bin/env python3
"""
ShiftOps Opsgenie EOL Terraform Audit Engine (audit_opsgenie_tf.py)

Zero-dependency (Python 3 stdlib only), 100% air-gapped read-only HCL scanner.
Scans Terraform (*.tf) files for deprecated `opsgenie_*` resources ahead of the
April 5, 2027 Atlassian Opsgenie full shutdown, maps each resource to its
official `atlassian-operations_*` target and required Terraform 1.5+ composite
import ID format, and flags Jira Service Management (JSM) tier traps.

Designed to run locally or as a zero-network GitHub Marketplace Action.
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


EOL_DATE = datetime.date(2027, 4, 5)

# Official 16 Atlassian Opsgenie -> atlassian-operations Terraform mappings
RESOURCE_MAP: Dict[str, Dict[str, str]] = {
    "opsgenie_team": {
        "target": "atlassian-operations_team",
        "import_id": "<TEAM_ID>,<ORGANIZATION_ID>",
        "tier_warning": "",
    },
    "opsgenie_schedule": {
        "target": "atlassian-operations_schedule",
        "import_id": "<SCHEDULE_ID>",
        "tier_warning": "",
    },
    "opsgenie_schedule_rotation": {
        "target": "atlassian-operations_schedule_rotation",
        "import_id": "<ROTATION_ID>,<SCHEDULE_ID>",
        "tier_warning": "",
    },
    "opsgenie_escalation": {
        "target": "atlassian-operations_escalation",
        "import_id": "<ESCALATION_ID>,<TEAM_ID>",
        "tier_warning": "",
    },
    "opsgenie_api_integration": {
        "target": "atlassian-operations_api_integration",
        "import_id": "<INTEGRATION_ID>",
        "tier_warning": "Verify legacy Opsgenie API scripts and webhook endpoints after cutover.",
    },
    "opsgenie_email_integration": {
        "target": "atlassian-operations_email_integration",
        "import_id": "<INTEGRATION_ID>",
        "tier_warning": "",
    },
    "opsgenie_notification_rule": {
        "target": "atlassian-operations_notification_rule",
        "import_id": "<NOTIFICATION_RULE_ID>",
        "tier_warning": "",
    },
    "opsgenie_team_routing_rule": {
        "target": "atlassian-operations_routing_rule",
        "import_id": "<ROUTING_RULE_ID>,<TEAM_ID>",
        "tier_warning": "",
    },
    "opsgenie_alert_policy": {
        "target": "atlassian-operations_alert_policy",
        "import_id": "<ALERT_POLICY_ID>,<TEAM_ID> (team) OR <ALERT_POLICY_ID> (global)",
        "tier_warning": "Global vs team scope requires matching composite import ID format.",
    },
    "opsgenie_custom_role": {
        "target": "atlassian-operations_custom_role",
        "import_id": "<CUSTOM_ROLE_ID>",
        "tier_warning": "JSM TIER TRAP: Custom roles require JSM Premium or Enterprise (not Standard).",
    },
    "opsgenie_user_contact": {
        "target": "atlassian-operations_user_contact",
        "import_id": "<USER_CONTACT_ID>",
        "tier_warning": "Opsgenie-provided phone numbers must be ported to your own Twilio account.",
    },
    "opsgenie_notification_policy": {
        "target": "atlassian-operations_notification_policy",
        "import_id": "<NOTIFICATION_POLICY_ID>,<TEAM_ID>",
        "tier_warning": "",
    },
    "opsgenie_integration_action": {
        "target": "atlassian-operations_integration_action",
        "import_id": "<INTEGRATION_ACTION_ID>,<INTEGRATION_ID>",
        "tier_warning": "Actions and chat rules often require manual parity verification.",
    },
    "opsgenie_heartbeat": {
        "target": "atlassian-operations_heartbeat",
        "import_id": "<HEARTBEAT_NAME>,<TEAM_ID>",
        "tier_warning": "JSM TIER TRAP: Heartbeats require JSM Premium or Enterprise (not Standard).",
    },
    "opsgenie_maintenance": {
        "target": "atlassian-operations_maintenance",
        "import_id": "<MAINTENANCE_ID>,<TEAM_ID> (team) OR <MAINTENANCE_ID> (global)",
        "tier_warning": "",
    },
    "opsgenie_service": {
        "target": "atlassian-operations_service",
        "import_id": "<SERVICE_ID>",
        "tier_warning": "Services require JSM Premium/Enterprise service registry mapping.",
    },
}

RESOURCE_BLOCK_RE = re.compile(
    r'^\s*resource\s+"(opsgenie_[a-z0-9_]+)"\s+"([A-Za-z0-9_-]+)"\s*\{',
    re.MULTILINE,
)

SKIP_DIRS = {".git", ".terraform", "node_modules", "__pycache__", ".venv", "venv"}


def scan_terraform_dir(root: pathlib.Path, reference_date: Optional[datetime.date] = None) -> Dict[str, Any]:
    today = reference_date or datetime.date.today()
    days_left = (EOL_DATE - today).days

    findings: List[Dict[str, Any]] = []
    unmapped_types: Dict[str, int] = {}
    tier_traps: List[str] = []
    seen_traps: set[str] = set()
    files_scanned = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            if not fname.endswith(".tf"):
                continue
            fpath = pathlib.Path(dirpath) / fname
            files_scanned += 1
            text = fpath.read_text(encoding="utf-8", errors="replace")
            rel_path = fpath.relative_to(root).as_posix()

            for match in RESOURCE_BLOCK_RE.finditer(text):
                res_type = match.group(1)
                res_name = match.group(2)
                line_no = text.count("\n", 0, match.start()) + 1
                mapping = RESOURCE_MAP.get(res_type)
                if mapping:
                    warning = mapping["tier_warning"]
                    if warning and warning not in seen_traps:
                        seen_traps.add(warning)
                        tier_traps.append(warning)
                    findings.append(
                        {
                            "file": rel_path,
                            "line": line_no,
                            "source_type": res_type,
                            "resource_name": res_name,
                            "target_type": mapping["target"],
                            "import_id_format": mapping["import_id"],
                            "tier_warning": warning,
                            "mapped": True,
                        }
                    )
                else:
                    unmapped_types[res_type] = unmapped_types.get(res_type, 0) + 1
                    findings.append(
                        {
                            "file": rel_path,
                            "line": line_no,
                            "source_type": res_type,
                            "resource_name": res_name,
                            "target_type": "MANUAL_REVIEW_REQUIRED",
                            "import_id_format": "N/A",
                            "tier_warning": "No official 1:1 atlassian-operations Terraform resource mapping.",
                            "mapped": False,
                        }
                    )

    return {
        "eol_date": EOL_DATE.isoformat(),
        "days_until_eol": days_left,
        "files_scanned": files_scanned,
        "total_opsgenie_resources": len(findings),
        "mapped_count": sum(1 for f in findings if f["mapped"]),
        "unmapped_count": sum(1 for f in findings if not f["mapped"]),
        "unmapped_types": unmapped_types,
        "tier_traps": tier_traps,
        "findings": findings,
    }


def render_markdown_summary(report: Dict[str, Any], site_url: str) -> str:
    days = report["days_until_eol"]
    total = report["total_opsgenie_resources"]
    mapped = report["mapped_count"]
    unmapped = report["unmapped_count"]
    clean_url = site_url.rstrip("/")

    lines: List[str] = [
        "## ShiftOps Opsgenie Terraform EOL Audit",
        "",
        f"- **Opsgenie Full Shutdown**: `{report['eol_date']}` (**{days} days remaining**)",
        f"- **Terraform Files Scanned**: `{report['files_scanned']}`",
        f"- **Deprecated `opsgenie_*` Resources Found**: `{total}` (Mapped: `{mapped}` | Manual Review: `{unmapped}`)",
        "",
    ]

    if total == 0:
        lines.append("No deprecated `opsgenie_*` resources were detected in the scanned Terraform files.")
        return "\n".join(lines) + "\n"

    if report["tier_traps"]:
        lines.append("### Migration & JSM Tier Warnings")
        for trap in report["tier_traps"]:
            lines.append(f"- {trap}")
        lines.append("")

    lines.extend(
        [
            "### Detected Resources & Target `atlassian-operations_*` Mappings",
            "",
            "| File:Line | Legacy Resource | Target Provider Resource | Required `imports.tf` ID Format |",
            "| --- | --- | --- | --- |",
        ]
    )
    for item in report["findings"][:50]:
        loc = f"`{item['file']}:{item['line']}`"
        src = f"`{item['source_type']}.{item['resource_name']}`"
        tgt = f"`{item['target_type']}`"
        fmt = f"`{item['import_id_format']}`"
        lines.append(f"| {loc} | {src} | {tgt} | {fmt} |")

    if len(report["findings"]) > 50:
        lines.append(f"\n_Showing first 50 of {len(report['findings'])} resources._")

    lines.extend(
        [
            "",
            "### Next Step: Generate `imports.tf` Completely Offline",
            f"- Free air-gapped browser converter (`CSP default-src 'none'`): {clean_url}/opsshift/",
            f"- CI/CD multi-workspace Python CLI & Partner White-Label Pack: {clean_url}/opsshift/#pro-cli-details",
            "",
        ]
    )
    return "\n".join(lines)


def parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Read-only air-gapped scanner for deprecated Opsgenie Terraform resources."
    )
    parser.add_argument("--path", default=".", help="Directory containing .tf files")
    parser.add_argument(
        "--site-url",
        default="https://shiftops-tools.github.io/shiftops",
        help="Public ShiftOps Hub URL for summary links",
    )
    parser.add_argument("--json-out", default="", help="Optional path to write JSON report")
    parser.add_argument("--summary-out", default="", help="Optional path to write Markdown summary")
    parser.add_argument(
        "--fail-on-found",
        action="store_true",
        help="Exit with code 1 if deprecated opsgenie_* resources are found",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    root = pathlib.Path(args.path).resolve()
    if not root.exists():
        print(f"[ERROR] Scan path does not exist: {root}", file=sys.stderr)
        return 2

    report = scan_terraform_dir(root)
    md = render_markdown_summary(report, args.site_url)
    print(md)

    if args.json_out:
        out_p = pathlib.Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    summary_target = args.summary_out or os.environ.get("GITHUB_STEP_SUMMARY", "")
    if summary_target:
        sp = pathlib.Path(summary_target)
        sp.parent.mkdir(parents=True, exist_ok=True)
        with sp.open("a", encoding="utf-8") as fh:
            fh.write(md + "\n")

    if args.fail_on_found and report["total_opsgenie_resources"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
