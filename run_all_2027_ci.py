#!/usr/bin/env python3
"""
ShiftOps All-in-One 2027 FinOps & Cutoff CI Runner (run_all_2027_ci.py)

Zero external dependencies (Python 3 stdlib only). Zero outbound network calls.
Executes all 7 ShiftOps auditors in one step and renders an Executive Markdown report
to stdout and GITHUB_STEP_SUMMARY.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
from typing import Any, Dict, List, Optional

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import shiftops_mcp as mcp_mod


def render_executive_markdown(rep: Dict[str, Any], bundle_69: str = "", bundle_199: str = "") -> str:
    s = rep["summary"]
    lines = [
        "## ShiftOps All-in-One 2027 FinOps & Breaking-Cutoff Audit",
        "",
        f"- **Active AWS Extended Support Bleed NOW**: **`${s['active_annual_cloud_surcharge_usd']:,.0f}/year`**",
        f"- **Projected 12-Month Cloud Savings (EKS + RDS + Valkey/OpenSearch)**: **`${s['projected_12m_cloud_savings_usd']:,.0f}/year`**",
        "",
        "| Domain | Findings / Resources | Financial / Outage Impact | Free Air-Gapped Tool |",
        "| --- | ---: | --- | --- |",
        f"| **EKS / GKE / AKS 6x Tax** | `{s['eks_clusters_detected']}` | `${s['eks_annual_surcharge_usd']:,.0f}/yr` active | [EKSGuard](https://botbotbotbotbotboo.github.io/eks-extended-support-guard/) |",
        f"| **RDS / Aurora / Azure PG Tax** | `{s['rds_databases_detected']}` | `${s['rds_annual_surcharge_usd']:,.0f}/yr` active | [RDSGuard](https://botbotbotbotbotboo.github.io/rds-extended-support-guard/) |",
        f"| **ElastiCache +80% / OpenSearch 2x** | `{s['elasticache_opensearch_risks']}` | `${s['valkey_annual_savings_usd']:,.0f}/yr` savings | [ValkeyShift](https://botbotbotbotbotboo.github.io/elasticache-valkey-guard/) |",
        f"| **SC-081 100-Day TLS & mTLS EKU** | `{s['tls_sc081_mtls_findings']}` | Feb 10 – Mar 15, 2027 outage | [CertShift](https://botbotbotbotbotboo.github.io/tls-100day-mtls-guard/) |",
        f"| **OpenAI GPT-4o/4.1 & Claude 4.5** | `{s['llm_deprecated_refs'] + s['llm_breaking_luna_traps']}` | Jan 14 / Jan 22, 2027 EOL | [ModelShift](https://botbotbotbotbotboo.github.io/llm-deprecation-guard/) |",
        f"| **Shopify 2027 Tokens & ScriptTags** | `{s['shopify_code_risks'] + s['shopify_storefront_scripttags']}` | Jan 1 / Mar 1, 2027 cutoff | [ShopifyShift](https://botbotbotbotbotboo.github.io/shopify-scripttag-migrator/) |",
        f"| **Opsgenie Terraform EOL** | `{s['opsgenie_terraform_resources']}` | Apr 5, 2027 shutdown | [OpsShift](https://botbotbotbotbotboo.github.io/shiftops/opsshift/) |",
        "",
        "### Automated Offline Remediation CLIs & Bundles",
        "- **ShiftOps Suite Hub (`CSP default-src 'none'`)**: https://botbotbotbotbotboo.github.io/shiftops/",
    ]
    if bundle_69:
        lines.append(f"- **AWS Extended Support FinOps Trifecta Bundle ($69 — EKS + RDS + Valkey, 3 ZIPs)**: {bundle_69}")
    if bundle_199:
        lines.append(f"- **ShiftOps 2027 Ultimate Complete Suite ($199 — All 7 Pro CLIs, $343 value)**: {bundle_199}")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="ShiftOps All-in-One 2027 FinOps & Cutoff CI Auditor")
    p.add_argument("--path", default=".")
    p.add_argument("--fail-on-findings", action="store_true")
    p.add_argument("--json-out", default="")
    p.add_argument("--bundle-69", default="https://buy.polar.sh/polar_cl_E1MRknWo7DtQwd2ul0OIHPgqJmCQLeS0rqH0V1l7o0X")
    p.add_argument("--bundle-199", default="")
    args = p.parse_args(argv if argv is not None else sys.argv[1:])

    target = pathlib.Path(args.path).resolve()
    if not target.exists():
        print(f"Error: path not found: {target}", file=sys.stderr)
        return 2
    rep = mcp_mod.run_panoramic_audit(target)
    b199 = args.bundle_199 or mcp_mod.PRO_CATALOG["bundles"]["ultimate_all_7_199"]["checkout_url"]
    if b199 == "BUNDLE_199_URL_PLACEHOLDER":
        b199 = ""
    md = render_executive_markdown(rep, args.bundle_69, b199)
    print(md)

    if args.json_out:
        op = pathlib.Path(args.json_out)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(json.dumps(rep, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    sp = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if sp:
        sp_path = pathlib.Path(sp)
        sp_path.parent.mkdir(parents=True, exist_ok=True)
        with sp_path.open("a", encoding="utf-8") as fh:
            fh.write(md)

    s = rep["summary"]
    total_risks = (
        int(s["active_annual_cloud_surcharge_usd"] > 0)
        + s["elasticache_opensearch_risks"]
        + s["tls_sc081_mtls_findings"]
        + s["llm_deprecated_refs"]
        + s["shopify_code_risks"]
        + s["opsgenie_terraform_resources"]
    )
    if args.fail_on_findings and total_risks > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
