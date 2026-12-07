#!/usr/bin/env python3
"""
ShiftOps Unified Air-Gapped MCP Server v2.0.0 (shiftops_mcp.py)

Zero external dependencies (Python 3 stdlib only). Zero outbound network calls.
Implements Model Context Protocol (MCP) JSON-RPC 2.0 over stdio (both newline-delimited
and Content-Length framed messages).

Exposes 10 offline repository audit & FinOps tools for Claude Code, Cursor,
Windsurf, Codex CLI, and enterprise coding agents:
  1.  audit_all_2027_cutoffs         - One-shot panoramic scan across all 7 2027 cutoffs & AWS Extended Support fees
  2.  audit_eks_extended_support     - AWS EKS / GKE / AKS 6x Extended Support ($438/mo vs $73/mo, EKS 1.34 Dec 2, 2026)
  3.  audit_rds_extended_support     - AWS RDS / Aurora & Azure PG ($876-$1,752/vCPU/yr, Multi-AZ 2x, MySQL 8.0 & PG 11-14)
  4.  audit_elasticache_valkey       - AWS ElastiCache Redis 4/5/6 (+80% Feb 1, 2027), Valkey -20% cut & OpenSearch 2x
  5.  audit_tls_sc081_mtls           - CA/B SC-081 100-day TLS (Mar 15, 2027) & Chrome/Sectigo/DigiCert clientAuth EKU ban
  6.  audit_llm_deprecations         - OpenAI GPT-4o/4.1 (Jan 14, 2027) & Anthropic Claude 4.5 (Jan 22, 2027)
  7.  audit_shopify_2027             - Shopify Expiring Tokens (Jan 1) & ScriptTags (Mar 1, 2027)
  8.  audit_opsgenie_terraform       - Opsgenie EOL (Apr 5, 2027) -> 16 atlassian-operations_* Terraform mappings
  9.  audit_infra_2027               - Slack Web API Feb 17, 2027 GET/HEAD & legacy infra checks
  10. get_pro_cli_catalog            - Complete catalog of $29 CLIs, $69 AWS FinOps Trifecta, $149 & $199 Ultimate Bundles
"""

from __future__ import annotations

import json
import pathlib
import sys
from typing import Any, Dict, List, Optional, Tuple

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import audit_elasticache_valkey as valkey_mod
import audit_infra_2027 as infra_mod
import audit_k8s_extended_support as eks_mod
import audit_llm_eol as llm_mod
import audit_opsgenie_tf as ops_mod
import audit_rds_extended_support as rds_mod
import audit_shopify_2027 as shopify_mod
import audit_tls_sc081 as tls_mod


SERVER_NAME = "shiftops-mcp"
SERVER_VERSION = "2.0.0"
PROTOCOL_VERSION = "2024-11-05"

PRO_CATALOG: Dict[str, Any] = {
    "bundles": {
        "ultimate_all_7_199": {
            "name": "ShiftOps 2027 Ultimate Complete Suite (All 7 Pro CLIs)",
            "price_usd": 199,
            "retail_value_usd": 343,
            "savings_usd": 144,
            "checkout_url": "https://buy.polar.sh/polar_cl_RxlwymhWcuNVPvUFFPl3j3KDgv4YbfYjD0fkq1h46jU",
            "includes": [
                "eksguard_pro_cli_v1.zip ($29)",
                "rdsguard_pro_cli_v1.zip ($29)",
                "valkeyshift_pro_cli_v1.zip ($29)",
                "certshift_pro_cli_v1.zip ($29)",
                "modelshift_pro_codemod_v1.zip ($49)",
                "shopifyshift_pro_cli_v1.zip ($79)",
                "opsshift_pro_cli_v1.zip ($99)",
            ],
        },
        "aws_finops_trifecta_69": {
            "name": "AWS Extended Support FinOps Trifecta Bundle (3 CLIs: EKS + RDS + Valkey)",
            "price_usd": 69,
            "retail_value_usd": 87,
            "savings_usd": 18,
            "checkout_url": "https://buy.polar.sh/polar_cl_E1MRknWo7DtQwd2ul0OIHPgqJmCQLeS0rqH0V1l7o0X",
            "includes": [
                "eksguard_pro_cli_v1.zip ($29)",
                "rdsguard_pro_cli_v1.zip ($29)",
                "valkeyshift_pro_cli_v1.zip ($29)",
            ],
        },
        "api_migration_bundle_149": {
            "name": "ShiftOps 2027 All-Access API Migration Bundle (OpsShift + ModelShift + ShopifyShift)",
            "price_usd": 149,
            "retail_value_usd": 227,
            "savings_usd": 78,
            "checkout_url": "https://buy.polar.sh/polar_cl_XtYneJsYOTmSLEGjcamngFrqgPRouScVEtR9V3XGe9j",
        },
    },
    "individual_pro_clis": [
        {
            "id": "eksguard_29",
            "name": "EKSGuard Pro CLI - K8s 6x Surcharge & Upgrade Kit",
            "price_usd": 29,
            "cutoff": "Active Now (EKS 1.34 entered $438/mo Dec 2, 2026)",
            "checkout_url": "https://buy.polar.sh/polar_cl_mGmY8kC1kMwJL6vtDyDxBCvJxdO6ON6iZGQcv4KEuAK",
            "web_scanner": "https://botbotbotbotbotboo.github.io/eks-extended-support-guard/",
        },
        {
            "id": "rdsguard_29",
            "name": "RDSGuard Pro CLI - RDS & Aurora Extended Support Kit",
            "price_usd": 29,
            "cutoff": "Active Now (MySQL 8.0 / PG 11-13) & PG 14 Mar 1, 2027",
            "checkout_url": "https://buy.polar.sh/polar_cl_uJHriq0YPKKutgGjQChWOoWd5l1JhzRKklByX2CAHVG",
            "web_scanner": "https://botbotbotbotbotboo.github.io/rds-extended-support-guard/",
        },
        {
            "id": "valkeyshift_29",
            "name": "ValkeyShift Pro CLI - ElastiCache 80% Tax & Valkey Kit",
            "price_usd": 29,
            "cutoff": "Redis 4/5 & OpenSearch 2x Active Now; Redis 6 Feb 1, 2027",
            "checkout_url": "https://buy.polar.sh/polar_cl_YMyLnJSkIpuyuHcVgBjj1uNyZIjjzXcCqWY4V0z3GIr",
            "web_scanner": "https://botbotbotbotbotboo.github.io/elasticache-valkey-guard/",
        },
        {
            "id": "certshift_29",
            "name": "CertShift Pro CLI - SC-081 100-Day TLS & mTLS Kit",
            "price_usd": 29,
            "cutoff": "Sectigo Feb 10 / DigiCert Mar 1 / Chrome & SC-081 Mar 15, 2027",
            "checkout_url": "https://buy.polar.sh/polar_cl_OLUN2owze5Ns89m0Aso4IZ5C0yoMAt3EARye41mRrFS",
            "web_scanner": "https://botbotbotbotbotboo.github.io/tls-100day-mtls-guard/",
        },
        {
            "id": "modelshift_49",
            "name": "ModelShift Pro Auto-Codemod CLI - Team License",
            "price_usd": 49,
            "cutoff": "2027-01-14 (OpenAI) / 2027-01-22 (Anthropic)",
            "checkout_url": "https://buy.polar.sh/polar_cl_ECYcIVD3nzp8q803kVxFkpCqoeNr5yxdVdVJ84D79yx",
            "web_scanner": "https://botbotbotbotbotboo.github.io/llm-deprecation-guard/",
        },
        {
            "id": "shopifyshift_79",
            "name": "ShopifyShift Pro Migration CLI - 2027 ScriptTag & Token Kit",
            "price_usd": 79,
            "cutoff": "2027-01-01 (Tokens) / 2027-03-01 (ScriptTags)",
            "checkout_url": "https://buy.polar.sh/polar_cl_RUHy7VmQWAGBTbIoWA6vmXcXmKelLxjWtYrIS3IcItL",
            "web_scanner": "https://botbotbotbotbotboo.github.io/shopify-scripttag-migrator/",
        },
        {
            "id": "opsshift_99",
            "name": "OpsShift Pro CLI - Team License",
            "price_usd": 99,
            "cutoff": "2027-04-05 (Atlassian Opsgenie EOL)",
            "checkout_url": "https://buy.polar.sh/polar_cl_SMbyHncgKGWiURLVIoobpbPATSAS8Es1hKLxp0F8YSS",
            "web_scanner": "https://botbotbotbotbotboo.github.io/shiftops/opsshift/",
        },
    ],
}

TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "audit_all_2027_cutoffs",
        "description": (
            "Run a panoramic air-gapped audit across all 7 major 2027 FinOps & breaking-cutoff engines: "
            "AWS EKS 6x ($438/mo), AWS RDS/Aurora ($876-$1,752/vCPU/yr), ElastiCache +80%/Valkey -20% & OpenSearch 2x, "
            "CA/B SC-081 100-day TLS & Chrome clientAuth EKU mTLS ban, OpenAI GPT-4o/4.1 & Claude 4.5, "
            "Shopify 2027 ScriptTags/Tokens, Opsgenie Terraform EOL, and Slack Feb 17 GET/HEAD."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Local directory or file path to audit (default: '.')"}},
        },
    },
    {
        "name": "audit_eks_extended_support",
        "description": "Audit Terraform/eksctl configs for AWS EKS, GKE, and AKS 6x Extended Support fees ($438/mo vs $73/mo, +$4,380/yr/cluster), silent EXTENDED defaults, and Karpenter < 1.15 skew.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Local directory or file path to audit"}},
            "required": ["path"],
        },
    },
    {
        "name": "audit_rds_extended_support",
        "description": "Audit Terraform HCL for AWS RDS, Aurora, and Azure PG Extended Support vCPU surcharges ($876-$1,752/vCPU/yr, Multi-AZ 2x, MySQL 8.0/5.7 & PG 11-14) and immutable enrollment traps.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Local Terraform directory or file path to audit"}},
            "required": ["path"],
        },
    },
    {
        "name": "audit_elasticache_valkey",
        "description": "Audit Terraform for AWS ElastiCache Redis 4/5/6 (+80% Extended Support starting Feb 1, 2027), Valkey 8 (-20% instant node savings), and OpenSearch +100% (2x) Extended Support.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Local Terraform directory or file path to audit"}},
            "required": ["path"],
        },
    },
    {
        "name": "audit_tls_sc081_mtls",
        "description": "Audit Kubernetes cert-manager YAML, Terraform ACM/IAM certs, and NGINX/Envoy mTLS configs for SC-081 100-day TLS (Mar 15, 2027) and Sectigo/DigiCert/Chrome clientAuth EKU removal.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Local directory or file path to audit"}},
            "required": ["path"],
        },
    },
    {
        "name": "audit_llm_deprecations",
        "description": "Scan codebases, .env, and n8n workflow JSONs for OpenAI GPT-4o/4.1/ft:* (Jan 14, 2027), Azure 2024-05-13, Anthropic Claude 4.5 (Jan 22, 2027), and breaking gpt-6-luna parameter traps.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Local directory or file path to audit"}},
            "required": ["path"],
        },
    },
    {
        "name": "audit_shopify_2027",
        "description": "Audit Shopify app code and storefront HTML (asyncLoad) for Mar 1, 2027 ScriptTag removal and Jan 1 / Apr 1, 2027 expiring OAuth access tokens.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Local directory or storefront HTML path"}},
            "required": ["path"],
        },
    },
    {
        "name": "audit_opsgenie_terraform",
        "description": "Audit Terraform (.tf) files for all 16 deprecated opsgenie_* resources ahead of the April 5, 2027 shutdown, outputting target atlassian-operations_* import mappings.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Local Terraform directory to audit"}},
            "required": ["path"],
        },
    },
    {
        "name": "audit_infra_2027",
        "description": "Detect Slack Web API GET/HEAD-with-body breaking calls (Feb 17, 2027) and legacy PostgreSQL 11 / Kubernetes configs.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Local directory or file path to audit"}},
            "required": ["path"],
        },
    },
    {
        "name": "get_pro_cli_catalog",
        "description": "Return structured pricing, air-gapped web scanners, and instant-download checkout URLs for all 7 ShiftOps Pro CLIs ($29-$99) and Bundles ($69 / $149 / $199).",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def resolve_target(args: Dict[str, Any]) -> pathlib.Path:
    raw = str(args.get("path") or ".").strip() or "."
    p = pathlib.Path(raw).expanduser().resolve()
    if not p.exists():
        raise FileNotFoundError(f"Audit target path does not exist: {raw}")
    return p


def run_panoramic_audit(target: pathlib.Path) -> Dict[str, Any]:
    eks_r = eks_mod.audit_directory(target)
    rds_r = rds_mod.audit_directory(target)
    vk_r = valkey_mod.audit_directory(target)
    tls_r = tls_mod.audit_directory(target)
    llm_r = llm_mod.audit_directory(target)
    shop_r = shopify_mod.audit_path(target)
    ops_r = ops_mod.scan_terraform_dir(target) if target.is_dir() else {"total_opsgenie_resources": 0, "findings": []}
    inf_r = infra_mod.audit_infra(target)

    total_active_cloud_bleed = round(
        eks_r["current_annual_surcharge_usd"]
        + rds_r["current_annual_surcharge_usd"]
        + vk_r["active_annual_surcharge_usd"],
        2,
    )
    total_projected_cloud_savings = round(
        eks_r["projected_12m_surcharge_usd"]
        + rds_r["projected_12m_surcharge_usd"]
        + vk_r["projected_annual_savings_with_valkey_usd"],
        2,
    )

    return {
        "summary": {
            "active_annual_cloud_surcharge_usd": total_active_cloud_bleed,
            "projected_12m_cloud_savings_usd": total_projected_cloud_savings,
            "eks_clusters_detected": eks_r["clusters_detected"],
            "eks_annual_surcharge_usd": eks_r["current_annual_surcharge_usd"],
            "rds_databases_detected": rds_r["databases_detected"],
            "rds_annual_surcharge_usd": rds_r["current_annual_surcharge_usd"],
            "elasticache_opensearch_risks": vk_r["critical_or_high_count"],
            "valkey_annual_savings_usd": vk_r["projected_annual_savings_with_valkey_usd"],
            "tls_sc081_mtls_findings": tls_r["total_findings"],
            "llm_deprecated_refs": llm_r["total_deprecated_refs"],
            "llm_breaking_luna_traps": llm_r["total_breaking_traps"],
            "shopify_code_risks": shop_r["code_findings_count"],
            "shopify_storefront_scripttags": shop_r["storefront_script_tags_count"],
            "opsgenie_terraform_resources": ops_r.get("total_opsgenie_resources", 0),
            "slack_and_legacy_infra_findings": inf_r["total_findings"],
        },
        "details": {
            "eks": eks_r,
            "rds": rds_r,
            "elasticache_valkey": vk_r,
            "tls_sc081_mtls": tls_r,
            "llm": llm_r,
            "shopify": shop_r,
            "opsgenie": ops_r,
            "infra": inf_r,
        },
        "recommended_bundles": PRO_CATALOG["bundles"],
    }


def call_tool(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if name == "get_pro_cli_catalog":
        return PRO_CATALOG
    target = resolve_target(args)
    if name == "audit_eks_extended_support":
        return eks_mod.audit_directory(target)
    if name == "audit_rds_extended_support":
        return rds_mod.audit_directory(target)
    if name == "audit_elasticache_valkey":
        return valkey_mod.audit_directory(target)
    if name == "audit_tls_sc081_mtls":
        return tls_mod.audit_directory(target)
    if name == "audit_llm_deprecations":
        return llm_mod.audit_directory(target)
    if name == "audit_shopify_2027":
        return shopify_mod.audit_path(target)
    if name == "audit_opsgenie_terraform":
        return ops_mod.scan_terraform_dir(target)
    if name == "audit_infra_2027":
        return infra_mod.audit_infra(target)
    if name == "audit_all_2027_cutoffs":
        return run_panoramic_audit(target)
    raise KeyError(f"Unknown tool: {name}")


def handle_message(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if msg_id is None:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS_SCHEMA}}
    if method == "tools/call":
        t_name = str(params.get("name") or "")
        t_args = params.get("arguments") or {}
        try:
            payload = call_tool(t_name, t_args)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2, sort_keys=True)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def read_mcp_message(stream: Any) -> Tuple[Optional[Dict[str, Any]], bool]:
    line = stream.readline()
    if not line:
        return None, False
    stripped = line.strip()
    if not stripped:
        return None, False
    if stripped.lower().startswith(b"content-length:"):
        length = int(stripped.split(b":", 1)[1].strip())
        while True:
            hdr = stream.readline()
            if not hdr or hdr in (b"\r\n", b"\n"):
                break
        body = stream.read(length)
        return json.loads(body.decode("utf-8")), True
    return json.loads(stripped.decode("utf-8")), False


def write_mcp_message(stream: Any, payload: Dict[str, Any], framed: bool) -> None:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if framed:
        stream.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
    else:
        stream.write(raw + b"\n")
    stream.flush()


def main() -> int:
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    while True:
        try:
            msg, framed = read_mcp_message(stdin)
        except Exception:
            break
        if msg is None:
            if stdin.closed:
                break
            if not stdin.peek(1):
                break
            continue
        resp = handle_message(msg)
        if resp is not None:
            write_mcp_message(stdout, resp, framed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
