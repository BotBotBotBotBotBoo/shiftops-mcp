#!/usr/bin/env python3
"""
ShiftOps Unified Air-Gapped MCP Server (shiftops_mcp.py)

Zero external dependencies (Python 3 stdlib only). Zero outbound network calls.
Implements Model Context Protocol (MCP) JSON-RPC 2.0 over stdio (supporting both
newline-delimited JSON and Content-Length framed messages).

Exposes 6 offline repository audit & migration tools for Claude Code, Cursor,
Windsurf, Codex CLI, and enterprise coding agents:
  1. audit_all_2027_cutoffs      - One-shot panoramic scan across all 2027 cutoffs
  2. audit_llm_deprecations      - OpenAI GPT-4o/4.1 (Jan 14, 2027) & Claude 4.5 (Jan 22, 2027)
  3. audit_shopify_2027          - Shopify Expiring Tokens (Jan 1) & ScriptTags (Mar 1, 2027)
  4. audit_opsgenie_terraform    - Opsgenie EOL (Apr 5, 2027) -> 16 atlassian-operations mappings
  5. audit_infra_2027            - K8s 1.34/1.35 EKS surcharge ($5,256/yr), PG 11 EOL, Slack Feb 17
  6. get_pro_cli_catalog         - Commercial air-gapped Pro CLIs & $149 All-Access Bundle catalog
"""

from __future__ import annotations

import json
import pathlib
import sys
from typing import Any, Dict, List, Optional

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import audit_infra_2027 as infra_mod
import audit_llm_eol as llm_mod
import audit_opsgenie_tf as ops_mod
import audit_shopify_2027 as shopify_mod


SERVER_NAME = "shiftops-mcp"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

PRO_CATALOG: Dict[str, Any] = {
    "bundle_all_access_149": {
        "name": "ShiftOps 2027 All-Access Pro CLI Bundle (OpsShift + ModelShift + ShopifyShift)",
        "price_usd": 149,
        "savings_usd": 78,
        "checkout_url": "https://buy.polar.sh/polar_cl_XtYneJsYOTmSLEGjcamngFrqgPRouScVEtR9V3XGe9j",
        "includes": [
            "opsshift_pro_cli_v1.zip ($99 value)",
            "modelshift_pro_codemod_v1.zip ($49 value)",
            "shopifyshift_pro_cli_v1.zip ($79 value)",
        ],
    },
    "individual_pro_clis": [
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
    "agency_and_partner_licenses": [
        {
            "id": "modelshift_agency_249",
            "name": "ModelShift Agency Multi-Repo License",
            "price_usd": 249,
            "checkout_url": "https://buy.polar.sh/polar_cl_xSFEmhqXyQFSOq7lf8a8MgwZM8lr3k8ePMdKg0dVzvL",
        },
        {
            "id": "shopifyshift_agency_299",
            "name": "ShopifyShift Agency Multi-Store Pack",
            "price_usd": 299,
            "checkout_url": "https://buy.polar.sh/polar_cl_LFaSbMfBQVSahgfPS71JJpMgfJ9JEajqJAR7N4Q0Y22",
        },
        {
            "id": "opsshift_partner_499",
            "name": "OpsShift Solution Partner White-Label License",
            "price_usd": 499,
            "checkout_url": "https://buy.polar.sh/polar_cl_ZW6dT8Sxs3vYwkcBTfeE8bGkHb66HvhXa53m219CA5w",
        },
    ],
}

TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "audit_all_2027_cutoffs",
        "description": (
            "Run a panoramic air-gapped audit across all major 2027 API & infrastructure cutoffs: "
            "OpenAI GPT-4o/4.1 (Jan 14), Anthropic Claude 4.5 (Jan 22), Shopify Expiring Tokens & "
            "ScriptTags (Jan 1 / Mar 1), Opsgenie Terraform (Apr 5), K8s 1.34/1.35 EKS surcharge, "
            "PostgreSQL 11 EOL, and Slack Feb 17 GET/HEAD cutoff."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local directory or file path to audit (default: '.')"}
            },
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
        "description": "Audit Terraform (.tf) files for all 16 deprecated opsgenie_* resources ahead of the April 5, 2027 shutdown, outputting target atlassian-operations_* import ID formats and JSM tier traps.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Local Terraform directory to audit"}},
            "required": ["path"],
        },
    },
    {
        "name": "audit_infra_2027",
        "description": "Detect Kubernetes 1.34/1.35 EOL & AWS EKS Extended Support surcharges ($5,256/yr/cluster), PostgreSQL 11 EOL (Mar 31, 2027), and Slack Web API GET/HEAD-with-body breaking calls (Feb 17, 2027).",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Local directory or file path to audit"}},
            "required": ["path"],
        },
    },
    {
        "name": "get_pro_cli_catalog",
        "description": "Return structured pricing, air-gapped web tool links, and instant-download checkout URLs for ShiftOps Pro CLIs and the $149 All-Access 2027 Bundle.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def resolve_target(args: Dict[str, Any]) -> pathlib.Path:
    raw = str(args.get("path") or ".").strip() or "."
    p = pathlib.Path(raw).expanduser().resolve()
    if not p.exists():
        raise FileNotFoundError(f"Audit target path does not exist: {raw}")
    return p


def call_tool(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if name == "get_pro_cli_catalog":
        return PRO_CATALOG
    target = resolve_target(args)
    if name == "audit_llm_deprecations":
        return llm_mod.audit_directory(target)
    if name == "audit_shopify_2027":
        return shopify_mod.audit_path(target)
    if name == "audit_opsgenie_terraform":
        return ops_mod.scan_terraform_dir(target)
    if name == "audit_infra_2027":
        return infra_mod.audit_infra(target)
    if name == "audit_all_2027_cutoffs":
        llm_r = llm_mod.audit_directory(target)
        shop_r = shopify_mod.audit_path(target)
        ops_r = ops_mod.scan_terraform_dir(target) if target.is_dir() else {"total_opsgenie_resources": 0, "findings": []}
        inf_r = infra_mod.audit_infra(target)
        return {
            "summary": {
                "llm_deprecated_refs": llm_r["total_deprecated_refs"],
                "llm_breaking_luna_traps": llm_r["total_breaking_traps"],
                "shopify_code_risks": shop_r["code_findings_count"],
                "shopify_storefront_scripttags": shop_r["storefront_script_tags_count"],
                "opsgenie_terraform_resources": ops_r.get("total_opsgenie_resources", 0),
                "infra_2027_findings": inf_r["total_findings"],
                "estimated_annual_eks_surcharge_usd": inf_r["estimated_annual_eks_surcharge_usd"],
            },
            "details": {
                "llm": llm_r,
                "shopify": shop_r,
                "opsgenie": ops_r,
                "infra": inf_r,
            },
            "automated_migration_clis": PRO_CATALOG["bundle_all_access_149"],
        }
    raise KeyError(f"Unknown tool: {name}")


def handle_message(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    # Notifications have no id and expect no response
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
    """Read either a Content-Length framed message or a newline-delimited JSON-RPC message."""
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
            # Check EOF
            if not stdin.peek(1):
                break
            continue
        resp = handle_message(msg)
        if resp is not None:
            write_mcp_message(stdout, resp, framed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
