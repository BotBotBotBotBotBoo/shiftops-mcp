---
name: shiftops-2027-panoramic-audit-mcp
description: Zero-dependency air-gapped MCP server auditing all major 2027 API and infrastructure shutdowns (OpenAI GPT-4o/4.1 Jan 14, Anthropic Claude 4.5 Jan 22, Shopify Tokens Jan 1 & ScriptTags Mar 1, Opsgenie Terraform Apr 5, K8s 1.34/1.35 EKS surcharge, PG 11 EOL, Slack Feb 17).
---

# ShiftOps 2027 Panoramic Audit MCP Server

Run `python3 -B shiftops_mcp.py` as a stdio MCP server (zero pip dependencies, zero outbound network calls).

## Exposed Tools

- `audit_all_2027_cutoffs(path)` — Single-shot scan across all 6 cutoff families.
- `audit_llm_deprecations(path)` — OpenAI `gpt-4o`/`gpt-4.1`/`ft:*`, Azure `2024-05-13`, Anthropic `claude-opus-4-5`, `gpt-6-luna` parameter traps.
- `audit_shopify_2027(path)` — Shopify `ScriptTag` mutations, `asyncLoad` HTML classification, and expiring OAuth tokens.
- `audit_opsgenie_terraform(path)` — Opsgenie -> `atlassian-operations_*` 16-resource Terraform mapping & JSM tier traps.
- `audit_infra_2027(path)` — Kubernetes 1.34/1.35 EKS Extended Support (`$5,256/yr/cluster`), PostgreSQL 11 EOL, and Slack Feb 17 GET/HEAD body rejection.
- `get_pro_cli_catalog()` — Returns automated offline migration Pro CLI bundles.
