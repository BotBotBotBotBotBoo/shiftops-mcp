---
name: shiftops-all-in-one-2027-audit
description: Unified air-gapped MCP server (10 tools) and one-step CLI auditing all 7 major 2027 cloud surcharges and breaking cutoffs: AWS EKS 6x ($438/mo), AWS RDS/Aurora ($876-$1,752/vCPU/yr), ElastiCache +80%/Valkey -20% & OpenSearch 2x, SC-081 100-day TLS & Chrome clientAuth EKU mTLS ban, OpenAI GPT-4o/4.1 & Claude 4.5, Shopify 2027 ScriptTags/Tokens, and Opsgenie Terraform EOL.
---

# ShiftOps Unified 2027 FinOps & Breaking-Cutoff Audit Skill (v2.0.0)

Run one zero-dependency Python 3 stdlib command (or attach `shiftops_mcp.py` as a stdio MCP server) to audit any repository offline across all 7 2027 cutoffs and active AWS Extended Support surcharges.

## Step 1: One-Shot Repository Scan

```bash
python3 -B run_all_2027_ci.py --path . --json-out ./shiftops_2027_report.json
```

## Step 2: MCP Server Registration (Claude Code / Cursor / Codex CLI)

```json
{
  "mcpServers": {
    "shiftops": {
      "command": "python3",
      "args": ["-B", "/path/to/shiftops-mcp/shiftops_mcp.py"]
    }
  }
}
```

## Tools Exposed (10 Tools)

1. `audit_all_2027_cutoffs` — Combined annual AWS Extended Support bleed + all 2027 outage risks.
2. `audit_eks_extended_support` — EKS 1.31–1.35 `$438/mo` 6x tax & Terraform `STANDARD` opt-in.
3. `audit_rds_extended_support` — RDS/Aurora MySQL 5.7/8.0 & PG 11–14 Multi-AZ vCPU tax.
4. `audit_elasticache_valkey` — ElastiCache Redis 4/5/6 +80% tax, Valkey -20% switch & OpenSearch 2x.
5. `audit_tls_sc081_mtls` — CA/B SC-081 100-day TLS & Sectigo/DigiCert/Chrome `clientAuth` EKU ban.
6. `audit_llm_deprecations` — OpenAI GPT-4o/4.1 & Anthropic Claude 4.5 cutoffs.
7. `audit_shopify_2027` — Shopify Expiring OAuth Tokens & Storefront ScriptTag removal.
8. `audit_opsgenie_terraform` — Opsgenie EOL -> 16 `atlassian-operations_*` mappings.
9. `audit_infra_2027` — Slack Feb 17 GET/HEAD & legacy infra checks.
10. `get_pro_cli_catalog` — Complete offline Pro CLI & Bundle catalog (`$29` / `$69` / `$149` / `$199`).
