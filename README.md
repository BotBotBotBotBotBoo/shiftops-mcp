# ShiftOps Unified Air-Gapped MCP Server & All-in-One 2027 GitHub Action (`v2.0.0`)

One zero-dependency Python 3 stdlib **Model Context Protocol (MCP) server (10 tools)** and **one-line GitHub Action** auditing **all 7 major 2027 cloud surcharges and forced API cutoffs** completely offline — zero `pip install`, zero cloud credentials, zero telemetry.

- **ShiftOps 2027 Master Portal & 16 Guides**: https://botbotbotbotbotboo.github.io/
- **ShiftOps Suite Hub (`CSP: default-src 'none'`)**: https://botbotbotbotbotboo.github.io/shiftops/
- **AI Coding Agent Skill**: [`SKILL.md`](./SKILL.md)

---

## One-Line All-in-One GitHub Action Usage

```yaml
name: ShiftOps 2027 FinOps & Cutoff Audit
on: [push, pull_request]

jobs:
  shiftops:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: BotBotBotBotBotBoo/shiftops-mcp@v2
        with:
          path: "."
          fail-on-findings: "false"
```

---

## 10 MCP Tools Included (Claude Code / Cursor / Windsurf / Codex CLI)

| Tool | What It Audits Offline |
| --- | --- |
| `audit_all_2027_cutoffs` | Panoramic scan computing Total Annual AWS Extended Support Bleed + all 2027 risks |
| `audit_eks_extended_support` | AWS EKS / GKE / AKS 6x Extended Support (`$438/mo` vs `$73/mo`; EKS 1.34 Dec 2, 2026) |
| `audit_rds_extended_support` | AWS RDS / Aurora & Azure PG (`$876-$1,752/vCPU/yr`, Multi-AZ 2x, MySQL 8.0 & PG 11–14) |
| `audit_elasticache_valkey` | ElastiCache Redis 4/5/6 (`+80%` Feb 1, 2027), Valkey `-20%` savings & OpenSearch `2x` |
| `audit_tls_sc081_mtls` | CA/B SC-081 100-day TLS (Mar 15, 2027) & Chrome/Sectigo/DigiCert `clientAuth` EKU ban |
| `audit_llm_deprecations` | OpenAI `gpt-4o`/`4.1` (Jan 14, 2027), Claude 4.5 (Jan 22, 2027) & `gpt-6-luna` traps |
| `audit_shopify_2027` | Shopify Expiring OAuth Tokens (Jan 1) & Storefront `ScriptTag` removal (Mar 1, 2027) |
| `audit_opsgenie_terraform` | Atlassian Opsgenie EOL (Apr 5, 2027) -> 16 `atlassian-operations_*` mappings |
| `audit_infra_2027` | Slack Web API Feb 17, 2027 `GET`/`HEAD` & legacy infra checks |
| `get_pro_cli_catalog` | Structured catalog of all 7 offline Pro CLIs (`$29`–`$99`) & Bundles |

---

## Commercial Offline Remediation CLIs & Bundles (Instant ZIP Delivery)

- **ShiftOps 2027 Ultimate Complete Suite ($199 — All 7 Pro CLIs, $343 value)**: [Get All-7 Complete Suite](https://buy.polar.sh/polar_cl_RxlwymhWcuNVPvUFFPl3j3KDgv4YbfYjD0fkq1h46jU)
- **AWS Extended Support FinOps Trifecta Bundle ($69 — EKS + RDS + Valkey, 3 ZIPs)**: [Get AWS FinOps Bundle](https://buy.polar.sh/polar_cl_E1MRknWo7DtQwd2ul0OIHPgqJmCQLeS0rqH0V1l7o0X)
- **2027 API Migration Bundle ($149 — OpsShift + ModelShift + ShopifyShift, 3 ZIPs)**: [Get API Migration Bundle](https://buy.polar.sh/polar_cl_XtYneJsYOTmSLEGjcamngFrqgPRouScVEtR9V3XGe9j)
- Individual Pro CLIs starting at **$29** (`EKSGuard`, `RDSGuard`, `ValkeyShift`, `CertShift`).

---

## Security & Privacy

- **Zero Outbound Network Calls**: 100% Python 3 stdlib; your source code and Terraform state never leave your machine or CI runner.
