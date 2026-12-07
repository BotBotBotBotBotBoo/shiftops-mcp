# ShiftOps MCP Server (`shiftops-mcp`) — Air-Gapped 2027 API & Cloud Cutoff Auditor

One zero-dependency, 100% air-gapped **Model Context Protocol (MCP)** stdio server for **Claude Code**, **Cursor**, **Windsurf**, and **Codex CLI** that audits any repository across **6 major 2027 shutdowns & hidden cloud surcharges** in milliseconds — with **zero `pip install` and zero outbound network calls**.

## What `shiftops-mcp` Audits Offline

| Tool | Cutoffs & Financial Traps Detected | Companion Repo / Web Tool |
| --- | --- | --- |
| `audit_all_2027_cutoffs` | Runs all auditors below in one call + estimates EKS Extended Support tax | [ShiftOps Hub](https://botbotbotbotbotboo.github.io/shiftops/) |
| `audit_llm_deprecations` | OpenAI `gpt-4o`/`gpt-4.1`/`ft:*` (**2027-01-14**), Anthropic `claude-opus-4-5` (**2027-01-22**), `gpt-6-luna` `temperature`/`tools`/`max_tokens` traps, n8n JSON | [`llm-deprecation-guard`](https://github.com/BotBotBotBotBotBoo/llm-deprecation-guard) |
| `audit_shopify_2027` | Shopify Expiring Tokens (**2027-01-01** / `403` **2027-04-01**), ScriptTags removed (**2027-03-01**), storefront `asyncLoad` Web Pixel vs App Embed | [`shopify-scripttag-migrator`](https://github.com/BotBotBotBotBotBoo/shopify-scripttag-migrator) |
| `audit_opsgenie_terraform` | Atlassian Opsgenie EOL (**2027-04-05**), all 16 `atlassian-operations_*` `imports.tf` mappings & JSM Premium/Enterprise tier traps | [`shiftops`](https://github.com/BotBotBotBotBotBoo/shiftops) |
| `audit_infra_2027` | Kubernetes 1.34/1.35 EOL (**2027-02-28**) & AWS EKS Extended Support (**$5,256/yr per cluster**), PostgreSQL 11 EOL (**2027-03-31**), Slack GET/HEAD body (**2027-02-17**) | Built-in |
| `get_pro_cli_catalog` | Structured links for air-gapped automated migration Pro CLIs | Polar.sh Instant Download |

---

## 30-Second Setup (Zero `pip install` Required)

```bash
git clone https://github.com/BotBotBotBotBotBoo/shiftops-mcp.git
```

### Claude Code
```bash
claude mcp add shiftops-2027 -- python3 -B /path/to/shiftops-mcp/shiftops_mcp.py
```

### Cursor (`.cursor/mcp.json`) / Claude Desktop
```json
{
  "mcpServers": {
    "shiftops-2027": {
      "command": "python3",
      "args": ["-B", "/path/to/shiftops-mcp/shiftops_mcp.py"]
    }
  }
}
```

---

## Automated Air-Gapped Migration Pro CLIs (Instant ZIP Delivery)

- **ShiftOps 2027 All-Access Pro CLI Bundle ($149 one-time — $227 value, instant 3-ZIP download)**: [Get All-Access Bundle](https://buy.polar.sh/polar_cl_XtYneJsYOTmSLEGjcamngFrqgPRouScVEtR9V3XGe9j)
- **ModelShift Pro Auto-Codemod CLI ($49)**: [Instant Download](https://buy.polar.sh/polar_cl_ECYcIVD3nzp8q803kVxFkpCqoeNr5yxdVdVJ84D79yx)
- **ShopifyShift Pro Migration CLI ($79)**: [Instant Download](https://buy.polar.sh/polar_cl_RUHy7VmQWAGBTbIoWA6vmXcXmKelLxjWtYrIS3IcItL)
- **OpsShift Pro Terraform CLI ($99)**: [Instant Download](https://buy.polar.sh/polar_cl_SMbyHncgKGWiURLVIoobpbPATSAS8Es1hKLxp0F8YSS)

---

## Security & Privacy

- **Zero External Dependencies**: Pure Python 3 standard library JSON-RPC 2.0 over stdio.
- **100% Air-Gapped**: Reads local repository files only; never sends source code, `.tfstate`, `.env`, or storefront HTML over the network.
