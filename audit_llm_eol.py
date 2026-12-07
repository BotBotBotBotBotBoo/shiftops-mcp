#!/usr/bin/env python3
"""
ModelShift — Air-Gapped LLM API Deprecation & Breaking-Parameter Auditor (audit_llm_eol.py)

Zero external dependencies (Python 3 stdlib only). Zero outbound network calls.
Designed to run locally or as a read-only GitHub Action inside CI/CD pipelines.

Detects:
  - OpenAI GPT-4o / GPT-4o mini / GPT-4.1 / GPT-4.1 mini API removal (2027-01-14)
  - OpenAI fine-tuned ft:gpt-4o-* and ft:gpt-4.1-* derivatives (2027-01-14; FT job cutoff 2027-01-06)
  - Azure OpenAI gpt-4o 2024-05-13 retirement & auto-upgrade to gpt-5.1 (2027-01-14)
  - Anthropic Claude Opus 4.5 retirement (2027-01-22) and Claude Sonnet 4.5 (retired 2026-11-30)
  - Breaking migration traps when moving to gpt-6-luna:
      * temperature / top_p / top_logprobs incompatible with default reasoning mode
      * Chat Completions tools / functions requiring reasoning_effort="none"
      * max_tokens truncation risk (migrate to max_completion_tokens)
      * Hidden hardcoded model IDs in .env, YAML, Terraform, and n8n/Make workflow JSONs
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


DEFAULT_SITE_URL = "https://botbotbotbotbotboo.github.io/llm-deprecation-guard"

SCAN_EXTENSIONS = {
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".go", ".rb", ".java", ".kt", ".cs", ".php", ".rs",
    ".json", ".yaml", ".yml", ".toml", ".tf", ".tfvars",
    ".sh", ".bash", ".env", ".example", ".sample", ".txt", ".md",
}

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__",
    "dist", "build", ".next", ".terraform", "vendor",
}

# Verified retirement rules (2026-2027)
MODEL_RULES: List[Dict[str, Any]] = [
    {
        "id": "OPENAI_FT_LEGACY",
        "vendor": "OpenAI",
        "pattern": re.compile(r"\bft:(?:gpt-4o|gpt-4\.1)(?:-[a-zA-Z0-9._-]+)?(?::[a-zA-Z0-9._-]+)*"),
        "retirement_date": "2027-01-14",
        "replacement": "Retrain or migrate to gpt-6-luna prompt/eval pipeline (FT job creation ends 2027-01-06)",
        "severity": "CRITICAL",
        "luna_trap_check": True,
        "notes": "Fine-tuned GPT-4o/4.1 models stop serving on 2027-01-14; self-serve FT job creation ends 2027-01-06.",
    },
    {
        "id": "AZURE_GPT4O_2024_05_13",
        "vendor": "Azure OpenAI",
        "pattern": re.compile(r"\bgpt-4o-2024-05-13\b|(?:\"2024-05-13\"|'2024-05-13')"),
        "retirement_date": "2027-01-14",
        "replacement": "gpt-5.1 (auto-upgrade on Standard; Provisioned stops unless migrated)",
        "severity": "CRITICAL",
        "luna_trap_check": False,
        "notes": "Azure retires gpt-4o 2024-05-13 on 2027-01-14 (Standard auto-upgrades to gpt-5.1; Provisioned returns 410).",
    },
    {
        "id": "OPENAI_GPT4O_MINI",
        "vendor": "OpenAI",
        "pattern": re.compile(r"(?<!ft:)\bgpt-4o-mini(?:-\d{4}-\d{2}-\d{2})?\b"),
        "retirement_date": "2027-01-14",
        "replacement": "gpt-6-luna",
        "severity": "CRITICAL",
        "luna_trap_check": True,
        "notes": "Removed from OpenAI API on 2027-01-14. Official replacement: gpt-6-luna ($0.10/$0.50 per 1M tokens).",
    },
    {
        "id": "OPENAI_GPT4O",
        "vendor": "OpenAI",
        "pattern": re.compile(r"(?<!ft:)\bgpt-4o(?:-(?:2024-08-06|2024-11-20))?\b"),
        "retirement_date": "2027-01-14",
        "replacement": "gpt-6-luna",
        "severity": "CRITICAL",
        "luna_trap_check": True,
        "notes": "Removed from OpenAI API on 2027-01-14. Official replacement: gpt-6-luna (reasons by default).",
    },
    {
        "id": "OPENAI_GPT41_MINI",
        "vendor": "OpenAI",
        "pattern": re.compile(r"(?<!ft:)\bgpt-4\.1-mini(?:-\d{4}-\d{2}-\d{2})?\b"),
        "retirement_date": "2027-01-14",
        "replacement": "gpt-6-luna",
        "severity": "CRITICAL",
        "luna_trap_check": True,
        "notes": "Removed from OpenAI API on 2027-01-14. Official replacement: gpt-6-luna.",
    },
    {
        "id": "OPENAI_GPT41",
        "vendor": "OpenAI",
        "pattern": re.compile(r"(?<!ft:)\bgpt-4\.1(?:-\d{4}-\d{2}-\d{2})?\b"),
        "retirement_date": "2027-01-14",
        "replacement": "gpt-6-luna",
        "severity": "CRITICAL",
        "luna_trap_check": True,
        "notes": "Removed from OpenAI API on 2027-01-14. Official replacement: gpt-6-luna.",
    },
    {
        "id": "ANTHROPIC_CLAUDE_OPUS_45",
        "vendor": "Anthropic",
        "pattern": re.compile(r"\bclaude-opus-4-5(?:-20251101)?\b"),
        "retirement_date": "2027-01-22",
        "replacement": "claude-opus-5-5",
        "severity": "HIGH",
        "luna_trap_check": False,
        "notes": "Retires 2027-01-22 and returns 404 not_found_error. Official replacement: claude-opus-5-5.",
    },
    {
        "id": "ANTHROPIC_CLAUDE_SONNET_45",
        "vendor": "Anthropic",
        "pattern": re.compile(r"\bclaude-sonnet-4-5(?:-20250929)?\b"),
        "retirement_date": "2026-11-30",
        "replacement": "claude-sonnet-5-5",
        "severity": "RETIRED",
        "luna_trap_check": False,
        "notes": "Already retired on 2026-11-30 (returns 404). Replace immediately with claude-sonnet-5-5.",
    },
    {
        "id": "BEDROCK_CLAUDE_OPUS_41",
        "vendor": "Amazon Bedrock",
        "pattern": re.compile(r"anthropic\.claude-opus-4-1-20250805-v1:0"),
        "retirement_date": "2027-01-08",
        "replacement": "anthropic.claude-opus-5-5-v1:0",
        "severity": "CRITICAL",
        "luna_trap_check": False,
        "notes": "Amazon Bedrock EOL on 2027-01-08 (returns ValidationException/404 after cutoff).",
    },
    {
        "id": "BEDROCK_CLAUDE_SONNET_45",
        "vendor": "Amazon Bedrock",
        "pattern": re.compile(r"anthropic\.claude-sonnet-4-5-20250929-v1:0"),
        "retirement_date": "2027-01-08",
        "replacement": "anthropic.claude-sonnet-5-5-v1:0",
        "severity": "HIGH",
        "luna_trap_check": False,
        "notes": "Enters higher-priced Bedrock Public Extended Access on 2027-01-08 (final EOL 2027-04-08).",
    },
    {
        "id": "BEDROCK_CLAUDE_OPUS_45",
        "vendor": "Amazon Bedrock",
        "pattern": re.compile(r"anthropic\.claude-opus-4-5-20251101-v1:0"),
        "retirement_date": "2027-02-23",
        "replacement": "anthropic.claude-opus-5-5-v1:0",
        "severity": "HIGH",
        "luna_trap_check": False,
        "notes": "Enters higher-priced Bedrock Public Extended Access on 2027-02-23 (final EOL 2027-05-23).",
    },
]

TRAP_PATTERNS: List[Tuple[str, re.Pattern[str], str]] = [
    (
        "LUNA_SAMPLING_CONFLICT",
        re.compile(r"""["']?(?:temperature|top_p|top_logprobs)["']?\s*[:=]"""),
        "temperature / top_p / top_logprobs fail on gpt-6-luna unless reasoning_effort is explicitly 'none'.",
    ),
    (
        "LUNA_TOOLS_REASONING_TRAP",
        re.compile(r"""["']?(?:tools|functions|function_call|tool_choice)["']?\s*[:=]"""),
        "Chat Completions function/tool calls on gpt-6-luna require reasoning_effort='none'.",
    ),
    (
        "LUNA_MAX_TOKENS_TRUNCATION",
        re.compile(r"""["']?max_tokens["']?\s*[:=]"""),
        "Switch max_tokens to max_completion_tokens; reasoning tokens count against the output cap.",
    ),
]

N8N_NODE_MARKER = re.compile(r'"type"\s*:\s*"@n8n/n8n-nodes-langchain\.lmChatOpenAi"|n8n-nodes-base\.openAi')


def days_until(date_str: str, today: Optional[datetime.date] = None) -> int:
    ref = today or datetime.date.today()
    target = datetime.date.fromisoformat(date_str)
    return (target - ref).days


def should_scan_file(path: pathlib.Path) -> bool:
    if not path.is_file():
        return False
    name_lower = path.name.lower()
    if name_lower.startswith(".env"):
        return True
    if path.suffix.lower() in SCAN_EXTENSIONS:
        try:
            return path.stat().st_size <= 2_000_000
        except OSError:
            return False
    return False


def iter_files(root: pathlib.Path) -> List[pathlib.Path]:
    if root.is_file():
        return [root] if should_scan_file(root) else []
    results: List[pathlib.Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        base = pathlib.Path(dirpath)
        for fn in sorted(filenames):
            p = base / fn
            if should_scan_file(p):
                results.append(p)
    return results


def audit_directory(root: pathlib.Path, today: Optional[datetime.date] = None) -> Dict[str, Any]:
    files = iter_files(root)
    findings: List[Dict[str, Any]] = []
    traps: List[Dict[str, Any]] = []
    n8n_files: List[str] = []

    for fp in files:
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        rel = str(fp.relative_to(root)) if root.is_dir() else fp.name
        lines = text.splitlines()
        file_has_luna_target = False
        is_n8n = fp.suffix.lower() == ".json" and bool(N8N_NODE_MARKER.search(text))
        if is_n8n:
            n8n_files.append(rel)

        for lineno, line in enumerate(lines, start=1):
            matched_spans: List[Tuple[int, int]] = []
            for rule in MODEL_RULES:
                for m in rule["pattern"].finditer(line):
                    span = m.span()
                    # Avoid double-counting shorter substring inside an already matched token
                    if any(s <= span[0] and span[1] <= e for s, e in matched_spans):
                        continue
                    matched_spans.append(span)
                    if rule["luna_trap_check"]:
                        file_has_luna_target = True
                    d_left = days_until(rule["retirement_date"], today)
                    findings.append(
                        {
                            "file": rel,
                            "line": lineno,
                            "rule_id": rule["id"],
                            "vendor": rule["vendor"],
                            "matched_model": m.group(0),
                            "retirement_date": rule["retirement_date"],
                            "days_remaining": d_left,
                            "severity": rule["severity"],
                            "replacement": rule["replacement"],
                            "n8n_workflow": is_n8n,
                        }
                    )

        if file_has_luna_target:
            has_reasoning_none = bool(re.search(r"""reasoning_effort["']?\s*[:=]\s*["']none["']""", text))
            for lineno, line in enumerate(lines, start=1):
                for trap_id, pat, msg in TRAP_PATTERNS:
                    if trap_id in ("LUNA_SAMPLING_CONFLICT", "LUNA_TOOLS_REASONING_TRAP") and has_reasoning_none:
                        continue
                    if pat.search(line):
                        traps.append(
                            {
                                "file": rel,
                                "line": lineno,
                                "trap_id": trap_id,
                                "message": msg,
                                "snippet": line.strip()[:100],
                            }
                        )

    by_vendor: Dict[str, int] = {}
    for f in findings:
        by_vendor[f["vendor"]] = by_vendor.get(f["vendor"], 0) + 1

    return {
        "files_scanned": len(files),
        "total_deprecated_refs": len(findings),
        "total_breaking_traps": len(traps),
        "n8n_workflows_detected": len(n8n_files),
        "by_vendor": by_vendor,
        "findings": findings,
        "breaking_traps": traps,
        "openai_days_left": days_until("2027-01-14", today),
        "anthropic_opus_days_left": days_until("2027-01-22", today),
    }


def render_markdown_summary(report: Dict[str, Any], site_url: str, checkout_49: str = "", checkout_249: str = "") -> str:
    clean_site = site_url.rstrip("/")
    lines = [
        "## ModelShift — LLM API Deprecation & Breaking-Parameter Audit",
        "",
        f"- **OpenAI `gpt-4o` / `gpt-4.1` / `ft:*` Shutdown (`2027-01-14`)**: **{report['openai_days_left']} days remaining**",
        f"- **Anthropic `claude-opus-4-5` Shutdown (`2027-01-22`)**: **{report['anthropic_opus_days_left']} days remaining**",
        f"- **Files Scanned**: `{report['files_scanned']}` (n8n workflows: `{report['n8n_workflows_detected']}`)",
        f"- **Deprecated Model References Found**: `{report['total_deprecated_refs']}`",
        f"- **Breaking `gpt-6-luna` Parameter Traps Detected**: `{report['total_breaking_traps']}`",
        "",
    ]

    if report["findings"]:
        lines.append("### Deprecated Model References")
        lines.append("")
        lines.append("| File:Line | Vendor | Model ID | Retires | Days Left | Recommended Target |")
        lines.append("| --- | --- | --- | --- | ---: | --- |")
        for item in report["findings"][:60]:
            d_str = "RETIRED" if item["days_remaining"] < 0 else str(item["days_remaining"])
            lines.append(
                f"| `{item['file']}:{item['line']}` | {item['vendor']} | `{item['matched_model']}` "
                f"| `{item['retirement_date']}` | {d_str} | `{item['replacement']}` |"
            )
        if len(report["findings"]) > 60:
            lines.append(f"| ... | ... | *(+{len(report['findings']) - 60} more)* | ... | ... | ... |")
        lines.append("")

    if report["breaking_traps"]:
        lines.append("### Breaking `gpt-6-luna` Migration Traps (Not a Drop-In String Replace)")
        lines.append("")
        for t in report["breaking_traps"][:30]:
            lines.append(f"- `{t['file']}:{t['line']}` **`{t['trap_id']}`**: {t['message']}")
        lines.append("")

    lines.append("### Next Step: Air-Gapped Patch Preview & Automated Codemod")
    lines.append(f"- Free air-gapped browser scanner & diff preview (`CSP default-src 'none'`): {clean_site}/")
    if checkout_49:
        lines.append(f"- **ModelShift Auto-Codemod Pro CLI ($49 Team License)**: {checkout_49}")
    if checkout_249:
        lines.append(f"- **ModelShift Agency Multi-Repo License ($249)**: {checkout_249}")
    return "\n".join(lines) + "\n"


def parse_args(argv: List[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Air-gapped LLM API EOL & breaking-parameter auditor")
    p.add_argument("--path", default=".", help="Directory or file to scan")
    p.add_argument("--fail-on-found", action="store_true", help="Exit 1 if deprecated models or traps are found")
    p.add_argument("--json-out", default="", help="Optional path to write JSON audit report")
    p.add_argument("--summary-out", default="", help="Optional path to write Markdown summary")
    p.add_argument("--site-url", default=DEFAULT_SITE_URL, help="Toolkit URL for summary links")
    p.add_argument("--checkout-49", default="", help="Optional $49 Pro CLI checkout URL")
    p.add_argument("--checkout-249", default="", help="Optional $249 Agency checkout URL")
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    target = pathlib.Path(args.path).resolve()
    if not target.exists():
        print(f"Error: scan path does not exist: {target}", file=sys.stderr)
        return 2

    report = audit_directory(target)
    md = render_markdown_summary(report, args.site_url, args.checkout_49, args.checkout_249)
    print(md)

    if args.json_out:
        out_p = pathlib.Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    summary_path = args.summary_out or os.environ.get("GITHUB_STEP_SUMMARY", "")
    if summary_path:
        sp = pathlib.Path(summary_path)
        sp.parent.mkdir(parents=True, exist_ok=True)
        with sp.open("a", encoding="utf-8") as fh:
            fh.write(md)

    if args.fail_on_found and (report["total_deprecated_refs"] > 0 or report["total_breaking_traps"] > 0):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
