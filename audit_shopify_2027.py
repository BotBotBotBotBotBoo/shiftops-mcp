#!/usr/bin/env python3
"""
ShopifyShift — Air-Gapped Shopify 2027 ScriptTag & Expiring Token Auditor (audit_shopify_2027.py)

Zero external dependencies (Python 3 stdlib only). Zero outbound network calls.
Designed to run locally, via AI Coding Agents (SKILL.md), or as a GitHub Action.

Covers Shopify's 2027 mandatory platform cutoffs:
  1. 2027-01-01: Public apps must migrate to expiring OAuth access tokens.
  2. 2027-03-01: Shopify stops injecting ALL ScriptTags into online storefronts
                 (creation/updates already blocked since 2026-10-01 across all API versions).
  3. 2027-04-01: Non-expiring access tokens start returning HTTP 403 errors.

Also parses Shopify storefront HTML `asyncLoad()` URL arrays offline and classifies
each active ScriptTag URL into Web Pixel Extension vs Theme App Extension (App Embed).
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
import urllib.parse


DEFAULT_SITE_URL = "https://botbotbotbotbotboo.github.io/shopify-scripttag-migrator"

SCAN_EXTENSIONS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".rb", ".py", ".php", ".go", ".java",
    ".graphql", ".gql", ".liquid", ".html", ".htm",
    ".json", ".yaml", ".yml", ".toml", ".env",
}

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__",
    "dist", "build", ".next", ".shopify", "vendor",
}

ANALYTICS_HINTS = (
    "analytics", "pixel", "gtag", "googletagmanager", "doubleclick", "facebook",
    "fbevents", "tiktok", "snapchat", "pinterest", "klaviyo", "hotjar", "clarity",
    "segment", "mixpanel", "amplitude", "heap", "matomo", "plausible", "criteo",
    "taboola", "outbrain", "bing", "bat.js", "track", "conversion", "attribution",
)

CODE_RULES: List[Dict[str, Any]] = [
    {
        "id": "SHOPIFY_GQL_SCRIPTTAG_CREATE",
        "pattern": re.compile(r"\bscriptTagCreate\b"),
        "cutoff": "2026-10-01 (Blocked) / 2027-03-01 (Removed)",
        "severity": "CRITICAL",
        "replacement": "Theme App Extension (App Embed Block) or Web Pixel Extension",
        "note": "scriptTagCreate mutation fails on all API versions since Oct 1, 2026.",
    },
    {
        "id": "SHOPIFY_GQL_SCRIPTTAG_UPDATE",
        "pattern": re.compile(r"\bscriptTagUpdate\b"),
        "cutoff": "2026-10-01 (Blocked) / 2027-03-01 (Removed)",
        "severity": "CRITICAL",
        "replacement": "Theme App Extension (App Embed Block) or Web Pixel Extension",
        "note": "scriptTagUpdate mutation fails on all API versions since Oct 1, 2026.",
    },
    {
        "id": "SHOPIFY_REST_SCRIPTTAGS",
        "pattern": re.compile(r"/script_tags(?:/\d+)?\.json\b|\bScriptTag\.(?:create|save|update)\b"),
        "cutoff": "2026-10-01 (Blocked) / 2027-03-01 (Removed)",
        "severity": "CRITICAL",
        "replacement": "Migrate to App Embed Block or Web Pixel; keep scriptTagDelete for cleanup",
        "note": "REST ScriptTag POST/PUT rejected since Oct 1, 2026; storefront injection ends Mar 1, 2027.",
    },
    {
        "id": "SHOPIFY_CHECKOUT_LIQUID",
        "pattern": re.compile(r"\bcheckout\.liquid\b|Shopify\.Checkout\.OrderStatus"),
        "cutoff": "Already Removed / Legacy",
        "severity": "HIGH",
        "replacement": "Checkout UI Extensions & Web Pixels",
        "note": "ScriptTags on Order Status Page stopped working Aug 26, 2026.",
    },
    {
        "id": "SHOPIFY_NON_EXPIRING_TOKEN_RISK",
        "pattern": re.compile(r"""(?:offline_access_token|/admin/oauth/access_token)"""),
        "cutoff": "2027-01-01 (Public Apps) / 2027-04-01 (HTTP 403)",
        "severity": "HIGH",
        "replacement": "Expiring offline access tokens + refresh_token rotation (expiring=1)",
        "note": "Verify token exchange uses expiring tokens & refresh_token before 2027-01-01 (403 on 2027-04-01).",
    },
]

ASYNC_LOAD_BLOCK_RE = re.compile(
    r"function\s+asyncLoad\s*\(\s*\)\s*\{.*?var\s+urls\s*=\s*\[(.*?)\]",
    flags=re.DOTALL,
)
QUOTED_URL_RE = re.compile(r"""["'](https?:\\?/\\?/[^"']+|\\?/\\?/[^"']+)["']""")


def days_until(date_str: str, today: Optional[datetime.date] = None) -> int:
    ref = today or datetime.date.today()
    return (datetime.date.fromisoformat(date_str) - ref).days


def classify_script_url(url: str) -> Tuple[str, str]:
    clean = url.replace("\\/", "/")
    lower = clean.lower()
    host = urllib.parse.urlparse(clean if clean.startswith("http") else "https:" + clean).netloc
    for hint in ANALYTICS_HINTS:
        if hint in lower:
            return ("WEB_PIXEL_EXTENSION", f"Analytics/tracking pattern ('{hint}') on {host or 'external host'}")
    return ("THEME_APP_EMBED", f"Storefront widget/DOM script on {host or 'external host'}")


def extract_async_load_urls(html_text: str) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    seen = set()
    for blk in ASYNC_LOAD_BLOCK_RE.finditer(html_text):
        arr_body = blk.group(1)
        for m in QUOTED_URL_RE.finditer(arr_body):
            raw = m.group(1).replace("\\/", "/")
            if raw.startswith("//"):
                raw = "https:" + raw
            if raw in seen:
                continue
            seen.add(raw)
            rec_target, reason = classify_script_url(raw)
            parsed = urllib.parse.urlparse(raw)
            out.append(
                {
                    "url": raw,
                    "host": parsed.netloc,
                    "recommended_target": rec_target,
                    "reason": reason,
                }
            )
    return out


def should_scan(p: pathlib.Path) -> bool:
    if not p.is_file():
        return False
    if p.name.lower().startswith(".env"):
        return True
    if p.suffix.lower() in SCAN_EXTENSIONS:
        try:
            return p.stat().st_size <= 4_000_000
        except OSError:
            return False
    return False


def iter_files(root: pathlib.Path) -> List[pathlib.Path]:
    if root.is_file():
        return [root] if should_scan(root) else []
    files: List[pathlib.Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        base = pathlib.Path(dirpath)
        for fn in sorted(filenames):
            p = base / fn
            if should_scan(p):
                files.append(p)
    return files


def audit_path(root: pathlib.Path, today: Optional[datetime.date] = None) -> Dict[str, Any]:
    files = iter_files(root)
    code_findings: List[Dict[str, Any]] = []
    storefront_tags: List[Dict[str, Any]] = []

    for fp in files:
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(fp.relative_to(root)) if root.is_dir() else fp.name
        has_refresh_token = bool(re.search(r"\brefresh_token\b|\bexpiring\s*[:=]\s*['\"]?(?:1|true)", text))

        for lineno, line in enumerate(text.splitlines(), start=1):
            for rule in CODE_RULES:
                if rule["id"] == "SHOPIFY_NON_EXPIRING_TOKEN_RISK" and has_refresh_token:
                    continue
                if rule["pattern"].search(line):
                    code_findings.append(
                        {
                            "file": rel,
                            "line": lineno,
                            "rule_id": rule["id"],
                            "severity": rule["severity"],
                            "cutoff": rule["cutoff"],
                            "replacement": rule["replacement"],
                            "snippet": line.strip()[:100],
                        }
                    )

        if fp.suffix.lower() in (".html", ".htm", ".liquid") or "asyncLoad" in text:
            for tag in extract_async_load_urls(text):
                storefront_tags.append({"file": rel, **tag})

    return {
        "files_scanned": len(files),
        "code_findings_count": len(code_findings),
        "storefront_script_tags_count": len(storefront_tags),
        "code_findings": code_findings,
        "storefront_script_tags": storefront_tags,
        "days_to_expiring_tokens_2027_01_01": days_until("2027-01-01", today),
        "days_to_scripttag_shutdown_2027_03_01": days_until("2027-03-01", today),
        "days_to_token_403_cutoff_2027_04_01": days_until("2027-04-01", today),
    }


def render_markdown(report: Dict[str, Any], site_url: str, c79: str = "", c299: str = "") -> str:
    clean_site = site_url.rstrip("/")
    lines = [
        "## ShopifyShift — 2027 ScriptTag & Expiring Token Audit",
        "",
        f"- **Expiring Access Tokens Deadline (`2027-01-01`)**: **{report['days_to_expiring_tokens_2027_01_01']} days remaining** (`403` cutoff: `2027-04-01`)",
        f"- **Storefront ScriptTags Shutdown (`2027-03-01`)**: **{report['days_to_scripttag_shutdown_2027_03_01']} days remaining**",
        f"- **Files Scanned**: `{report['files_scanned']}`",
        f"- **Legacy API / Token Risks Found**: `{report['code_findings_count']}`",
        f"- **Active Storefront `asyncLoad` ScriptTags Found**: `{report['storefront_script_tags_count']}`",
        "",
    ]
    if report["code_findings"]:
        lines.append("### Legacy Code / Token Findings")
        lines.append("")
        lines.append("| File:Line | Rule | Severity | Cutoff | Recommended Migration |")
        lines.append("| --- | --- | --- | --- | --- |")
        for item in report["code_findings"][:50]:
            lines.append(
                f"| `{item['file']}:{item['line']}` | `{item['rule_id']}` | {item['severity']} | {item['cutoff']} | {item['replacement']} |"
            )
        lines.append("")

    if report["storefront_script_tags"]:
        lines.append("### Active Storefront ScriptTags (`asyncLoad` Inventory)")
        lines.append("")
        lines.append("| Source File | Script Host | Recommended Replacement | Classification Reason |")
        lines.append("| --- | --- | --- | --- |")
        for tag in report["storefront_script_tags"][:50]:
            lines.append(
                f"| `{tag['file']}` | `{tag['host']}` | **`{tag['recommended_target']}`** | {tag['reason']} |"
            )
        lines.append("")

    lines.append("### Next Step: Generate App Embed & Web Pixel Scaffolds Offline")
    lines.append(f"- Free air-gapped browser auditor & scaffold preview (`CSP default-src 'none'`): {clean_site}/")
    if c79:
        lines.append(f"- **ShopifyShift Pro Migration CLI ($79 one-time, instant ZIP download)**: {c79}")
    if c299:
        lines.append(f"- **ShopifyShift Agency Multi-Store Pack ($299 one-time)**: {c299}")
    return "\n".join(lines) + "\n"


def parse_args(argv: List[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Air-gapped Shopify 2027 ScriptTag & Expiring Token auditor")
    p.add_argument("--path", default=".", help="Repository or storefront HTML file to audit")
    p.add_argument("--fail-on-found", action="store_true", help="Exit 1 if legacy ScriptTags or token risks exist")
    p.add_argument("--json-out", default="", help="Write JSON audit report")
    p.add_argument("--summary-out", default="", help="Write Markdown summary")
    p.add_argument("--site-url", default=DEFAULT_SITE_URL)
    p.add_argument("--checkout-79", default="")
    p.add_argument("--checkout-299", default="")
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    target = pathlib.Path(args.path).resolve()
    if not target.exists():
        print(f"Error: path not found: {target}", file=sys.stderr)
        return 2

    report = audit_path(target)
    md = render_markdown(report, args.site_url, args.checkout_79, args.checkout_299)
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

    if args.fail_on_found and (report["code_findings_count"] > 0 or report["storefront_script_tags_count"] > 0):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
