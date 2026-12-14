"""AI and LLM application security audit (OWASP Top 10 for LLMs)."""

from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Any

LLM_SEC_RULES = [
    {
        "category": "LLM01: Prompt Injection Risk",
        "name": "Direct User Input Concatenated into System Prompt",
        "pattern": re.compile(r"""(?:f["'].*(?:system|prompt).*\{[a-zA-Z0-9_]*(?:user|input|query|message)\}.*["']|\.system\s*\(\s*f["'].*\{)"""),
        "severity": "High",
        "remediation": "Separate system instructions and untrusted user input using clear message roles or strict XML/Markdown delimiters.",
    },
    {
        "category": "LLM01: Unbounded Template Placeholder",
        "name": "Unescaped User Variable Interpolated Directly in Prompt Template",
        "pattern": re.compile(r"""(?i)\{(?:user_input|user_prompt|raw_query|untrusted_text|query)\}|ignore\s+(?:previous|all)\s+instructions|system\s+override"""),
        "severity": "Medium",
        "remediation": "Wrap untrusted user variables inside explicit boundary tags (e.g. <user_data>...</user_data>) and harden system instructions.",
    },
    {
        "category": "LLM02: Insecure Output Handling",
        "name": "Unvalidated LLM Output Passed to Execution Sinks",
        "pattern": re.compile(r"""(?:eval\s*\(\s*(?:response|completion|ai_output|llm_out)|subprocess\.(?:Popen|run)\s*\(\s*(?:response|completion|ai_output|llm_out))"""),
        "severity": "Critical",
        "remediation": "Treat LLM outputs as untrusted user input. Never execute raw model output directly in shell or eval.",
    },
    {
        "category": "LLM02: Insecure Output Handling (SQL Injection via LLM)",
        "name": "Raw LLM Output Executed Directly as SQL Query",
        "pattern": re.compile(r"""(?:cursor|db)\.execute\s*\(\s*(?:sql_query|generated_sql|response\.content|completion\.text)"""),
        "severity": "High",
        "remediation": "Validate and constrain AI-generated SQL using read-only database connections and query validation parsers.",
    },
    {
        "category": "LLM07: Insecure Plugin / Tool Execution",
        "name": "Unconstrained Shell or File Write Tool Exposed Without Allowlist",
        "pattern": re.compile(r"""(?:os\.system|subprocess\.(?:run|Popen))\s*\([^)]*(?:tool_args|model_args|llm_cmd)"""),
        "severity": "Critical",
        "remediation": "Enforce strict parameter validation and path/command allowlists before executing LLM-triggered tools.",
    },
]

IGNORE_DIRS = {".git", ".venv", "node_modules", "dist", "build", "__pycache__", ".mcp_memory"}


def audit_prompt_injection(target_path: str, max_findings: int = 50) -> dict[str, Any]:
    """Audit AI/LLM codebase or raw prompt template against OWASP LLM Top 10 injection & output execution risks."""
    raw_input = (target_path or "").strip()
    path = Path(raw_input).resolve() if raw_input else Path(".")
    findings = []
    files_scanned = 0

    def scan_text_lines(lines_iter, source_label: str) -> None:
        for line_no, line in enumerate(lines_iter, start=1):
            if len(line) > 2000 or line.strip().startswith(("#", "//")):
                continue
            for rule in LLM_SEC_RULES:
                if rule["pattern"].search(line):
                    findings.append({
                        "category": rule["category"],
                        "name": rule["name"],
                        "severity": rule["severity"],
                        "file": source_label,
                        "line": line_no,
                        "snippet": line.strip()[:140],
                        "remediation": rule["remediation"],
                    })

    # Support direct prompt text evaluation if target_path does not exist as a filesystem path
    if not path.exists():
        if "\n" in raw_input or "{" in raw_input or len(raw_input.split()) >= 3:
            scan_text_lines(raw_input.splitlines(), "<inline_prompt_template>")
            return {
                "target": "<inline_prompt_template>",
                "mode": "inline_prompt_inspection",
                "framework": "OWASP Top 10 for Large Language Model Applications",
                "files_scanned": 1,
                "violations_found": len(findings),
                "findings": findings[:max_findings],
            }
        return {"error": f"Path not found: {target_path}"}

    def scan_file(f_path: Path):
        nonlocal files_scanned
        try:
            with f_path.open("r", encoding="utf-8", errors="ignore") as f:
                scan_text_lines(f, str(f_path))
            files_scanned += 1
        except Exception:
            pass

    if path.is_file():
        scan_file(path)
    else:
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
            for f in files:
                f_path = Path(root) / f
                if f_path.suffix.lower() in (".py", ".js", ".ts", ".md", ".txt"):
                    scan_file(f_path)
                    if len(findings) >= max_findings:
                        break
            if len(findings) >= max_findings:
                break

    return {
        "target": str(path),
        "mode": "codebase_scan",
        "framework": "OWASP Top 10 for Large Language Model Applications",
        "files_scanned": files_scanned,
        "violations_found": len(findings),
        "findings": findings[:max_findings],
    }
