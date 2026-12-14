"""OWASP Top 10 and API Security Top 10 code audit engine."""

from __future__ import annotations

import ast
import os
from pathlib import Path
import re
from typing import Any

OWASP_TOP10_RULES = [
    {
        "category": "A01:2021-Broken Access Control",
        "name": "Potential IDOR / Direct Parameter Object Lookup",
        "pattern": re.compile(r"""(?:SELECT\s+.*FROM\s+\w+\s+WHERE\s+(?:id|user_id)\s*=\s*['"]?\s*\+\s*(?:req|request)|params\[['"]id['"]\])""", re.IGNORECASE),
        "severity": "High",
        "remediation": "Validate that the authenticated session owns the requested object ID before retrieval.",
    },
    {
        "category": "A02:2021-Cryptographic Failures",
        "name": "Insecure Pseudo-Random Number Generator for Security",
        "pattern": re.compile(r"""\b(?:random\.random\(\)|random\.randint\(|Math\.random\(\))\b"""),
        "severity": "Medium",
        "remediation": "Use cryptographically secure random number generators (secrets module in Python, crypto.getRandomValues in JS).",
    },
    {
        "category": "A03:2021-Injection",
        "name": "Server-Side Template Injection (SSTI)",
        "pattern": re.compile(r"""render_template_string\s*\("""),
        "severity": "Critical",
        "remediation": "Do not pass user-controlled input directly into template string renderers.",
    },
    {
        "category": "A05:2021-Security Misconfiguration",
        "name": "Production Debug Mode Enabled",
        "pattern": re.compile(r"""(?i)(?:app\.run\([^)]*debug\s*=\s*True|DEBUG\s*=\s*True)"""),
        "severity": "High",
        "remediation": "Disable debug mode in production to avoid exposing interactive debug consoles and stack traces.",
    },
    {
        "category": "A07:2021-Identification and Authentication Failures",
        "name": "JWT Signature Verification Disabled",
        "pattern": re.compile(r"""(?i)(?:jwt\.decode\([^)]*verify\s*=\s*False|algorithms\s*=\s*\[['"]none['"]\])"""),
        "severity": "Critical",
        "remediation": "Always verify JWT signatures and specify accepted secure signature algorithms (e.g. HS256, RS256).",
    },
    {
        "category": "A10:2021-Server-Side Request Forgery (SSRF)",
        "name": "Unvalidated Outbound Request from User Input",
        "pattern": re.compile(r"""(?:requests\.(?:get|post)\s*\(\s*(?:request|req)\.(?:args|params|body|GET)\[|fetch\s*\(\s*req\.(?:query|body)\.)"""),
        "severity": "High",
        "remediation": "Validate outbound URLs against a strict allowlist of domains and block private/internal IP ranges (127.0.0.1, 10.0.0.0/8, 169.254.169.254).",
    },
]

OWASP_API_RULES = [
    {
        "category": "API1:2023-Broken Object Level Authorization",
        "name": "Unchecked Path Parameter Object Lookup",
        "pattern": re.compile(r"""(?:@(?:app|router)\.(?:get|post|put|delete)\(['"]/[^'"]*\{(?:id|user_id|doc_id)\}['"]|router\.(?:get|post)\(['"]/[^'"]*:(?:id|user_id)['"])"""),
        "severity": "Medium",
        "remediation": "Ensure route handler verifies the user has authorization for the exact entity identified by the path param.",
    },
    {
        "category": "API3:2023-Broken Object Property Level Authorization",
        "name": "Mass Assignment Vulnerability Risk",
        "pattern": re.compile(r"""(?:\.update\s*\(\s*request\.(?:json|POST)\)|\.create\s*\(\s*\*\*request\.json|new\s+\w+\s*\(\s*req\.body\s*\))"""),
        "severity": "High",
        "remediation": "Use explicit schema DTOs / Pydantic models to strictly whitelist allowed input fields.",
    },
    {
        "category": "API8:2023-Security Misconfiguration",
        "name": "Permissive Wildcard CORS Configuration",
        "pattern": re.compile(r"""(?i)(?:CORSMiddleware[^)]*allow_origins\s*=\s*\[['"]\*['"]\]|res\.setHeader\(['"]Access-Control-Allow-Origin['"],\s*['"]\*['"]\))"""),
        "severity": "Medium",
        "remediation": "Avoid wildcard CORS origins if the API handles authenticated user sessions or credentials.",
    },
]

IGNORE_DIRS = {".git", ".venv", "node_modules", "dist", "build", "__pycache__", ".mcp_memory"}
SOURCE_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".php", ".java"}


def _ast_scan_owasp_python(f_path: Path, text: str) -> list[dict[str, Any]]:
    """Run AST checks for Python OWASP Top 10 risks (SSTI, SSRF, JWT verify=False, Debug mode, Weak PRNG)."""
    out: list[dict[str, Any]] = []
    lines = text.splitlines()
    try:
        tree = ast.parse(text, filename=str(f_path))
    except SyntaxError:
        return out

    def _cname(fn: ast.AST) -> str:
        if isinstance(fn, ast.Name):
            return fn.id
        if isinstance(fn, ast.Attribute):
            p = _cname(fn.value)
            return f"{p}.{fn.attr}" if p else fn.attr
        return ""

    def _add(cat: str, name: str, sev: str, node: ast.AST, rem: str) -> None:
        ln = getattr(node, "lineno", 1)
        snip = lines[ln - 1].strip()[:140] if 0 < ln <= len(lines) else ""
        out.append({
            "category": cat,
            "name": name,
            "severity": sev,
            "file": str(f_path),
            "line": ln,
            "engine": "Python AST",
            "snippet": snip,
            "remediation": rem,
        })

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            cname = _cname(node.func)
            if cname.endswith("render_template_string"):
                _add("A03:2021-Injection", "Server-Side Template Injection (SSTI)", "Critical", node, "Use templated HTML files with autoescaping rather than render_template_string.")
            elif cname.startswith("jwt.decode"):
                for kw in node.keywords:
                    if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                        _add("A07:2021-Identification and Authentication Failures", "JWT Signature Verification Disabled", "Critical", node, "Enable JWT signature verification.")
                    if kw.arg == "options" and isinstance(kw.value, ast.Dict):
                        for k, v in zip(kw.value.keys, kw.value.values):
                            if isinstance(k, ast.Constant) and k.value == "verify_signature" and isinstance(v, ast.Constant) and v.value is False:
                                _add("A07:2021-Identification and Authentication Failures", "JWT Signature Verification Disabled (options)", "Critical", node, "Remove verify_signature=False from jwt.decode options.")
            elif cname.endswith(".run") or cname == "uvicorn.run":
                for kw in node.keywords:
                    if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        _add("A05:2021-Security Misconfiguration", "Production Debug Mode Enabled", "High", node, "Disable debug=True in production.")
            elif cname in ("random.random", "random.randint", "random.choice") and any(w in str(f_path).lower() for w in ("auth", "token", "secret", "session", "crypto", "key")):
                _add("A02:2021-Cryptographic Failures", "Non-Cryptographic PRNG in Security Path", "Medium", node, "Use the Python `secrets` module for tokens or keys.")
            elif cname in ("requests.get", "requests.post", "requests.request", "urllib.request.urlopen"):
                if node.args and not isinstance(node.args[0], ast.Constant):
                    arg_src = ast.unparse(node.args[0]) if hasattr(ast, "unparse") else ""
                    if any(src in arg_src for src in ("request.", "req.", "user_", "target_url", "query_params")):
                        _add("A10:2021-Server-Side Request Forgery (SSRF)", "Dynamic URL in Outbound HTTP Request", "High", node, "Validate domain against allowlist and block private IPs/link-local metadata.")
    return out


def audit_owasp_top10(target_path: str, max_findings: int = 100) -> dict[str, Any]:
    """Audit codebase against OWASP Top 10 (2021) using Python AST + multi-language security rules."""
    path = Path(target_path).resolve()
    if not path.exists():
        return {"error": f"Path not found: {target_path}"}

    findings = []
    files_scanned = 0

    def scan_file(f_path: Path):
        nonlocal files_scanned
        try:
            text = f_path.read_text(encoding="utf-8", errors="ignore")
            if f_path.suffix.lower() == ".py":
                findings.extend(_ast_scan_owasp_python(f_path, text))
            for line_no, line in enumerate(text.splitlines(), start=1):
                if len(line) > 1000 or line.strip().startswith(("#", "//", "/*")):
                    continue
                for rule in OWASP_TOP10_RULES:
                    if f_path.suffix.lower() == ".py" and rule["category"].startswith(("A03:", "A07:", "A05:")):
                        continue  # Handled accurately by AST above
                    if rule["pattern"].search(line):
                        findings.append({
                            "category": rule["category"],
                            "name": rule["name"],
                            "severity": rule["severity"],
                            "file": str(f_path),
                            "line": line_no,
                            "engine": "Pattern Rule",
                            "snippet": line.strip()[:140],
                            "remediation": rule["remediation"],
                        })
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
                if f_path.suffix.lower() in SOURCE_EXTS:
                    scan_file(f_path)
                    if len(findings) >= max_findings:
                        break
            if len(findings) >= max_findings:
                break

    return {
        "target": str(path),
        "framework": "OWASP Top 10 (2021)",
        "engine": "Python AST + Multi-Language Rule Scanner",
        "files_scanned": files_scanned,
        "violations_found": len(findings),
        "findings": findings[:max_findings],
    }


def _ast_scan_api_python(f_path: Path, text: str) -> list[dict[str, Any]]:
    """AST scan for Python API routes: wildcard CORS, Starlette/FastAPI unvalidated json unpacking, debug."""
    out: list[dict[str, Any]] = []
    lines = text.splitlines()
    try:
        tree = ast.parse(text, filename=str(f_path))
    except SyntaxError:
        return out

    def _add(cat: str, name: str, sev: str, node: ast.AST, rem: str) -> None:
        ln = getattr(node, "lineno", 1)
        snip = lines[ln - 1].strip()[:140] if 0 < ln <= len(lines) else ""
        out.append({
            "category": cat,
            "name": name,
            "severity": sev,
            "file": str(f_path),
            "line": ln,
            "engine": "Python AST",
            "snippet": snip,
            "remediation": rem,
        })

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn_src = ast.unparse(node.func) if hasattr(ast, "unparse") else ""
            if "CORSMiddleware" in fn_src or fn_src.endswith(".add_middleware"):
                for kw in node.keywords:
                    if kw.arg == "allow_origins" and isinstance(kw.value, (ast.List, ast.Tuple)):
                        for elt in kw.value.elts:
                            if isinstance(elt, ast.Constant) and elt.value == "*":
                                _add("API8:2023-Security Misconfiguration", "Permissive Wildcard CORS (allow_origins=['*'])", "Medium", node, "Restrict CORS allow_origins to explicit trusted frontend origins.")
            elif fn_src.endswith((".update", ".create", ".filter_by")):
                for kw in node.keywords:
                    if kw.arg is None:
                        val_src = ast.unparse(kw.value) if hasattr(ast, "unparse") else ""
                        if "request." in val_src or "body" in val_src or "payload" in val_src:
                            _add("API3:2023-Broken Object Property Level Authorization", "Mass Assignment via Unfiltered Dict Unpacking (**)", "High", node, "Validate request payload with an explicit Pydantic/DTO schema before persistence.")
    return out


def audit_api_security(target_path: str, max_findings: int = 100) -> dict[str, Any]:
    """Audit API route handlers and endpoints against OWASP API Security Top 10 (AST + Pattern)."""
    path = Path(target_path).resolve()
    if not path.exists():
        return {"error": f"Path not found: {target_path}"}

    findings = []
    files_scanned = 0

    def scan_file(f_path: Path):
        nonlocal files_scanned
        try:
            text = f_path.read_text(encoding="utf-8", errors="ignore")
            if f_path.suffix.lower() == ".py":
                findings.extend(_ast_scan_api_python(f_path, text))
            for line_no, line in enumerate(text.splitlines(), start=1):
                if len(line) > 1000 or line.strip().startswith(("#", "//", "/*")):
                    continue
                for rule in OWASP_API_RULES:
                    if f_path.suffix.lower() == ".py" and rule["category"].startswith("API8:"):
                        continue  # AST covers CORSMiddleware
                    if rule["pattern"].search(line):
                        findings.append({
                            "category": rule["category"],
                            "name": rule["name"],
                            "severity": rule["severity"],
                            "file": str(f_path),
                            "line": line_no,
                            "engine": "Pattern Rule",
                            "snippet": line.strip()[:140],
                            "remediation": rule["remediation"],
                        })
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
                if f_path.suffix.lower() in SOURCE_EXTS:
                    scan_file(f_path)
                    if len(findings) >= max_findings:
                        break
            if len(findings) >= max_findings:
                break

    return {
        "target": str(path),
        "framework": "OWASP API Security Top 10 (2023)",
        "engine": "Python AST + Route Pattern Analyzer",
        "files_scanned": files_scanned,
        "violations_found": len(findings),
        "findings": findings[:max_findings],
    }
