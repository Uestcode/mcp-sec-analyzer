"""Static application security testing (SAST) rule scanner."""

from __future__ import annotations

import ast
import os
from pathlib import Path
import re
from typing import Any

SAST_RULES = [
    {
        "id": "SEC-JS-001",
        "name": "DOM-Based XSS Sink",
        "pattern": re.compile(r"""(?:\.innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML)"""),
        "severity": "Medium",
        "languages": [".js", ".jsx", ".ts", ".tsx"],
        "description": "Writing unescaped data to innerHTML or document.write creates XSS risks.",
    },
    {
        "id": "SEC-JS-002",
        "name": "Dynamic Code Evaluation (JS/TS)",
        "pattern": re.compile(r"""\b(?:eval|new\s+Function)\s*\("""),
        "severity": "High",
        "languages": [".js", ".jsx", ".ts", ".tsx"],
        "description": "Dynamic evaluation allows executing arbitrary strings as JavaScript code.",
    },
    {
        "id": "SEC-JS-003",
        "name": "Child Process Shell Execution",
        "pattern": re.compile(r"""(?:child_process\.exec\s*\(|execSync\s*\()"""),
        "severity": "High",
        "languages": [".js", ".ts"],
        "description": "Executing shell strings via child_process.exec risks command injection.",
    },
]

IGNORE_DIRS = {".git", ".venv", "node_modules", "dist", "build", "__pycache__", ".mcp_memory"}


class _PythonSASTVisitor(ast.NodeVisitor):
    """Real AST-based Python security scanner detecting multi-line unsafe calls without comment false positives."""

    def __init__(self, file_path: Path, lines: list[str]) -> None:
        self.file_path = file_path
        self.lines = lines
        self.findings: list[dict[str, Any]] = []

    def _add(self, rule_id: str, name: str, severity: str, node: ast.AST, description: str) -> None:
        line_no = getattr(node, "lineno", 1)
        snippet = self.lines[line_no - 1].strip()[:150] if 0 < line_no <= len(self.lines) else ""
        self.findings.append({
            "rule_id": rule_id,
            "name": name,
            "severity": severity,
            "file": str(self.file_path),
            "line": line_no,
            "engine": "Python AST",
            "code_snippet": snippet,
            "description": description,
        })

    @staticmethod
    def _call_name(func: ast.AST) -> str:
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            parent = _PythonSASTVisitor._call_name(func.value)
            return f"{parent}.{func.attr}" if parent else func.attr
        return ""

    @staticmethod
    def _kw_bool(node: ast.Call, key: str) -> bool | None:
        for kw in node.keywords:
            if kw.arg == key and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, bool):
                return kw.value.value
        return None

    def visit_Call(self, node: ast.Call) -> None:
        cname = self._call_name(node.func)
        short = cname.split(".")[-1] if cname else ""

        if cname in ("eval", "exec"):
            self._add("SEC-PY-003", "Dynamic Code Evaluation", "High", node, f"Chamada AST para `{cname}()` pode executar código arbitrário.")
        elif cname in ("os.system", "os.popen"):
            self._add("SEC-PY-001", "Command Injection via Shell", "High", node, f"Execução via `{cname}()` invoca shell do sistema.")
        elif cname in ("subprocess.Popen", "subprocess.run", "subprocess.call", "subprocess.check_output", "subprocess.check_call"):
            if self._kw_bool(node, "shell") is True:
                self._add("SEC-PY-001", "Command Injection via subprocess(shell=True)", "High", node, "`subprocess` com `shell=True` é vulnerável a injeção de comandos.")
        elif cname in ("pickle.load", "pickle.loads", "marshal.loads", "_pickle.loads"):
            self._add("SEC-PY-002", "Insecure Deserialization (Pickle/Marshal)", "Critical", node, "Desserialização de dados não confiáveis permite RCE.")
        elif cname == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and "Safe" in self._call_name(kw.value)
                for kw in node.keywords
            )
            if not has_safe_loader:
                self._add("SEC-PY-002", "Insecure YAML Deserialization", "Critical", node, "`yaml.load()` sem `SafeLoader` permite execução arbitrária de objetos.")
        elif cname in ("hashlib.md5", "hashlib.sha1"):
            if self._kw_bool(node, "usedforsecurity") is not False:
                self._add("SEC-GEN-005", f"Weak Cryptographic Hash ({short.upper()})", "Medium", node, f"`{cname}()` é criptograficamente fraco para integridade/autenticação.")
        elif cname == "tempfile.mktemp":
            self._add("SEC-PY-006", "Insecure Temporary File (mktemp)", "Medium", node, "`tempfile.mktemp()` possui condição de corrida (TOCTOU).")
        elif cname.startswith("requests.") and short in ("get", "post", "put", "delete", "request"):
            if self._kw_bool(node, "verify") is False:
                self._add("SEC-PY-007", "TLS Certificate Verification Disabled", "High", node, "`verify=False` desativa validação de certificado SSL/TLS.")
        elif short == "execute" and node.args:
            arg0 = node.args[0]
            if isinstance(arg0, (ast.JoinedStr, ast.BinOp, ast.Call)) and not (
                isinstance(arg0, ast.Call) and isinstance(arg0.func, ast.Name)
            ):
                # Check if SQL keywords appear inside AST formatted string/concatenation
                src_seg = ast.unparse(arg0) if hasattr(ast, "unparse") else ""
                if re.search(r"\b(SELECT|INSERT|UPDATE|DELETE|DROP)\b", src_seg, re.IGNORECASE):
                    self._add("SEC-PY-004", "SQL String Formatting / Injection Risk", "High", node, "Construção dinâmica de SQL em `.execute()` em vez de parâmetros bindados.")

        self.generic_visit(node)


def scan_source_file(file_path: Path) -> list[dict[str, Any]]:
    """Scan a source code file against Python AST security rules or JS/TS SAST rules."""
    ext = file_path.suffix.lower()

    if ext == ".py":
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(text, filename=str(file_path))
            visitor = _PythonSASTVisitor(file_path, text.splitlines())
            visitor.visit(tree)
            return visitor.findings
        except SyntaxError:
            return []
        except Exception:
            return []

    applicable_rules = [r for r in SAST_RULES if ext in r["languages"]]
    if not applicable_rules:
        return []

    findings = []
    try:
        with file_path.open("r", encoding="utf-8", errors="ignore") as f:
            for line_no, line in enumerate(f, start=1):
                if len(line) > 1000 or line.strip().startswith(("#", "//", "/*")):
                    continue
                for rule in applicable_rules:
                    if rule["pattern"].search(line):
                        findings.append({
                            "rule_id": rule["id"],
                            "name": rule["name"],
                            "severity": rule["severity"],
                            "file": str(file_path),
                            "line": line_no,
                            "engine": "JS/TS Rule",
                            "code_snippet": line.strip()[:150],
                            "description": rule["description"],
                        })
    except Exception:
        pass

    return findings


def run_sast_scan(target_path: str, max_findings: int = 100) -> dict[str, Any]:
    """Execute static application security testing (SAST) on a repository or directory."""
    path = Path(target_path).resolve()
    if not path.exists():
        return {"error": f"Path not found: {target_path}"}

    all_findings = []
    files_scanned = 0

    if path.is_file():
        all_findings = scan_source_file(path)
        files_scanned = 1
    else:
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
            for f in files:
                f_path = Path(root) / f
                if f_path.suffix.lower() in (".py", ".js", ".ts", ".jsx", ".tsx"):
                    findings = scan_source_file(f_path)
                    all_findings.extend(findings)
                    files_scanned += 1
                    if len(all_findings) >= max_findings:
                        break
            if len(all_findings) >= max_findings:
                break

    return {
        "target": str(path),
        "source_files_scanned": files_scanned,
        "sast_issues_detected": len(all_findings),
        "findings": all_findings[:max_findings],
    }
