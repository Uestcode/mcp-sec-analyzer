"""Container security (CIS Docker benchmark) and Cloud IAM policy hardening auditor."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any


def _parse_dockerfile_instructions(content: str) -> list[tuple[int, str]]:
    """Join line-continued Dockerfile instructions (handling trailing \\) and return (start_line, full_instruction)."""
    instructions: list[tuple[int, str]] = []
    buffer = ""
    start_line = 0
    for idx, raw in enumerate(content.splitlines(), start=1):
        stripped = raw.strip()
        if not buffer and (not stripped or stripped.startswith("#")):
            continue
        if stripped.startswith("#") and buffer:
            continue
        if not buffer:
            start_line = idx
        if stripped.endswith("\\"):
            buffer += stripped[:-1].strip() + " "
        else:
            buffer += stripped
            instructions.append((start_line, buffer.strip()))
            buffer = ""
    if buffer:
        instructions.append((start_line, buffer.strip()))
    return instructions


def audit_dockerfile(dockerfile_path_or_content: str) -> dict[str, Any]:
    """Audit Dockerfile against CIS Container Benchmarks parsing multi-line instructions and stages."""
    path = Path(dockerfile_path_or_content)
    if path.exists() and path.is_file():
        content = path.read_text(encoding="utf-8", errors="ignore")
        source_name = path.name
    else:
        content = dockerfile_path_or_content
        source_name = "raw_content"

    instructions = _parse_dockerfile_instructions(content)
    findings = []

    stages: list[dict[str, Any]] = []
    current_stage: dict[str, Any] = {"name": "default", "has_nonroot_user": False, "has_healthcheck": False}

    for line_no, line in instructions:
        # Check FROM directive (new build stage)
        from_match = re.match(r"^FROM\s+([^\s]+)(?:\s+AS\s+([^\s]+))?", line, re.IGNORECASE)
        if from_match:
            if stages or current_stage["has_nonroot_user"] or current_stage["has_healthcheck"]:
                stages.append(current_stage)
            stage_name = from_match.group(2) or f"stage_{len(stages) + 1}"
            current_stage = {"name": stage_name, "has_nonroot_user": False, "has_healthcheck": False}
            base_image = from_match.group(1)
            if base_image.lower() != "scratch" and (":latest" in base_image.lower() or (":" not in base_image and "@" not in base_image)):
                findings.append({
                    "rule": "Unpinned Base Image Tag",
                    "severity": "Medium",
                    "line": line_no,
                    "snippet": line[:140],
                    "remediation": "Pin specific version tags or digests (e.g., python:3.11-slim@sha256:...)",
                })
            continue

        # Check USER directive
        user_match = re.match(r"^USER\s+([^\s]+)", line, re.IGNORECASE)
        if user_match:
            usr = user_match.group(1).strip().lower()
            if usr in ("root", "0", "0:0"):
                findings.append({
                    "rule": "Container Configured Explicitly as Root",
                    "severity": "High",
                    "line": line_no,
                    "snippet": line[:140],
                    "remediation": "Create and switch to a dedicated non-root user (e.g. USER appuser).",
                })
                current_stage["has_nonroot_user"] = False
            else:
                current_stage["has_nonroot_user"] = True
            continue

        # Check HEALTHCHECK
        if re.match(r"^HEALTHCHECK\s+", line, re.IGNORECASE):
            if not re.match(r"^HEALTHCHECK\s+NONE\b", line, re.IGNORECASE):
                current_stage["has_healthcheck"] = True
            continue

        # Check ADD with remote URL or instead of COPY
        if re.match(r"^ADD\s+https?://", line, re.IGNORECASE):
            findings.append({
                "rule": "Remote URL via ADD Without Checksum Verification",
                "severity": "High",
                "line": line_no,
                "snippet": line[:140],
                "remediation": "Use curl/wget with SHA-256 verification and COPY for local artifacts.",
            })

        # Check overly permissive chmod 777 / SSH port
        if re.search(r"\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b", line, re.IGNORECASE):
            findings.append({
                "rule": "World-Writable Permissions (chmod 777)",
                "severity": "Medium",
                "line": line_no,
                "snippet": line[:140],
                "remediation": "Grant least-privilege permissions (e.g. 750 or 644).",
            })
        if re.match(r"^EXPOSE\s+.*\b22\b", line, re.IGNORECASE):
            findings.append({
                "rule": "SSH Port (22) Exposed in Container",
                "severity": "Medium",
                "line": line_no,
                "snippet": line[:140],
                "remediation": "Avoid running SSH daemons inside containers; use orchestrator exec.",
            })

        # Check for piped shell executions
        if re.search(r"(?:curl|wget)[^|]*\|\s*(?:sh|bash)", line, re.IGNORECASE):
            findings.append({
                "rule": "Blind Shell Execution via Pipe (curl|sh)",
                "severity": "High",
                "line": line_no,
                "snippet": line[:140],
                "remediation": "Download, verify hash/signature, and execute scripts in separate steps.",
            })

        # Check for hardcoded secrets in ENV or ARG
        if re.match(r"^(?:ENV|ARG)\s+.*(?:password|secret|key|token|auth)\s*=", line, re.IGNORECASE):
            findings.append({
                "rule": "Potential Secret Baked into Image Metadata (ENV/ARG)",
                "severity": "Critical",
                "line": line_no,
                "snippet": line[:140],
                "remediation": "Use Docker BuildKit secrets (--secret) or runtime secrets managers.",
            })

    stages.append(current_stage)
    final_stage = stages[-1] if stages else current_stage

    if not final_stage["has_nonroot_user"]:
        findings.append({
            "rule": "Missing Non-Root USER in Final Stage (Runs as Root by Default)",
            "severity": "High",
            "line": 0,
            "snippet": f"Final stage '{final_stage['name']}' ends without non-root USER",
            "remediation": "Add 'USER nonroot' in the final image stage.",
        })

    if not final_stage["has_healthcheck"]:
        findings.append({
            "rule": "Missing HEALTHCHECK Directive",
            "severity": "Low",
            "line": 0,
            "snippet": f"Final stage '{final_stage['name']}' has no HEALTHCHECK",
            "remediation": "Define a container HEALTHCHECK to facilitate orchestration resilience.",
        })

    return {
        "source": source_name,
        "total_lines": len(content.splitlines()),
        "stages_analyzed": len(stages),
        "issues_detected": len(findings),
        "findings": findings,
    }


def audit_iam_policy(policy_json_str: str) -> dict[str, Any]:
    """Audit Cloud / AWS IAM policy JSON for overly permissive wildcards and escalation risks."""
    try:
        if Path(policy_json_str).exists() and Path(policy_json_str).is_file():
            data = json.loads(Path(policy_json_str).read_text(encoding="utf-8"))
        else:
            data = json.loads(policy_json_str)
    except Exception as e:
        return {"error": f"Invalid JSON policy: {e}"}

    statements = data.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    findings = []

    ESCALATION_ACTIONS = {
        "iam:passrole": "Allows passing roles to services, potentially achieving privilege escalation.",
        "iam:createpolicyversion": "Allows modifying policies to grant unauthorized permissions.",
        "iam:attachrolepolicy": "Allows attaching administrative policies to existing roles.",
        "iam:putuserpolicy": "Allows inline policy injection to elevate user access.",
    }

    for idx, stmt in enumerate(statements, start=1):
        effect = stmt.get("Effect", "")
        if effect != "Allow":
            continue

        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]

        resources = stmt.get("Resource", [])
        if isinstance(resources, str):
            resources = [resources]

        # Check full wildcard admin: Action: * and Resource: *
        if "*" in actions and "*" in resources:
            findings.append({
                "statement_index": idx,
                "rule": "Full Administrative Wildcard (* on *)",
                "severity": "Critical",
                "description": "Statement allows unrestricted access to all API actions on all resources.",
            })

        # Check resource wildcard with broad action
        for act in actions:
            act_lower = act.lower()
            if act_lower.endswith(":*") and "*" in resources:
                findings.append({
                    "statement_index": idx,
                    "rule": f"Service-Wide Wildcard ({act}) on All Resources",
                    "severity": "High",
                    "description": f"Grants complete permissions across {act.split(':')[0]} without resource restriction.",
                })

            if act_lower in ESCALATION_ACTIONS:
                findings.append({
                    "statement_index": idx,
                    "rule": f"Privilege Escalation Risk ({act})",
                    "severity": "High",
                    "description": ESCALATION_ACTIONS[act_lower],
                })

    return {
        "statements_evaluated": len(statements),
        "risks_identified": len(findings),
        "findings": findings,
    }
