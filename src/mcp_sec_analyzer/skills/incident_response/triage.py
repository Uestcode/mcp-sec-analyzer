"""Incident response triage playbooks and security communication generator (NIST SP 800-61r2)."""

from __future__ import annotations

import datetime
import re
from typing import Any


def _extract_iocs_from_text(text: str) -> list[str]:
    """Extract IPs, CVEs, hashes, URLs, and Linux/SSH paths from incident narrative."""
    found: list[str] = []
    patterns = [
        r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?\d\d?)\b",
        r"\bCVE-\d{4}-\d{4,8}\b",
        r"https?://[^\s'\"<>]+",
        r"\b[0-9a-fA-F]{64}\b",
        r"/(?:root|etc|var|tmp|home)/[a-zA-Z0-9_.\-/]+",
    ]
    for pat in patterns:
        for m in re.findall(pat, text, re.IGNORECASE):
            if m not in found:
                found.append(m)
    return found


def triage_security_incident(
    incident_description: str,
    affected_assets: list[str] | str,
    observed_iocs: list[str] | str | None = None,
    data_exfiltration_suspected: bool = False,
) -> dict[str, Any]:
    """Execute dynamic incident triage with automatic IOC extraction, MITRE ATT&CK mapping, and NIST SP 800-61r2 containment."""
    assets = [a.strip() for a in (affected_assets.split(",") if isinstance(affected_assets, str) else affected_assets) if a.strip()]
    manual_iocs = [i.strip() for i in (observed_iocs.split(",") if isinstance(observed_iocs, str) else (observed_iocs or [])) if i.strip()]
    auto_iocs = _extract_iocs_from_text(incident_description)
    all_iocs = list(dict.fromkeys(manual_iocs + auto_iocs))

    desc_lower = incident_description.lower()

    # Determine Severity (P1 to P4)
    if data_exfiltration_suspected or any(k in desc_lower for k in ("ransomware", "domain controller", "database leak", "root compromise", "data leak")):
        severity = "P1 - Critical"
        escalation_timeline = "Imediato (<= 15 min). Notificar CISO, jurídico e liderança executiva."
    elif any(k in desc_lower for k in ("privilege escalation", "lateral movement", "c2", "production down", "authorized_keys", "backdoor")):
        severity = "P2 - High"
        escalation_timeline = "Até 1 hora. Acionar War Room de Resposta a Incidentes."
    elif any(k in desc_lower for k in ("phishing", "unauthorized login", "malware contained", "suspicious scan", "ssh", "brute")):
        severity = "P3 - Medium"
        escalation_timeline = "Até 4 horas. Atribuir ao analista SOC de plantão."
    else:
        severity = "P4 - Low"
        escalation_timeline = "Até 24 horas. Fluxo padrão de ticket."

    # Dynamic MITRE ATT&CK mapping from narrative
    from ..threat_intel.intel import map_mitre_attack
    mitre_mapped = map_mitre_attack(incident_description).get("results", [])
    mitre_techniques = [
        f"{m['technique_id']} ({m['name']})"
        for m in mitre_mapped
        if isinstance(m, dict) and "technique_id" in m
    ][:5]

    # Dynamic asset-aware containment actions
    containment_actions = [
        f"Isolar na rede os ativos afetados ({', '.join(assets) or 'host alvo'}) via VLAN de quarentena ou firewall.",
        "Revogar sessões ativas e rotacionar credenciais/chaves associadas aos ativos comprometidos.",
    ]
    if all_iocs:
        containment_actions.append(f"Bloquear e buscar no SIEM/EDR os {len(all_iocs)} IOCs identificados: {', '.join(all_iocs[:6])}.")
    if any(k in desc_lower for k in ("ssh", "authorized_keys", "bastion", "jumpbox")):
        containment_actions.append("Auditar `~/.ssh/authorized_keys`, logs `/var/log/auth.log` e invalidar chaves SSH não reconhecidas.")
    if data_exfiltration_suspected:
        containment_actions.append("Bloquear túneis de egresso não autorizados e rotacionar segredos/API keys imediatamente.")

    evidence_checklist = [
        "Capturar memória volátil (RAM dump) antes de desligar ou reiniciar o(s) ativo(s).",
        "Preservar snapshot ou imagem forense dos discos.",
        "Coletar logs centralizados (auth/syslog, cloud audit, WAF/Cloudflare, firewall).",
        "Registrar hashes SHA-256 de todas as evidências na cadeia de custódia.",
    ]

    return {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "severity": severity,
        "escalation_sla": escalation_timeline,
        "affected_assets_count": len(assets),
        "affected_assets": assets,
        "iocs_recorded": all_iocs,
        "auto_extracted_iocs_count": len(auto_iocs),
        "mapped_mitre_techniques": mitre_techniques,
        "immediate_containment_playbook": containment_actions,
        "evidence_preservation_checklist": evidence_checklist,
        "next_phase": "Erradicação & Análise de Causa Raiz (NIST SP 800-61r2)",
    }


def generate_incident_comms(
    incident_id: str,
    incident_summary: str,
    current_status: str = "Contained",
    audience: str = "technical",
) -> dict[str, Any]:
    """Generate context-aware incident communications enriched with extracted IOCs and memory timeline."""
    now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    extracted_iocs = _extract_iocs_from_text(incident_summary)

    # Pull recent knowledge findings from unified_memory if available
    memory_notes: list[str] = []
    try:
        from ...core.memory import unified_memory
        rec = unified_memory.recall(limit=4)
        for item in rec:
            memory_notes.append(f"- [{item.get('category', 'note')}] {item.get('title', '')}")
    except Exception:
        pass

    ioc_block = "\n".join(f"- `{i}`" for i in extracted_iocs) if extracted_iocs else "- Nenhum IOC explícito informado no resumo."
    mem_block = "\n".join(memory_notes) if memory_notes else "- Sem registros adicionais na memória SQLite."

    aud = audience.lower()
    if aud == "executive":
        template = f"""# EXECUTIVE BRIEFING: Security Incident [{incident_id}]
**Date/Time:** {now_str} | **Status:** {current_status}

## 1. Executive Summary
{incident_summary}

## 2. Scope & Observed Indicators
- **IOCs Extraídos:** {len(extracted_iocs)} ({', '.join(extracted_iocs[:5]) if extracted_iocs else 'nenhum'})
- **Registros Correlacionados na Memória:**
{mem_block}

## 3. Mitigation & Next Milestone
- Active containment controls verified; forensics preservation in progress.
- Next executive checkpoint scheduled in 2 hours.
"""
    elif aud == "customer":
        template = f"""# CUSTOMER SECURITY ADVISORY: Notice Regarding Incident [{incident_id}]
**Date:** {now_str} | **Status:** {current_status}

Dear Customers and Partners,

We are sharing a status update regarding incident **{incident_id}**:
{incident_summary}

Our security engineering team implemented isolation and remediation controls. Currently the event status is **{current_status}**. As a standard precaution, we recommend verifying MFA and rotating exposed API credentials if applicable.
"""
    else:
        template = f"""# TECHNICAL POST-MORTEM & INCIDENT BRIEF: [{incident_id}]
**Date:** {now_str} | **Status:** {current_status}

## 1. Incident Scope
{incident_summary}

## 2. Extracted Indicators (IOCs)
{ioc_block}

## 3. Correlated Investigation Memory
{mem_block}

## 4. Recommended Corrective Actions
1. Enforce blocklist & SIEM rules for extracted IOCs.
2. Rotate SSH keys / credentials on impacted hosts and validate integrity.
3. Archive timeline via `export_investigation_report`.
"""

    return {
        "incident_id": incident_id,
        "audience": aud,
        "extracted_iocs": extracted_iocs,
        "correlated_memory_count": len(memory_notes),
        "rendered_communication": template.strip(),
    }
