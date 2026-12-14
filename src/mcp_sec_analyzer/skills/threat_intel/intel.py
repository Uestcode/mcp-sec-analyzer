"""Threat intelligence, MITRE ATT&CK framework mapping, and IOC defanging engine."""

from __future__ import annotations

import json
from pathlib import Path
import re
import socket
import ssl
from typing import Any
import urllib.parse
import urllib.request

# Expanded Enterprise + Cloud + Mobile MITRE ATT&CK knowledge base mapping
MITRE_ATTACK_DB = [
    {"id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "Execution", "platforms": ["Windows", "Linux", "macOS"], "description": "Abuse of command and script interpreters (PowerShell, Bash, cmd, Python).", "mitigations": ["M1038 Execution Prevention", "M1047 Audit"], "keywords": ["powershell", "cmd", "bash", "sh", "script", "wscript", "cscript", "shell", "eval", "exec"]},
    {"id": "T1055", "name": "Process Injection", "tactic": "Privilege Escalation / Defense Evasion", "platforms": ["Windows", "Linux", "macOS"], "description": "Injecting code into running processes (VirtualAlloc, CreateRemoteThread, ptrace).", "mitigations": ["M1040 Behavior Prevention on Endpoint", "M1026 Privileged Account Management"], "keywords": ["virtualalloc", "createremotethread", "writeprocessmemory", "ptrace", "dll injection", "hollowing", "process injection"]},
    {"id": "T1003", "name": "OS Credential Dumping", "tactic": "Credential Access", "platforms": ["Windows", "Linux"], "description": "Dumping credentials from OS memory, SAM, /etc/shadow, or LSASS.", "mitigations": ["M1043 Credential Guard", "M1027 Password Policies"], "keywords": ["lsass", "sam", "mimikatz", "shadow copy", "hash dump", "procdump", "credential"]},
    {"id": "T1027", "name": "Obfuscated Files or Information", "tactic": "Defense Evasion", "platforms": ["Windows", "Linux", "macOS", "Android"], "description": "Encrypting, encoding, or packing binaries/scripts to hinder analysis.", "mitigations": ["M1049 Antivirus/Antimalware", "M1031 Network Intrusion Prevention"], "keywords": ["packer", "high entropy", "upx", "base64", "xor", "obfuscation", "jiagu", "secshell"]},
    {"id": "T1566", "name": "Phishing", "tactic": "Initial Access", "platforms": ["Windows", "Linux", "macOS"], "description": "Phishing messages with malicious links or attachments.", "mitigations": ["M1054 Software Configuration (SPF, DKIM, DMARC)", "M1017 User Training"], "keywords": ["phishing", "spearphishing", "email attachment", "malicious link", "spoofing"]},
    {"id": "T1486", "name": "Data Encrypted for Impact", "tactic": "Impact", "platforms": ["Windows", "Linux", "macOS"], "description": "Encrypting target systems to extort or disrupt availability (Ransomware).", "mitigations": ["M1053 Data Backup", "M1028 Operating System Configuration"], "keywords": ["ransomware", "encrypt", "aes", "rsa", "vssadmin"]},
    {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "platforms": ["Windows", "Linux", "Containers"], "description": "Exploiting vulnerabilities in Internet-facing APIs/apps (SQLi, RCE, SSTI, SSRF).", "mitigations": ["M1051 Update Software", "M1030 Application Isolation / WAF"], "keywords": ["public facing", "cve", "web vulnerability", "rce", "sqli", "ssti", "ssrf", "idor", "api"]},
    {"id": "T1090", "name": "Proxy / SSRF Relay", "tactic": "Command and Control", "platforms": ["Windows", "Linux", "Cloud"], "description": "Using compromised hosts, SSRF, or SOCKS proxies to route traffic internally.", "mitigations": ["M1031 Network Intrusion Prevention", "M1037 Filter Network Traffic"], "keywords": ["ssrf", "server-side request forgery", "proxy", "socks5", "metadata", "169.254.169.254", "tunnel"]},
    {"id": "T1552", "name": "Unsecured Credentials", "tactic": "Credential Access", "platforms": ["Windows", "Linux", "Cloud", "Containers"], "description": "Searching files, env vars, Docker ENV/ARG, or metadata APIs for plaintext secrets.", "mitigations": ["M1027 Password Policies", "M1047 Audit"], "keywords": ["secret", "api key", "password", "env", "token", "jwt", "imds", "aws_access_key"]},
    {"id": "T1078", "name": "Valid Accounts", "tactic": "Initial Access / Persistence / Privilege Escalation", "platforms": ["Windows", "Linux", "Cloud", "SaaS"], "description": "Abusing stolen, default, or over-privileged accounts/IAM roles.", "mitigations": ["M1032 Multi-factor Authentication", "M1026 Privileged Account Management"], "keywords": ["unauthorized login", "brute force", "ssh", "iam", "passrole", "credential stuffing", "valid accounts"]},
    {"id": "T1098", "name": "Account Manipulation", "tactic": "Persistence / Privilege Escalation", "platforms": ["Linux", "Windows", "Cloud"], "description": "Modifying SSH authorized_keys, IAM policies, or roles to maintain privileged access.", "mitigations": ["M1026 Privileged Account Management", "M1047 Audit"], "keywords": ["authorized_keys", "ssh key", "attachrolepolicy", "putuserpolicy", "createpolicyversion", "iam"]},
    {"id": "T1071", "name": "Application Layer Protocol (C2)", "tactic": "Command and Control", "platforms": ["Windows", "Linux", "macOS", "Android"], "description": "Communicating over HTTP/HTTPS/DNS to blend C2 traffic with normal activity.", "mitigations": ["M1031 Network Intrusion Prevention", "M1021 Restrict Web-Based Content"], "keywords": ["c2", "beacon", "http", "https", "dns", "exfiltration", "outbound"]},
    {"id": "T1105", "name": "Ingress Tool Transfer", "tactic": "Command and Control", "platforms": ["Windows", "Linux", "Containers"], "description": "Downloading payloads from external servers (curl|sh, wget, URLDownloadToFile).", "mitigations": ["M1031 Network Intrusion Prevention", "M1038 Execution Prevention"], "keywords": ["curl", "wget", "urldownloadtofile", "dropper", "download", "payload"]},
    {"id": "T1041", "name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration", "platforms": ["Windows", "Linux", "Cloud"], "description": "Exfiltrating stolen data over the existing command-and-control connection.", "mitigations": ["M1057 Data Loss Prevention", "M1031 Network Intrusion Prevention"], "keywords": ["exfiltration", "database leak", "data leak", "egress", "upload"]},
    {"id": "T1021", "name": "Remote Services (SSH/RDP/SMB)", "tactic": "Lateral Movement", "platforms": ["Windows", "Linux"], "description": "Moving laterally across internal hosts via SSH, RDP, WinRM, or SMB.", "mitigations": ["M1030 Network Segmentation", "M1032 Multi-factor Authentication"], "keywords": ["lateral movement", "ssh", "rdp", "smb", "bastion", "jumpbox"]},
    {"id": "T1611", "name": "Escape to Host (Container)", "tactic": "Privilege Escalation", "platforms": ["Containers", "Linux"], "description": "Breaking out of an overly privileged or root container onto the underlying host.", "mitigations": ["M1048 Application Isolation and Sandboxing", "M1026 Privileged Account Management"], "keywords": ["docker", "container", "root", "privileged", "dockerfile", "escape"]},
    {"id": "T1547", "name": "Boot or Logon Autostart Execution", "tactic": "Persistence", "platforms": ["Windows", "Linux", "macOS"], "description": "Registry Run keys, systemd units, or startup folders for persistence.", "mitigations": ["M1024 Restrict Registry Permissions"], "keywords": ["persistence", "registry", "regsetvalue", "run key", "systemd", "autostart"]},
    {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery", "platforms": ["Windows", "Linux", "Cloud"], "description": "Port scanning and enumerating open services across internal/external hosts.", "mitigations": ["M1030 Network Segmentation", "M1031 Network Intrusion Prevention"], "keywords": ["port scan", "nmap", "masscan", "scan", "discovery", "enumeration"]},
    {"id": "T1528", "name": "Steal Application Access Token", "tactic": "Credential Access", "platforms": ["Cloud", "SaaS", "Web"], "description": "Stealing OAuth/JWT tokens or bypassing signature checks (`alg: none`).", "mitigations": ["M1047 Audit", "M1027 Password Policies"], "keywords": ["jwt", "oauth", "bearer", "token", "verify=false", "session hijack"]},
    {"id": "T1417", "name": "Input Capture (Mobile Accessibility/Overlay)", "tactic": "Collection", "platforms": ["Android"], "description": "Abusing Android BIND_ACCESSIBILITY_SERVICE or SYSTEM_ALERT_WINDOW to capture OTP/credentials.", "mitigations": ["M1009 Android Enterprise App Restrictions"], "keywords": ["accessibility", "overlay", "system_alert_window", "keylogger", "android", "sms", "apk", "xapk"]},
]


def map_mitre_attack(query: str) -> dict[str, Any]:
    """Map security observations, APIs, CVEs, or keywords to the expanded MITRE ATT&CK framework."""
    q_clean = query.strip().lower()
    tokens = [t for t in re.split(r"[\s,;/]+", q_clean) if len(t) >= 2]
    matches = []

    for item in MITRE_ATTACK_DB:
        score = 0
        if q_clean == item["id"].lower() or q_clean in item["name"].lower():
            score += 12
        if q_clean in item["tactic"].lower():
            score += 4
        for kw in item["keywords"]:
            if kw in q_clean or q_clean in kw:
                score += 6
            elif any(tok == kw or tok in kw for tok in tokens):
                score += 3
        if q_clean in item["description"].lower():
            score += 2

        if score > 0:
            matches.append({
                "technique_id": item["id"],
                "name": item["name"],
                "tactic": item["tactic"],
                "platforms": item["platforms"],
                "description": item["description"],
                "defensive_mitigations": item["mitigations"],
                "match_score": score,
            })

    matches.sort(key=lambda x: x["match_score"], reverse=True)

    return {
        "query": query,
        "knowledge_base_size": len(MITRE_ATTACK_DB),
        "techniques_matched": len(matches),
        "results": matches[:8] if matches else [
            {
                "message": f"No direct technique mapped for '{query}'. Consult enterprise ATT&CK matrix.",
                "general_guidance": "Classify the observation under initial access, execution, persistence, or evasion.",
            }
        ],
    }


def analyze_ioc_indicator(indicator: str) -> dict[str, Any]:
    """Categorize, validate, defang, and passively enrich an Indicator of Compromise (DNS/RDAP/OSV)."""
    val = indicator.strip()

    ioc_type = "Unknown"
    defanged = val
    enrichment: dict[str, Any] = {"mode": "structural_offline"}

    # IPv4 check
    if re.match(r"^\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b$", val):
        ioc_type = "IPv4 Address"
        defanged = val.replace(".", "[.]")
        try:
            import ipaddress
            ip_obj = ipaddress.ip_address(val)
            enrichment = {
                "mode": "ip_classification_and_ptr",
                "is_private": ip_obj.is_private,
                "is_reserved": ip_obj.is_reserved,
                "is_global": ip_obj.is_global,
            }
            if ip_obj.is_global:
                try:
                    ptr = socket.gethostbyaddr(val)[0]
                    enrichment["reverse_dns_ptr"] = ptr
                except Exception:
                    enrichment["reverse_dns_ptr"] = None
        except Exception:
            pass

    # Hash checks
    elif re.match(r"^[0-9a-fA-F]{32}$", val):
        ioc_type = "MD5 Hash"
    elif re.match(r"^[0-9a-fA-F]{40}$", val):
        ioc_type = "SHA-1 Hash"
    elif re.match(r"^[0-9a-fA-F]{64}$", val):
        ioc_type = "SHA-256 Hash"

    # URL check
    elif val.startswith(("http://", "https://")):
        ioc_type = "URL"
        defanged = val.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")
        parsed = urllib.parse.urlparse(val)
        host = parsed.hostname
        if host:
            enrichment = {"mode": "passive_dns_lookup", "hostname": host, "port": parsed.port or (443 if parsed.scheme == "https" else 80), "path": parsed.path or "/"}
            try:
                resolved = sorted({item[4][0] for item in socket.getaddrinfo(host, None)})
                enrichment["resolved_ips"] = resolved[:8]
            except Exception:
                enrichment["resolved_ips"] = []

    # Domain check
    elif re.match(r"^[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-\.]+$", val):
        ioc_type = "Domain / FQDN"
        defanged = val.replace(".", "[.]")
        enrichment = {"mode": "passive_dns_lookup", "hostname": val}
        try:
            resolved = sorted({item[4][0] for item in socket.getaddrinfo(val, None)})
            enrichment["resolved_ips"] = resolved[:8]
        except Exception:
            enrichment["resolved_ips"] = []

    # CVE check
    elif re.match(r"^CVE-\d{4}-\d{4,8}$", val, re.IGNORECASE):
        ioc_type = "CVE Identifier"
        cve_info = lookup_cve_details(val)
        enrichment = {"mode": "live_osv_lookup", "cve_details": cve_info}

    # Email check
    elif "@" in val and "." in val:
        ioc_type = "Email Address"
        defanged = val.replace("@", "[at]").replace(".", "[.]")
        dom = val.split("@", 1)[1]
        enrichment = {"mode": "email_domain_dns", "domain": dom}
        try:
            resolved = sorted({item[4][0] for item in socket.getaddrinfo(dom, None)})
            enrichment["domain_ips"] = resolved[:5]
        except Exception:
            enrichment["domain_ips"] = []

    # Defensive action advice
    hunting_advice = []
    if "Hash" in ioc_type:
        hunting_advice.append("Check EDR/SIEM process execution telemetry for matching hash.")
        hunting_advice.append("Add hash to blocklist on endpoint protection engines.")
    elif ioc_type in ("IPv4 Address", "Domain / FQDN", "URL"):
        hunting_advice.append("Query DNS / firewall / proxy logs for outbound network egress.")
        hunting_advice.append("Add indicator to boundary perimeter firewall / web proxy blocklist.")
    elif ioc_type == "CVE Identifier":
        hunting_advice.append("Cross-check affected packages against `audit_dependencies` and patch schedule.")

    return {
        "raw_indicator": val,
        "type": ioc_type,
        "defanged_indicator": defanged,
        "enrichment": enrichment,
        "hunting_and_containment_advice": hunting_advice,
    }


def lookup_cve_details(cve_id: str) -> dict[str, Any]:
    """Retrieve details and advisories for a specific CVE from the OSV open vulnerability database."""
    clean_cve = cve_id.strip().upper()
    if not clean_cve.startswith("CVE-"):
        return {"error": "Invalid format. CVE ID must start with 'CVE-' (e.g. CVE-2021-44228)."}

    url = f"https://api.osv.dev/v1/vulns/{clean_cve}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "mcp-cve-lookup/1.0"})
        with urllib.request.urlopen(req, timeout=6.0) as resp:
            data = json.loads(resp.read().decode())
            summary = data.get("summary") or (data.get("details", "")[:200] + "...")
            affected_pkgs = []
            for aff in data.get("affected", []):
                pkg_name = aff.get("package", {}).get("name", "Unknown")
                ecosystem = aff.get("package", {}).get("ecosystem", "Unknown")
                affected_pkgs.append(f"{ecosystem}:{pkg_name}")

            return {
                "cve_id": clean_cve,
                "summary": summary,
                "published": data.get("published"),
                "modified": data.get("modified"),
                "affected_packages": list(set(affected_pkgs))[:10],
                "references": [r.get("url") for r in data.get("references", [])[:5]],
            }
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"cve_id": clean_cve, "status": "Not found in OSV database (may be private or reserved)."}
        return {"error": f"HTTP Error querying CVE: {e}"}
    except Exception as e:
        return {"error": f"Failed to retrieve CVE: {e}"}
