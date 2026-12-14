"""Network surface, HTTP security headers, TLS posture, and DNS/Email hygiene analysis."""

from __future__ import annotations

import datetime
import json
import re
import socket
import ssl
from typing import Any
import urllib.parse
import urllib.request

# Weighted OWASP HTTP Security Headers (Total = 100 points standalone, scaled to 45 in 3-in-1 Suite)
SECURITY_HEADERS_SPEC: dict[str, dict[str, Any]] = {
    "strict-transport-security": {
        "label": "Strict-Transport-Security (HSTS)",
        "weight": 22,
        "suite_points": 10,
        "purpose": "Obriga o navegador a conectar apenas via HTTPS, impedindo ataques de downgrade SSLStrip.",
    },
    "content-security-policy": {
        "label": "Content-Security-Policy (CSP)",
        "weight": 24,
        "suite_points": 10,
        "purpose": "Restringe origens de scripts, frames e conexões, mitigando Cross-Site Scripting (XSS).",
    },
    "x-frame-options": {
        "label": "X-Frame-Options",
        "weight": 15,
        "suite_points": 7,
        "purpose": "Impede que a página seja embutida em iframes maliciosos (proteção anti-Clickjacking).",
    },
    "x-content-type-options": {
        "label": "X-Content-Type-Options (nosniff)",
        "weight": 15,
        "suite_points": 7,
        "purpose": "Impede que o navegador adivinhe tipos MIME incorretos e execute uploads como script.",
    },
    "referrer-policy": {
        "label": "Referrer-Policy",
        "weight": 12,
        "suite_points": 6,
        "purpose": "Evita vazamento de URLs internas ou tokens no cabeçalho Referer ao clicar em links externos.",
    },
    "permissions-policy": {
        "label": "Permissions-Policy",
        "weight": 12,
        "suite_points": 5,
        "purpose": "Bloqueia acesso indevido a APIs sensíveis do navegador (câmera, microfone, geolocalização).",
    },
}

SECURITY_HEADERS = {k: v["purpose"] for k, v in SECURITY_HEADERS_SPEC.items()}

INFO_LEAK_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-runtime"]

MULTI_PART_TLDS = {
    "com.br", "org.br", "net.br", "gov.br", "edu.br", "mil.br", "art.br", "dev.br", "app.br",
    "co.uk", "org.uk", "ac.uk", "com.au", "com.mx", "com.ar", "co.jp",
}


def _extract_org_domain(hostname: str) -> str:
    """Extract organizational apex domain (e.g. afiliados.easylive.com.br -> easylive.com.br)."""
    parts = [p for p in hostname.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return hostname.lower()
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def inspect_http_headers(
    target_url: str,
    use_tor: bool = False,
    proxy: str | None = None,
    verify_tls: bool = True,
) -> dict[str, Any]:
    """Inspect HTTP security headers and identify missing browser protections or info leaks.
    Supports Stealth Mode via Tor / Onion SOCKS5 proxy to conceal investigator IP address.
    """
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    from mcp_sec_analyzer.core.stealth import get_active_proxy
    active_proxy = get_active_proxy(force_tor=use_tor, custom_proxy=proxy)
    tls_verified = verify_tls
    tls_warning: str | None = None

    try:
        if active_proxy:
            import requests
            proxies = {"http": active_proxy, "https": active_proxy}
            try:
                resp = requests.get(
                    target_url,
                    proxies=proxies,
                    headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) mcp-sec-recon/1.0"},
                    timeout=12.0,
                    verify=verify_tls,
                )
            except requests.exceptions.SSLError as ssl_err:
                if verify_tls:
                    tls_warning = f"Falha na validação TLS via proxy ({ssl_err}); tente novamente apenas se o proxy fizer MITM autorizado."
                return {"error": tls_warning or f"SSL error connecting to {target_url}: {ssl_err}"}
            headers = {k.lower(): v for k, v in resp.headers.items()}
            status_code = resp.status_code
        else:
            req = urllib.request.Request(
                target_url,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) mcp-sec-recon/1.0"},
                method="GET",
            )
            ctx = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()
            with urllib.request.urlopen(req, timeout=8.0, context=ctx) as resp:
                headers = {k.lower(): v for k, v in resp.headers.items()}
                status_code = resp.status
    except Exception as e:
        return {"error": f"Failed to connect to {target_url}: {e}"}

    present_security_headers: dict[str, dict[str, Any]] = {}
    missing_security_headers: list[dict[str, Any]] = []
    criteria_items: list[dict[str, Any]] = []
    earned_weight = 0

    # Check if CSP frame-ancestors covers clickjacking even if X-Frame-Options is omitted
    csp_val = headers.get("content-security-policy", "").lower()
    has_frame_ancestors = "frame-ancestors" in csp_val

    for h, spec in SECURITY_HEADERS_SPEC.items():
        w = spec["weight"]
        if h in headers:
            earned_weight += w
            present_security_headers[h] = {
                "value": headers[h],
                "purpose": spec["purpose"],
                "points": w,
            }
            criteria_items.append({
                "criterion": spec["label"],
                "earned": w,
                "max": w,
                "status": "ok",
                "reason": f"Presente ({headers[h][:80]})",
            })
        elif h == "x-frame-options" and has_frame_ancestors:
            earned_weight += w
            present_security_headers[h] = {
                "value": "Coberto via CSP frame-ancestors",
                "purpose": spec["purpose"],
                "points": w,
            }
            criteria_items.append({
                "criterion": spec["label"],
                "earned": w,
                "max": w,
                "status": "ok",
                "reason": "Protegido via diretiva frame-ancestors na Content-Security-Policy.",
            })
        else:
            missing_security_headers.append({
                "header": h,
                "label": spec["label"],
                "purpose": spec["purpose"],
                "points_lost": w,
            })
            criteria_items.append({
                "criterion": spec["label"],
                "earned": 0,
                "max": w,
                "status": "fail",
                "reason": f"Ausente — {spec['purpose']}",
            })

    info_disclosures = {h: headers[h] for h in INFO_LEAK_HEADERS if h in headers}
    score = max(0, min(100, earned_weight))

    return {
        "url": target_url,
        "status_code": status_code,
        "security_score_percentage": score,
        "tls_verified": tls_verified,
        "stealth_mode": bool(active_proxy),
        "proxy_gateway": active_proxy,
        "present_security_headers": present_security_headers,
        "missing_security_headers": missing_security_headers,
        "information_disclosure_headers": info_disclosures,
        "score_breakdown": [
            {
                "pillar": "Cabeçalhos HTTP de Segurança (OWASP Secure Headers)",
                "earned_points": score,
                "max_points": 100,
                "status": "ok" if score >= 80 else ("partial" if score >= 45 else "fail"),
                "items": criteria_items,
            }
        ],
        "why_this_score": (
            f"A nota {score}/100 soma os pesos dos 6 cabeçalhos OWASP verificados: "
            f"{len(present_security_headers)} presente(s) e {len(missing_security_headers)} ausente(s)."
        ),
        "recommendation": (
            "Excelente endurecimento de cabeçalhos HTTP."
            if score >= 80
            else "Postura moderada: adicione os cabeçalhos ausentes listados para atingir 100/100."
            if score >= 45
            else "Alta exposição no navegador: adicione HSTS, CSP e X-Content-Type-Options prioritariamente."
        ),
    }


def inspect_tls_certificate(hostname: str, port: int = 443) -> dict[str, Any]:
    """Inspect SSL/TLS certificate validity, issuer, SANs, and protocol versions."""
    clean_host = hostname.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((clean_host, port), timeout=6.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                protocol_version = ssock.version()
    except Exception as e:
        return {"error": f"TLS handshake failed for {clean_host}:{port}: {e}"}

    if not cert:
        return {"error": "No peer certificate returned"}

    not_after_str = cert.get("notAfter", "")
    not_before_str = cert.get("notBefore", "")
    days_remaining = None
    try:
        import time as _time
        exp_epoch = ssl.cert_time_to_seconds(not_after_str)
        days_remaining = int((exp_epoch - _time.time()) // 86400)
    except Exception:
        pass

    is_expired = bool(days_remaining is not None and days_remaining < 0)
    sans = [val for key, val in cert.get("subjectAltName", []) if key == "DNS"]

    subject_dict = {item[0][0]: item[0][1] for item in cert.get("subject", []) if item and len(item[0]) >= 2}
    issuer_dict = {item[0][0]: item[0][1] for item in cert.get("issuer", []) if item and len(item[0]) >= 2}

    return {
        "hostname": clean_host,
        "port": port,
        "tls_version": protocol_version,
        "cipher_suite": cipher[0] if cipher else "Unknown",
        "cipher_bits": cipher[2] if cipher else None,
        "valid_from": not_before_str,
        "expires_on": not_after_str,
        "days_until_expiration": days_remaining,
        "is_expired": is_expired,
        "expiration_warning": days_remaining is not None and days_remaining < 30,
        "subject": subject_dict.get("commonName", clean_host),
        "issuer": issuer_dict.get("organizationName", issuer_dict.get("commonName", "Unknown")),
        "subject_alternative_names_count": len(sans),
        "sample_sans": sans[:15],
    }


def _query_doh(name: str, record_type: str = "TXT") -> list[str]:
    """Helper to query DNS records via DNS over HTTPS."""
    url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(name)}&type={record_type}"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "mcp-doh/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            data = json.loads(resp.read().decode())
            answers = data.get("Answer", [])
            results = []
            for a in answers:
                data_val = a.get("data", "").strip('"')
                if data_val:
                    results.append(data_val)
            return results
    except Exception:
        return []


def lookup_dns_records(domain: str) -> dict[str, Any]:
    """Lookup DNS records, mail servers, and inspect SPF/DMARC email security posture (with RFC 7489 inheritance)."""
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0].lower()
    org_domain = _extract_org_domain(clean_domain)
    is_subdomain = clean_domain != org_domain

    ipv4_addresses: list[str] = []
    ipv6_addresses: list[str] = []
    try:
        addr_info = socket.getaddrinfo(clean_domain, None)
        for item in addr_info:
            ip = item[4][0]
            if ":" in ip and ip not in ipv6_addresses:
                ipv6_addresses.append(ip)
            elif "." in ip and ip not in ipv4_addresses:
                ipv4_addresses.append(ip)
    except Exception:
        pass

    mx_records = _query_doh(clean_domain, "MX")
    txt_records = _query_doh(clean_domain, "TXT")
    dmarc_records = _query_doh(f"_dmarc.{clean_domain}", "TXT")

    inherited_dmarc_from: str | None = None
    if not dmarc_records and is_subdomain:
        parent_dmarc = _query_doh(f"_dmarc.{org_domain}", "TXT")
        if parent_dmarc:
            dmarc_records = parent_dmarc
            inherited_dmarc_from = org_domain

    receives_email = len(mx_records) > 0

    # Analyze SPF
    spf_record = next((r for r in txt_records if r.lower().startswith("v=spf1")), None)
    if spf_record:
        if "-all" in spf_record:
            spf_policy = "Hardfail (-all) — Proteção Estrita"
        elif "~all" in spf_record:
            spf_policy = "Softfail (~all) — Proteção Moderada"
        elif "?all" in spf_record or "+all" in spf_record:
            spf_policy = "Permissivo (?all/+all) — Ineficaz"
        else:
            spf_policy = "SPF Presente"
    else:
        if is_subdomain and not receives_email:
            spf_policy = "Subdomínio Web sem MX (não recebe e-mail; opcional publicar 'v=spf1 -all')"
        else:
            spf_policy = "Ausente (Risco de falsificação de e-mail / spoofing)"

    # Analyze DMARC
    dmarc_record = next((r for r in dmarc_records if r.upper().startswith("V=DMARC1")), None)
    dmarc_mode = "missing"
    if dmarc_record:
        # If inherited from organizational domain, check sp= (subdomain policy) first, else p=
        sp_match = re.search(r"\bsp=([a-zA-Z]+)", dmarc_record) if inherited_dmarc_from else None
        p_match = sp_match or re.search(r"\bp=([a-zA-Z]+)", dmarc_record)
        dmarc_mode = p_match.group(1).lower() if p_match else "present"
        suffix = f" (herdado de {inherited_dmarc_from} via RFC 7489)" if inherited_dmarc_from else ""
        dmarc_policy = f"Política: {dmarc_mode.upper()}{suffix}"
    else:
        dmarc_policy = "Ausente (Risco de spoofing)"

    return {
        "domain": clean_domain,
        "organizational_domain": org_domain,
        "is_subdomain": is_subdomain,
        "receives_email_mx": receives_email,
        "ipv4_addresses": ipv4_addresses,
        "ipv6_addresses": ipv6_addresses,
        "mail_exchangers_mx": mx_records,
        "email_security_posture": {
            "has_spf": spf_record is not None,
            "spf_record": spf_record,
            "spf_assessment": spf_policy,
            "has_dmarc": dmarc_record is not None,
            "dmarc_inherited_from": inherited_dmarc_from,
            "dmarc_policy_mode": dmarc_mode,
            "dmarc_record": dmarc_record,
            "dmarc_assessment": dmarc_policy,
        },
        "txt_records_sample": txt_records[:10],
    }
