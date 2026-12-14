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
from starlette.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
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
from ..skills.rea.ghidra_bridge import check_ghidra_status as _check_ghidra_status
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
        "target_path": "src",
        "max_findings": 20,
    },
    "scan_secrets": {
        "target_path": "src",
        "max_findings": 20,
    },
    "audit_dependencies": {
        "target_path": "pyproject.toml",
    },
    "run_sast_scan": {
        "target_path": "src",
        "max_findings": 20,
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
    "clear_memory": {
        "confirm": False,
    },
    "open_binary": {
        "file_path": "/usr/bin/python3",
    },
    "binary_overview": {},
    "search_strings": {
        "query": "http",
        "category": "urls",
        "min_length": 5,
        "max_results": 30,
    },
    "list_procedures": {
        "filter_name": "main",
        "limit": 40,
    },
    "read_function_instructions": {
        "procedure_or_address": "entry_point",
        "offset": 0,
        "limit": 30,
    },
    "get_call_graph": {
        "procedure_or_address": "entry_point",
        "depth": 1,
    },
    "procedure_pseudo_code": {
        "procedure_or_address": "entry_point",
    },
    "find_xrefs_to_name": {
        "target_name": "entry_point",
        "max_results": 25,
    },
    "inspect_electron_asar": {
        "asar_path": "app.asar",
    },
    "inspect_dotnet": {},
    "run_rea_pipeline": {
        "file_path": ".mcp_memory/uploads",
        "extract_strings": True,
        "disassemble_entry": True,
        "dispatch_to_gemini": False,
    },
    "inspect_apk_xapk": {
        "file_path": ".mcp_memory/uploads",
    },
    "dispatch_rea_to_gemini": {
        "file_path": "pyproject.toml",
        "title": "Amostra REA",
    },
    "export_reconstructed_binary_copy": {
        "file_path": ".mcp_memory/uploads",
        "open_folder": False,
    },
    "rea_doctor": {},
    "detect_framework": {
        "target_path": "src",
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

# Rich I/O Guide metadata (Proposta 1A: Para que serve, O que entra, O que sai, Engine & Próximas ações)
TOOL_IO_GUIDES: dict[str, dict[str, Any]] = {
    "open_binary": {
        "engine_badge": "pefile + pyelftools",
        "tier": "real",
        "prereq": "Arquivo binário (.exe, .dll, ELF ou .so) acessível no disco.",
        "input_summary": "Caminho do arquivo (`file_path`). Ex.: `/usr/bin/ls` ou amostra enviada em `.mcp_memory/uploads`.",
        "output_summary": "Sessão REA ativa: formato, arquitetura (x86/x64/ARM/ARM64), ImageBase, Entry Point e nº de procedimentos.",
        "next_tools": ["binary_overview", "list_procedures", "read_function_instructions"],
    },
    "binary_overview": {
        "engine_badge": "pefile + pyelftools",
        "tier": "real",
        "prereq": "Opcional se `open_binary` já foi executado na sessão atual.",
        "input_summary": "`file_path` opcional (vazio reutiliza o binário ativo da sessão).",
        "output_summary": "Hashes (MD5/SHA256), entropia de Shannon, seções, mitigações e APIs de risco.",
        "next_tools": ["search_strings", "list_procedures", "get_call_graph"],
    },
    "search_strings": {
        "engine_badge": "ASCII + UTF-16LE + ZIP/DEX",
        "tier": "real",
        "prereq": "`open_binary` ativo OU informe `file_path` direto (inclusive APK/XAPK).",
        "input_summary": "Filtro (`query`), categoria (`all`, `urls`, `paths`, `registry`, `crypto`) e `file_path` opcional.",
        "output_summary": "Strings classificadas por categoria IOC (URLs, IPs, caminhos, comandos, PEM).",
        "next_tools": ["analyze_ioc_indicator", "find_xrefs_to_name"],
    },
    "list_procedures": {
        "engine_badge": "Símbolos PE / ELF",
        "tier": "real",
        "prereq": "Requer execução prévia de `open_binary`.",
        "input_summary": "Subtexto opcional (`filter_name`, ex.: `main`, `auth`, `crypt`) e `limit`.",
        "output_summary": "Tabela de funções, exports e imports com seus endereços virtuais (VA).",
        "next_tools": ["read_function_instructions", "get_call_graph", "procedure_pseudo_code"],
    },
    "read_function_instructions": {
        "engine_badge": "Capstone v5 (x86/x64/ARM/ARM64)",
        "tier": "real",
        "prereq": "Requer `open_binary` ativo.",
        "input_summary": "Nome do símbolo (ex.: `entry_point`, `main`) ou endereço hexadecimal (`0x401000`).",
        "output_summary": "Lista de instruções Assembly com bytes, flags de `call/jump/ret` e destino resolvido.",
        "next_tools": ["procedure_pseudo_code", "get_call_graph"],
    },
    "get_call_graph": {
        "engine_badge": "Capstone Multi-Arch (PE + ELF)",
        "tier": "real",
        "prereq": "Requer `open_binary` ativo (PE ou ELF x86/x64/ARM/ARM64).",
        "input_summary": "Função ou endereço alvo (`entry_point` ou `0x...`) e profundidade `depth` (1..3).",
        "output_summary": "Quem chama a função (`callers`) e quais funções ela invoca (`callees`).",
        "next_tools": ["read_function_instructions", "find_xrefs_to_name"],
    },
    "procedure_pseudo_code": {
        "engine_badge": "Capstone Heuristic Lifter",
        "tier": "hybrid",
        "prereq": "Requer `open_binary` ativo. Motor heurístico rápido (não substitui CFG/SSA completo do Ghidra).",
        "input_summary": "Nome da função ou endereço hex (`entry_point`, `main`).",
        "output_summary": "Pseudocódigo estilo C reconstruído linha a linha com resolução de chamadas e desvios.",
        "next_tools": ["remember", "find_xrefs_to_name"],
    },
    "find_xrefs_to_name": {
        "engine_badge": "Capstone XREF Scanner (PE + ELF)",
        "tier": "real",
        "prereq": "Requer `open_binary` ativo (suporta PE e ELF executáveis).",
        "input_summary": "Nome de API, string ou endereço (ex.: `entry_point`, `VirtualAlloc`, `http`).",
        "output_summary": "Endereços e instruções no código executável que referenciam o alvo.",
        "next_tools": ["read_function_instructions", "get_call_graph"],
    },
    "detect_framework": {
        "engine_badge": "APK/ASAR/PE/ELF Inspector",
        "tier": "real",
        "prereq": "Arquivo binário ou pasta de projeto/splits XAPK.",
        "input_summary": "Caminho do arquivo ou diretório (`target_path`).",
        "output_summary": "Stack detectada (Flutter, React Native, Unity, .NET, Electron, Go, Rust, C++) + roteiro REA.",
        "next_tools": ["run_rea_pipeline", "inspect_apk_xapk", "inspect_dotnet"],
    },
    "inspect_electron_asar": {
        "engine_badge": "Parser Binário ASAR",
        "tier": "real",
        "prereq": "Arquivo `.asar` válido (ex.: `resources/app.asar`).",
        "input_summary": "`asar_path` do `.asar` e opcional `output_dir` + `filter_pattern`.",
        "output_summary": "Árvore de arquivos, detecção de source maps, configs sensíveis e extração POSIX segura.",
        "next_tools": ["scan_secrets", "run_sast_scan"],
    },
    "inspect_dotnet": {
        "engine_badge": "Parser CLR / BSJB / #US",
        "tier": "real",
        "prereq": "Binário .NET (PE) informado ou já carregado via `open_binary`.",
        "input_summary": "`file_path` opcional do executável/DLL .NET.",
        "output_summary": "Metadados CLR, streams `#US` UTF-16LE e detecção de ofuscadores (ConfuserEx, SmartAssembly).",
        "next_tools": ["search_strings", "remember"],
    },
    "rea_doctor": {
        "engine_badge": "Diagnóstico Real do Host",
        "tier": "real",
        "prereq": "Nenhum parâmetro obrigatório.",
        "input_summary": "Sem entradas — inspeciona diretamente bibliotecas Python e binários opcionais no PATH.",
        "output_summary": "Versão real do Capstone, formatos suportados e status de `ghidra`, `jadx`, `tor`, `k6`.",
        "next_tools": ["open_binary", "run_rea_pipeline"],
    },
    "inspect_apk_xapk": {
        "engine_badge": "Parser Nativo AXML + DEX + Splits",
        "tier": "real",
        "prereq": "Arquivo `.apk` ou `.xapk` (funciona sem `jadx` ou `apktool`).",
        "input_summary": "`file_path` completo para o pacote Android.",
        "output_summary": "Permissões críticas, flags de segurança do AndroidManifest, DEX classes, ABIs `.so` e packers.",
        "next_tools": ["run_rea_pipeline", "export_reconstructed_binary_copy"],
    },
    "dispatch_rea_to_gemini": {
        "engine_badge": "Antigravity Queue Bridge",
        "tier": "real",
        "prereq": "Arquivo existente no workspace ou `.mcp_memory/uploads`.",
        "input_summary": "`file_path` do alvo e título opcional da amostra.",
        "output_summary": "Envia dossiê técnico para a fila `.system_generated/messages/` da conversa ativa.",
        "next_tools": ["run_rea_pipeline"],
    },
    "run_rea_pipeline": {
        "engine_badge": "Esteira REA 8 Etapas",
        "tier": "real",
        "prereq": "Binário único ou pasta com 3-6 splits XAPK.",
        "input_summary": "`file_path` + flags de extração de strings, Capstone entry e envio ao Gemini.",
        "output_summary": "Relatório completo em 8 etapas sequenciais com score de postura e IOCs.",
        "next_tools": ["export_reconstructed_binary_copy", "remember"],
    },
    "export_reconstructed_binary_copy": {
        "engine_badge": "Reconstructor + Merger XAPK",
        "tier": "real",
        "prereq": "Arquivo/pasta analisável existente em disco.",
        "input_summary": "`file_path` de origem e `open_folder` (`True`/`False`) para abrir em `~/Documentos`.",
        "output_summary": "Cópia pronta (ou APK Universal unificado), código reconstruído (`.kt`/`.cpp`/`.asm`) e guia arquitetural.",
        "next_tools": ["remember", "export_investigation_report"],
    },
    "audit_dependencies": {
        "engine_badge": "tomllib + npm/pip + OSV.dev",
        "tier": "real",
        "prereq": "Acesso à internet para consultar `api.osv.dev`.",
        "input_summary": "`target_path` de pasta ou manifesto (`pyproject.toml`, `requirements.txt`, `package.json`).",
        "output_summary": "Lista de pacotes verificados e CVEs reais encontrados no OSV.dev.",
        "next_tools": ["lookup_cve_details", "remember"],
    },
    "scan_secrets": {
        "engine_badge": "Regex + Entropia de Shannon",
        "tier": "real",
        "prereq": "Diretório ou arquivo de código/configuração.",
        "input_summary": "`target_path` e `max_findings`.",
        "output_summary": "Credenciais detectadas (AWS, GitHub, Stripe, JWT, DB URI, Private Keys) mascaradas e com entropia.",
        "next_tools": ["remember", "run_sast_scan"],
    },
    "run_sast_scan": {
        "engine_badge": "Python AST + Regras JS/TS",
        "tier": "real",
        "prereq": "Diretório ou arquivo fonte.",
        "input_summary": "`target_path` e limite `max_findings`.",
        "output_summary": "Vulnerabilidades reais por AST (Command Injection, Pickle/YAML, SQLi, eval/exec, verify=False, XSS).",
        "next_tools": ["audit_owasp_top10", "remember"],
    },
    "audit_owasp_top10": {
        "engine_badge": "Python AST + Regras Multi-Lang",
        "tier": "real",
        "prereq": "Repositório ou arquivo fonte.",
        "input_summary": "`target_path` e `max_findings`.",
        "output_summary": "Achados categorizados por OWASP 2021 (A01..A10) com remediação prática.",
        "next_tools": ["audit_api_security", "remember"],
    },
    "audit_api_security": {
        "engine_badge": "Python AST + Route Patterns",
        "tier": "real",
        "prereq": "Código de rotas/handlers de API.",
        "input_summary": "`target_path` e `max_findings`.",
        "output_summary": "Falhas OWASP API Top 10 (BOLA/IDOR, Mass Assignment `**payload`, CORS `*`).",
        "next_tools": ["audit_owasp_top10", "inspect_http_headers"],
    },
    "audit_prompt_injection": {
        "engine_badge": "Scanner LLM01/LLM02/LLM07 (Arquivo ou Texto)",
        "tier": "real",
        "prereq": "Informe um caminho de código OU cole diretamente um prompt template.",
        "input_summary": "`target_path` (caminho de pasta/arquivo OU texto do prompt) e `max_findings`.",
        "output_summary": "Riscos de Prompt Injection, placeholders sem delimitadores e execução insegura de saída LLM.",
        "next_tools": ["remember"],
    },
    "audit_dockerfile": {
        "engine_badge": "Parser Multi-Stage CIS Docker",
        "tier": "real",
        "prereq": "Caminho para `Dockerfile` ou texto completo colado no campo.",
        "input_summary": "`dockerfile_path_or_content` (aceita continuações `\\` e múltiplos `FROM`).",
        "output_summary": "Checagens de USER root, tag `:latest`, HEALTHCHECK, `ADD` remoto, `curl|sh`, `chmod 777` e segredos.",
        "next_tools": ["audit_iam_policy", "remember"],
    },
    "audit_iam_policy": {
        "engine_badge": "Parser JSON Estrutural IAM",
        "tier": "real",
        "prereq": "JSON de política AWS IAM ou caminho do arquivo.",
        "input_summary": "`policy_json_str` válido.",
        "output_summary": "Riscos de wildcard (`*/*`, `service:*`) e ações de escalonamento (`iam:PassRole`, `CreatePolicyVersion`).",
        "next_tools": ["remember"],
    },
    "search_username_maigret": {
        "engine_badge": "Maigret CLI v0.6.6",
        "tier": "real",
        "prereq": "Conexão externa à internet; `top_sites` entre 10 e 300.",
        "input_summary": "`username`, opcional `site` separado por vírgula e `use_tor`.",
        "output_summary": "Contas públicas confirmadas com URL, tags de interesse e dossiê JSON salvo.",
        "next_tools": ["get_maigret_stats", "remember"],
    },
    "get_maigret_stats": {
        "engine_badge": "Base Local Maigret",
        "tier": "real",
        "prereq": "Nenhum parâmetro obrigatório.",
        "input_summary": "Execução direta.",
        "output_summary": "Quantidade total de sites/engines suportados pelo Maigret neste ambiente.",
        "next_tools": ["search_username_maigret"],
    },
    "inspect_http_headers": {
        "engine_badge": "HTTP Probe + TLS Verificado",
        "tier": "real",
        "prereq": "URL acessível pela rede (ou Proxy Pool configurado).",
        "input_summary": "`url` alvo, `use_tor`, `proxy` opcional e `verify_tls` (padrão True).",
        "output_summary": "Score de 6 security headers (HSTS, CSP, XFO, XCTO, Referrer, Permissions) e banners expostos.",
        "next_tools": ["inspect_tls_certificate", "lookup_dns_records"],
    },
    "inspect_tls_certificate": {
        "engine_badge": "Socket SSL/TLS Handshake",
        "tier": "real",
        "prereq": "Host acessível na porta TCP especificada (443).",
        "input_summary": "`hostname` (sem https://) e `port`.",
        "output_summary": "Emissor, validade (dias restantes), protocolo TLS, cifra negociada e lista de SANs.",
        "next_tools": ["inspect_http_headers", "lookup_dns_records"],
    },
    "lookup_dns_records": {
        "engine_badge": "Socket DNS + Cloudflare DoH",
        "tier": "real",
        "prereq": "Domínio público resolvível.",
        "input_summary": "`domain` alvo (ex.: `cloudflare.com`).",
        "output_summary": "IPv4/IPv6, servidores MX, registros TXT, postura SPF e DMARC.",
        "next_tools": ["inspect_tls_certificate", "inspect_http_headers"],
    },
    "configure_stealth_mode": {
        "engine_badge": "Tor SOCKS5 + Fallback Proxy Pool",
        "tier": "hybrid",
        "prereq": "Tor daemon em `:9050` OU Proxy Pool ativo (Tor ausente gera aviso com fallback).",
        "input_summary": "`enabled`, `proxy_url` e `dns_over_tor`.",
        "output_summary": "Persistência em `.mcp_memory/stealth_config.json` + checagem TCP real do socket.",
        "next_tools": ["test_tor_connectivity", "inspect_http_headers"],
    },
    "test_tor_connectivity": {
        "engine_badge": "Socket :9050 + Tor Check API",
        "tier": "hybrid",
        "prereq": "Requer daemon `tor` ou proxy SOCKS5 ouvindo na porta informada.",
        "input_summary": "`proxy_url` e `timeout` em segundos.",
        "output_summary": "Confirma conectividade TCP, se o exit IP pertence à rede Tor e IP mascarado.",
        "next_tools": ["configure_stealth_mode"],
    },
    "map_mitre_attack": {
        "engine_badge": "Base ATT&CK Embarcada (20+ Técnicas)",
        "tier": "real",
        "prereq": "Palavra-chave, API, vulnerabilidade (`ssrf`, `jwt`, `injection`) ou ID `Txxxx`.",
        "input_summary": "`query` textual.",
        "output_summary": "Técnicas ATT&CK ranqueadas por relevância, táticas, plataformas e mitigações.",
        "next_tools": ["triage_security_incident", "remember"],
    },
    "analyze_ioc_indicator": {
        "engine_badge": "Classificador + Defang + DNS/OSV Passivo",
        "tier": "real",
        "prereq": "Qualquer IP, URL, domínio, hash (MD5/SHA1/SHA256), email ou CVE.",
        "input_summary": "`indicator` bruto.",
        "output_summary": "Tipo identificado, versão *defanged* segura (`hxxps`, `[.]`), resolução DNS/PTR/OSV passiva e playbook de hunting.",
        "next_tools": ["inspect_http_headers", "lookup_cve_details", "remember"],
    },
    "lookup_cve_details": {
        "engine_badge": "OSV.dev REST API",
        "tier": "real",
        "prereq": "Formato `CVE-AAAA-NNNN` e acesso à internet.",
        "input_summary": "`cve_id` oficial.",
        "output_summary": "Resumo técnico, datas de publicação, pacotes/ecossistemas afetados e referências.",
        "next_tools": ["audit_dependencies", "remember"],
    },
    "triage_security_incident": {
        "engine_badge": "Extrator IOC + MITRE + NIST 800-61r2",
        "tier": "real",
        "prereq": "Descrição do incidente e ao menos 1 ativo afetado.",
        "input_summary": "`incident_description`, `affected_assets` e flag `data_exfiltration_suspected`.",
        "output_summary": "Severidade P1–P4 + SLA, IOCs extraídos automaticamente, TTPs MITRE e plano de contenção.",
        "next_tools": ["generate_incident_comms", "remember"],
    },
    "generate_incident_comms": {
        "engine_badge": "Gerador Contextual + Memória SQLite",
        "tier": "real",
        "prereq": "ID do incidente e resumo.",
        "input_summary": "`incident_id`, `incident_summary`, `current_status` e `audience` (`executive`/`technical`/`customer`).",
        "output_summary": "Comunicado Markdown enriquecido com IOCs extraídos e achados recentes da memória SQLite.",
        "next_tools": ["export_investigation_report"],
    },
    "run_checkout_stress_test": {
        "engine_badge": "Motor HTTP Multithread Python + Travas PRD",
        "tier": "real",
        "prereq": "Host staging (ou produção em modo somente-leitura) + SKUs válidos.",
        "input_summary": "`base_url`, `currency_prefix`, `sku_ids`, `profile` e `scenario_mode` (`live_execute` dispara HTTP real).",
        "output_summary": "Telemetria ao vivo, latências avg/p95/p99, taxa 2xx/422/5xx e travas contra pedidos reais.",
        "next_tools": ["preflight_checkout_readiness", "generate_k6_checkout_kit"],
    },
    "generate_k6_checkout_kit": {
        "engine_badge": "Gerador k6 + Kubernetes/ArgoCD",
        "tier": "real",
        "prereq": "Opcional `output_dir` para salvar arquivos em disco.",
        "input_summary": "`default_profile`, `default_base_url`, `default_currency_prefix`, `hold_seconds`.",
        "output_summary": "Artefatos completos `checkout.js`, `k8s/job.yaml` e `kustomization.yaml` prontos para GitOps.",
        "next_tools": ["preflight_checkout_readiness"],
    },
    "preflight_checkout_readiness": {
        "engine_badge": "Checklist Bloqueante + Probe HTTP Opcional",
        "tier": "real",
        "prereq": "Preencha flags de ambiente e opcionalmente `probe_base_url` para checar conectividade ao vivo.",
        "input_summary": "Flags de estoque/Kong/Cloudflare/MySQL + `probe_base_url` opcional.",
        "output_summary": "Veredito APROVADO/BLOQUEADO, lista de blockers críticos e resultado do probe HTTP se informado.",
        "next_tools": ["run_checkout_stress_test"],
    },
    "remember": {
        "engine_badge": "SQLite unified_memory.db",
        "tier": "real",
        "prereq": "Título e conteúdo da descoberta.",
        "input_summary": "`title`, `content`, `category` (`finding`/`ioc`/`note`), `tags`, `skill`.",
        "output_summary": "Registro persistido no banco SQLite da investigação.",
        "next_tools": ["recall", "export_investigation_report"],
    },
    "recall": {
        "engine_badge": "Consulta SQLite",
        "tier": "real",
        "prereq": "Nenhum campo obrigatório (vazio retorna os últimos registros).",
        "input_summary": "Filtros opcionais: `query`, `skill`, `tag`, `category`, `limit`.",
        "output_summary": "Lista de achados e IOCs salvos na memória persistente.",
        "next_tools": ["export_investigation_report"],
    },
    "get_timeline": {
        "engine_badge": "Audit Log SQLite",
        "tier": "real",
        "prereq": "Nenhum campo obrigatório.",
        "input_summary": "Filtro opcional por `skill` e `limit`.",
        "output_summary": "Linha do tempo cronológica com status e duração em ms das execuções.",
        "next_tools": ["export_investigation_report"],
    },
    "export_investigation_report": {
        "engine_badge": "Compilador Dossiê Markdown",
        "tier": "real",
        "prereq": "Nenhum campo obrigatório.",
        "input_summary": "Filtro opcional por `skill`.",
        "output_summary": "Documento Markdown consolidando sessão, achados e timeline completa.",
        "next_tools": ["recall"],
    },
    "clear_memory": {
        "engine_badge": "SQLite Maintenance",
        "tier": "real",
        "prereq": "Ação destrutiva — exige `confirm=True` para apagar registros.",
        "input_summary": "`confirm` booleano (`False` retorna aviso seguro sem apagar).",
        "output_summary": "Confirmação de limpeza ou bloqueio preventivo se `confirm=False`.",
        "next_tools": ["list_skills"],
    },
    "list_skills": {
        "engine_badge": "Catálogo Interno MCP",
        "tier": "real",
        "prereq": "Nenhum parâmetro.",
        "input_summary": "Execução direta.",
        "output_summary": "Lista completa de skills e ferramentas registradas no servidor.",
        "next_tools": ["rea_doctor", "artex_status"],
    },
    "artex_status": {
        "engine_badge": "Supervisor PG16 + ARTEX + Proxy",
        "tier": "real",
        "prereq": "Nenhum parâmetro.",
        "input_summary": "Execução direta.",
        "output_summary": "Status das portas `:5433` (PG16), `:9400` (Web UI), `:8788` (MITM) e modelos Antigravity.",
        "next_tools": ["artex_control", "artex_call_tool"],
    },
    "artex_control": {
        "engine_badge": "Process Manager ARTEX-CC",
        "tier": "real",
        "prereq": "Instalação local do ARTEX-CC presente em `~/.local/bin/artex-cc`.",
        "input_summary": "`action`: `start`, `stop` ou `restart`.",
        "output_summary": "Estado atualizado dos serviços locais do ARTEX-CC.",
        "next_tools": ["artex_status", "artex_call_tool"],
    },
    "artex_call_tool": {
        "engine_badge": "Bridge stdio artex-cc-mcp (69 Tools)",
        "tier": "real",
        "prereq": "PostgreSQL ARTEX ativo (ou `artex_control start`).",
        "input_summary": "`tool_name` (ex.: `graph_overview`, `list_findings`, `insert_assets`) e `arguments` JSON.",
        "output_summary": "Resposta direta do grafo/tráfego do ARTEX-CC.",
        "next_tools": ["artex_status", "remember"],
    },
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
            "verify_tls": "Validar cadeia de certificados SSL/TLS (recomendado: True).",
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
    "export_reconstructed_binary_copy": {
        "short": "Cria pasta em ~/Documentos/<Nome> com cópia pronta, APK universal e código reconstruído.",
        "full": "Reconstrói uma cópia organizada do binário (ou mescla 3-6 splits XAPK em APK universal), gera stubs Kotlin/C++/Assembly e cria COMO_FUNCIONA_E_ARQUITETURA.md em ~/Documentos.",
        "params": {
            "file_path": "Caminho do arquivo binário ou pasta com splits XAPK.",
            "open_folder": "Se deve abrir automaticamente a pasta gerada em ~/Documentos (padrão: True).",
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
            "probe_base_url": "URL opcional para executar probe HTTP GET ao vivo e medir latência inicial.",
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
    """Return platform metadata, tool count, and real environment dependency health."""
    import shutil
    import socket

    tools = await server.list_tools()
    timeline = _get_timeline(limit=1)
    stealth_cfg = load_stealth_config()

    def _port_open(port: int) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return True
        except OSError:
            return False

    gh_status = _check_ghidra_status()
    env_health = {
        "capstone": True,
        "maigret": True,
        "pefile_elftools": True,
        "tor_running": _port_open(9050),
        "tor_binary": bool(shutil.which("tor")),
        "ghidra_installed": bool(gh_status.get("ghidra_installed") and gh_status.get("java_installed")),
        "ghidra_detail": gh_status,
        "k6_installed": bool(shutil.which("k6")),
        "artex_web": _port_open(9400),
        "artex_pg": _port_open(5433),
    }

    return JSONResponse({
        "platform": "Unified Cybersecurity MCP Hub",
        "version": "3.2.0",
        "status": "online",
        "total_tools": len(tools),
        "total_skills": len(SKILL_CATALOG) - 1,  # minus general
        "memory_status": "active",
        "database_file": str(unified_memory.db_path),
        "last_activity": timeline[0]["timestamp"] if timeline else None,
        "stealth_mode": stealth_cfg.get("enabled", False),
        "stealth_config": stealth_cfg,
        "env_health": env_health,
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


WORKBENCH_UTILITY_TOOLS = {
    "get_maigret_stats",
    "list_skills",
    "clear_memory",
    "artex_status",
    "artex_control",
    "configure_stealth_mode",
    "test_tor_connectivity",
    "rea_doctor",
    "get_timeline",
    "export_investigation_report",
    # Fragmented REA steps already unified inside REA Studio 8-Stage Conveyor
    "open_binary",
    "binary_overview",
    "list_procedures",
    "read_function_instructions",
    "get_call_graph",
    "procedure_pseudo_code",
    "find_xrefs_to_name",
    "detect_framework",
    "inspect_electron_asar",
    "inspect_dotnet",
    "inspect_apk_xapk",
    "dispatch_rea_to_gemini",
    "run_rea_pipeline",
    "export_reconstructed_binary_copy",
    "search_strings",
}

COMPOSITE_SUITE_DEFS = [
    {
        "name": "suite_codebase_audit",
        "skill": "security_audit",
        "skill_name": "Auditorias Unificadas (1 Clique)",
        "skill_icon": "🚀",
        "skill_color": "#10b981",
        "short_description": "Auditoria completa de repositório: SAST (AST) + Segredos (Entropia) + OWASP + API + Dependências OSV.",
        "description": "Executa em um único fluxo os 5 motores de auditoria de código e pacotes (run_sast_scan, scan_secrets, audit_owasp_top10, audit_api_security e audit_dependencies), consolidando pontuação de risco e achados acionáveis.",
        "param_descriptions": {
            "target_path": "Diretório raiz do projeto ou pasta de código (ex: '.' ou 'src').",
            "max_findings_per_scanner": "Limite de achados por motor (padrão: 25).",
            "include_dependencies": "Também auditar pyproject.toml/requirements.txt/package.json via OSV.dev (padrão: True).",
        },
        "input_schema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string", "title": "target_path", "default": "."},
                "max_findings_per_scanner": {"type": "integer", "title": "max_findings_per_scanner", "default": 25},
                "include_dependencies": {"type": "boolean", "title": "include_dependencies", "default": True},
            },
            "required": ["target_path"],
        },
        "example_payload": {"target_path": ".", "max_findings_per_scanner": 25, "include_dependencies": True},
        "scenario_presets": [],
        "workbench_tier": "primary",
        "is_composite_suite": True,
        "io_guide": {
            "engine_badge": "Suíte 5-em-1 (AST + Entropia + OSV)",
            "tier": "real",
            "prereq": "Caminho do repositório ou pasta de código acessível.",
            "input_summary": "`target_path` (ex.: `.` ou `src`) e opção de checar CVEs em dependências.",
            "output_summary": "Score consolidado, contagem por motor (SAST/Secrets/OWASP/API/CVEs) e lista unificada de falhas.",
            "next_tools": ["lookup_cve_details", "remember"],
        },
    },
    {
        "name": "suite_domain_surface_audit",
        "skill": "osint_recon",
        "skill_name": "Auditorias Unificadas (1 Clique)",
        "skill_icon": "🌐",
        "skill_color": "#38bdf8",
        "short_description": "Auditoria completa de superfície web: DNS/SPF/DMARC + Certificado SSL/TLS + Cabeçalhos HTTP.",
        "description": "Combina lookup_dns_records, inspect_tls_certificate e inspect_http_headers sobre um domínio ou URL em uma única execução, entregando postura externa consolidada.",
        "param_descriptions": {
            "target_domain_or_url": "Domínio ou URL completa do alvo (ex: 'cloudflare.com' ou 'https://exemplo.com').",
            "use_tor": "Rotear checagem HTTP pelo proxy Tor/Stealth se ativo (padrão: False).",
        },
        "input_schema": {
            "type": "object",
            "properties": {
                "target_domain_or_url": {"type": "string", "title": "target_domain_or_url", "default": "https://cloudflare.com"},
                "use_tor": {"type": "boolean", "title": "use_tor", "default": False},
            },
            "required": ["target_domain_or_url"],
        },
        "example_payload": {"target_domain_or_url": "https://cloudflare.com", "use_tor": False},
        "scenario_presets": [],
        "workbench_tier": "primary",
        "is_composite_suite": True,
        "io_guide": {
            "engine_badge": "Suíte 3-em-1 (DNS + TLS + HTTP)",
            "tier": "real",
            "prereq": "Domínio acessível externamente.",
            "input_summary": "`target_domain_or_url` (ex.: `https://exemplo.com` ou `exemplo.com`).",
            "output_summary": "IPs/MX, SPF/DMARC, validade/cifra TLS e pontuação de security headers HTTP.",
            "next_tools": ["artex_call_tool", "remember"],
        },
    },
]


async def tools_endpoint(request: Request):
    """Return full catalog of tools with their JSON Schema parameters and composite suites."""
    tools = await server.list_tools()
    tool_list = list(COMPOSITE_SUITE_DEFS)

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
            "workbench_tier": "utility" if t.name in WORKBENCH_UTILITY_TOOLS else "primary",
            "is_composite_suite": False,
            "io_guide": TOOL_IO_GUIDES.get(t.name, {
                "engine_badge": "MCP Engine",
                "tier": "real",
                "prereq": "",
                "input_summary": "Informe os parâmetros listados no schema.",
                "output_summary": "JSON estruturado retornado pelo servidor MCP.",
                "next_tools": [],
            }),
        })

    # Sort tools: Composite suites first, then primary stress/security/osint/intel, utilities after
    tool_list.sort(key=lambda x: (
        0 if x.get("is_composite_suite") else (1 if x.get("workbench_tier") == "primary" else 2),
        0 if x["skill"] == "stress_test" else 1,
        x["skill"],
        x["name"],
    ))

    return JSONResponse({
        "total": len(tool_list),
        "primary_count": sum(1 for x in tool_list if x.get("workbench_tier") == "primary"),
        "tools": tool_list,
    })


def _run_composite_suite_sync(
    tool_name: str,
    arguments: dict[str, Any],
    progress_cb: Any = None,
) -> dict[str, Any]:
    """Run multi-tool purpose-built suites in parallel with real-time verbose step callbacks."""
    from concurrent.futures import ThreadPoolExecutor

    def emit(msg: str) -> None:
        if callable(progress_cb):
            progress_cb(msg)

    if tool_name == "suite_codebase_audit":
        from ..skills.security_audit.sast import run_sast_scan as _sast
        from ..skills.security_audit.secrets import scan_secrets as _secrets
        from ..skills.security_audit.dependencies import audit_dependencies as _deps
        from ..skills.appsec.owasp import audit_owasp_top10 as _owasp, audit_api_security as _api

        target = str(arguments.get("target_path") or ".").strip()
        limit = int(arguments.get("max_findings_per_scanner") or 25)
        include_deps = bool(arguments.get("include_dependencies", True))

        emit(f"🔍 Iniciando 5 motores em paralelo sobre `{target}`...")
        emit("▶ [1/5] Motor AST Python & JS/TS (`run_sast_scan`)...")
        emit("▶ [2/5] Scanner de Segredos + Entropia de Shannon (`scan_secrets`)...")
        emit("▶ [3/5] Auditoria OWASP Top 10 (`audit_owasp_top10`)...")
        emit("▶ [4/5] Auditoria OWASP API Security (`audit_api_security`)...")
        if include_deps:
            emit("▶ [5/5] Verificação de CVEs na API OSV.dev (`audit_dependencies`)...")

        with ThreadPoolExecutor(max_workers=5) as pool:
            f_sast = pool.submit(_sast, target_path=target, max_findings=limit)
            f_sec = pool.submit(_secrets, target_path=target, max_findings=limit)
            f_owasp = pool.submit(_owasp, target_path=target, max_findings=limit)
            f_api = pool.submit(_api, target_path=target, max_findings=limit)
            f_deps = pool.submit(_deps, target_path=target) if include_deps else None

            sast_r = f_sast.result()
            emit(f"✅ SAST AST concluído: {len(sast_r.get('findings', []))} achado(s) em {sast_r.get('source_files_scanned', 0)} arquivo(s).")
            sec_r = f_sec.result()
            emit(f"✅ Secrets Scanner concluído: {len(sec_r.get('findings', []))} segredo(s) em {sec_r.get('files_scanned', 0)} arquivo(s).")
            owasp_r = f_owasp.result()
            emit(f"✅ OWASP Top 10 concluído: {len(owasp_r.get('findings', []))} risco(s).")
            api_r = f_api.result()
            emit(f"✅ API Security concluído: {len(api_r.get('findings', []))} risco(s).")
            deps_r = f_deps.result() if f_deps else {"packages_checked": 0, "vulnerable_packages_found": 0, "vulnerabilities": []}
            if include_deps:
                emit(f"✅ Dependências OSV.dev: {deps_r.get('packages_checked', 0)} pacote(s) checado(s), {deps_r.get('vulnerable_packages_found', 0)} vulnerável(is).")

        merged_findings: list[dict[str, Any]] = []
        for tag, lst in (
            ("SAST", sast_r.get("findings", [])),
            ("SECRETS", sec_r.get("findings", [])),
            ("OWASP", owasp_r.get("findings", [])),
            ("API", api_r.get("findings", [])),
        ):
            for item in lst:
                merged_findings.append({"scanner": tag, **item})

        cve_pkgs = deps_r.get("vulnerable_packages_found", 0) or 0
        total_issues = len(merged_findings) + cve_pkgs

        # Clear severity-weighted deduction rubric from 100 base points
        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in merged_findings:
            sv = str(f.get("severity") or f.get("risk") or "MEDIUM").upper()
            if "CRIT" in sv:
                sev_counts["CRITICAL"] += 1
            elif "HIGH" in sv or "ALTA" in sv:
                sev_counts["HIGH"] += 1
            elif "LOW" in sv or "BAIXA" in sv or "INFO" in sv:
                sev_counts["LOW"] += 1
            else:
                sev_counts["MEDIUM"] += 1

        ded_crit = sev_counts["CRITICAL"] * 18
        ded_high = sev_counts["HIGH"] * 10
        ded_med = sev_counts["MEDIUM"] * 4
        ded_low = sev_counts["LOW"] * 1
        ded_cve = cve_pkgs * 12
        total_deduction = min(100, ded_crit + ded_high + ded_med + ded_low + ded_cve)
        score = max(0, 100 - total_deduction)
        grade = "A" if score >= 85 else ("B" if score >= 70 else ("C" if score >= 50 else "D"))

        code_breakdown = [
            {
                "pillar": "Modelo de Pontuação (Base Inicial: 100 pts − Deduções por Severidade)",
                "earned_points": score,
                "max_points": 100,
                "status": "ok" if score >= 80 else ("partial" if score >= 50 else "fail"),
                "items": [
                    {
                        "criterion": "Achados Críticos (SAST / Segredos / OWASP / API)",
                        "earned": -ded_crit,
                        "max": 0,
                        "status": "ok" if sev_counts["CRITICAL"] == 0 else "fail",
                        "reason": f"{sev_counts['CRITICAL']} ocorrência(s) × -18 pts = -{ded_crit} pts",
                    },
                    {
                        "criterion": "Achados de Alta Severidade",
                        "earned": -ded_high,
                        "max": 0,
                        "status": "ok" if sev_counts["HIGH"] == 0 else "fail",
                        "reason": f"{sev_counts['HIGH']} ocorrência(s) × -10 pts = -{ded_high} pts",
                    },
                    {
                        "criterion": "Achados de Média Severidade",
                        "earned": -ded_med,
                        "max": 0,
                        "status": "ok" if sev_counts["MEDIUM"] == 0 else "partial",
                        "reason": f"{sev_counts['MEDIUM']} ocorrência(s) × -4 pts = -{ded_med} pts",
                    },
                    {
                        "criterion": "Achados de Baixa Severidade",
                        "earned": -ded_low,
                        "max": 0,
                        "status": "ok" if sev_counts["LOW"] == 0 else "partial",
                        "reason": f"{sev_counts['LOW']} ocorrência(s) × -1 pt = -{ded_low} pts",
                    },
                    {
                        "criterion": "Pacotes com CVEs Conhecidos (OSV.dev)",
                        "earned": -ded_cve,
                        "max": 0,
                        "status": "ok" if cve_pkgs == 0 else "fail",
                        "reason": f"{cve_pkgs} pacote(s) vulnerável(is) × -12 pts = -{ded_cve} pts",
                    },
                ],
            }
        ]
        why_code_score = (
            f"Partindo de 100 pontos, o repositório perdeu {total_deduction} pt(s) "
            f"({sev_counts['CRITICAL']} crítico[s], {sev_counts['HIGH']} alto[s], {sev_counts['MEDIUM']} médio[s], "
            f"{sev_counts['LOW']} baixo[s] e {cve_pkgs} pacote[s] com CVE), resultando em {score}/100 (Conceito {grade})."
        )

        emit(f"📊 Relatório unificado pronto — Score de Postura: {score}/100 (Conceito {grade}, {total_issues} itens).")
        return {
            "suite": "Auditoria Completa de Código & Dependências (5 em 1)",
            "target": sast_r.get("target", target),
            "posture_score": score,
            "security_score": score,
            "grade": grade,
            "why_this_score": why_code_score,
            "score_breakdown": code_breakdown,
            "summary_counts": {
                "sast_findings": len(sast_r.get("findings", [])),
                "secrets_findings": len(sec_r.get("findings", [])),
                "owasp_findings": len(owasp_r.get("findings", [])),
                "api_findings": len(api_r.get("findings", [])),
                "dependencies_checked": deps_r.get("packages_checked", 0),
                "vulnerable_packages": cve_pkgs,
                "total_issues": total_issues,
            },
            "findings": merged_findings[:60],
            "vulnerable_dependencies": deps_r.get("vulnerabilities", []),
        }

    if tool_name == "suite_domain_surface_audit":
        from ..skills.osint_recon.surface import (
            SECURITY_HEADERS_SPEC,
            inspect_http_headers as _headers,
            inspect_tls_certificate as _tls,
            lookup_dns_records as _dns,
        )

        raw = str(arguments.get("target_domain_or_url") or "").strip()
        if not raw:
            return {"error": "Informe target_domain_or_url (ex: 'cloudflare.com' ou 'https://exemplo.com')."}
        use_tor = bool(arguments.get("use_tor", False))
        url = raw if raw.startswith(("http://", "https://")) else f"https://{raw}"
        host = raw.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

        emit(f"🌐 Iniciando 3 sondas paralelas para `{host}`...")
        emit(f"▶ [1/3] Consultando DNS + SPF/DMARC via DoH (`{host}`)...")
        emit(f"▶ [2/3] Abrindo handshake SSL/TLS na porta 443 (`{host}`)...")
        emit(f"▶ [3/3] Coletando Security Headers HTTP GET (`{url}`)...")

        with ThreadPoolExecutor(max_workers=3) as pool:
            f_dns = pool.submit(_dns, host)
            f_tls = pool.submit(_tls, host, 443)
            f_hdr = pool.submit(_headers, url, use_tor=use_tor)

            dns_r = f_dns.result()
            emit(f"✅ DNS resolvido: {len(dns_r.get('ipv4_addresses', []))} IPv4, {len(dns_r.get('mail_exchangers_mx', []))} MX.")
            tls_r = f_tls.result()
            emit(f"✅ TLS verificado: {tls_r.get('tls_version') or tls_r.get('error', 'OK')}.")
            hdr_r = f_hdr.result()
            emit(f"✅ HTTP Headers verificados: status {hdr_r.get('status_code', hdr_r.get('error', '?'))} (score headers: {hdr_r.get('security_score_percentage', 0)}/100).")

        # =====================================================================
        # TRANSPARENT 100-POINT WEB SURFACE RUBRIC (35 TLS + 45 HTTP + 20 DNS)
        # =====================================================================
        lost_reasons: list[str] = []

        # --- Pillar 1: HTTPS / TLS Certificate & Cipher (Max 35 pts) ---
        tls_items: list[dict[str, Any]] = []
        tls_points = 0
        tls_has_err = not isinstance(tls_r, dict) or "error" in tls_r
        if tls_has_err:
            err_detail = tls_r.get("error", "Falha TLS") if isinstance(tls_r, dict) else "Falha TLS"
            tls_items.append({
                "criterion": "Certificado SSL/TLS Confiável & Ativo",
                "earned": 0, "max": 35, "status": "fail",
                "reason": f"Falha na conexão HTTPS: {err_detail}",
            })
            lost_reasons.append("HTTPS/TLS indisponível ou inválido (-35 pts)")
        else:
            days_left = tls_r.get("days_until_expiration")
            is_exp = bool(tls_r.get("is_expired", False))
            if is_exp:
                cert_pts, cert_st = 0, "fail"
                cert_msg = f"Certificado EXPIRADO ({tls_r.get('expires_on', '')})"
                lost_reasons.append("Certificado SSL expirado (-20 pts)")
            elif days_left is not None and days_left < 30:
                cert_pts, cert_st = 12, "partial"
                cert_msg = f"Válido ({tls_r.get('issuer', '')}), mas expira em {days_left} dias (renovar em breve)"
                lost_reasons.append(f"Certificado perto de expirar ({days_left}d) (-8 pts)")
            else:
                cert_pts, cert_st = 20, "ok"
                cert_msg = f"Válido por {days_left if days_left is not None else '?'} dias (Emissor: {tls_r.get('issuer', 'CA Confiável')})"
            tls_points += cert_pts
            tls_items.append({"criterion": "Validade & Cadeia do Certificado SSL", "earned": cert_pts, "max": 20, "status": cert_st, "reason": cert_msg})

            proto = str(tls_r.get("tls_version") or "")
            if proto == "TLSv1.3":
                p_pts, p_st, p_msg = 10, "ok", "TLSv1.3 ativo (protocolo mais moderno e seguro)"
            elif proto == "TLSv1.2":
                p_pts, p_st, p_msg = 7, "partial", "TLSv1.2 ativo (seguro, mas habilitar TLSv1.3 soma +3 pts)"
                lost_reasons.append("Usa TLSv1.2 em vez de TLSv1.3 (-3 pts)")
            else:
                p_pts, p_st, p_msg = 0, "fail", f"Protocolo legado ou desconhecido ({proto or 'N/A'})"
                lost_reasons.append(f"Protocolo TLS obsoleto ({proto}) (-10 pts)")
            tls_points += p_pts
            tls_items.append({"criterion": "Versão do Protocolo TLS", "earned": p_pts, "max": 10, "status": p_st, "reason": p_msg})

            bits = int(tls_r.get("cipher_bits") or 0)
            cipher_name = tls_r.get("cipher_suite", "Desconhecida")
            if bits >= 128:
                c_pts, c_st, c_msg = 5, "ok", f"Cifra forte {cipher_name} ({bits} bits)"
            else:
                c_pts, c_st, c_msg = 0, "fail", f"Cifra fraca ou não identificada ({cipher_name})"
                lost_reasons.append("Cifra TLS < 128 bits (-5 pts)")
            tls_points += c_pts
            tls_items.append({"criterion": "Força Criptográfica da Cifra", "earned": c_pts, "max": 5, "status": c_st, "reason": c_msg})

        # --- Pillar 2: OWASP HTTP Security Headers (Max 45 pts) ---
        hdr_items: list[dict[str, Any]] = []
        hdr_points = 0
        if not isinstance(hdr_r, dict) or "error" in hdr_r:
            hdr_err = hdr_r.get("error", "Sem resposta HTTP") if isinstance(hdr_r, dict) else "Erro HTTP"
            hdr_items.append({
                "criterion": "Coleta de Cabeçalhos HTTP",
                "earned": 0, "max": 45, "status": "fail",
                "reason": f"Não foi possível ler cabeçalhos HTTP: {hdr_err}",
            })
            lost_reasons.append("Cabeçalhos HTTP inacessíveis (-45 pts)")
        else:
            present_map = hdr_r.get("present_security_headers", {})
            for h_key, spec in SECURITY_HEADERS_SPEC.items():
                sp = spec["suite_points"]
                if h_key in present_map:
                    hdr_points += sp
                    val_preview = str(present_map[h_key].get("value", ""))[:65]
                    hdr_items.append({
                        "criterion": spec["label"],
                        "earned": sp, "max": sp, "status": "ok",
                        "reason": f"Presente ({val_preview})",
                    })
                else:
                    hdr_items.append({
                        "criterion": spec["label"],
                        "earned": 0, "max": sp, "status": "fail",
                        "reason": f"Ausente — {spec['purpose']}",
                    })
                    lost_reasons.append(f"Falta {spec['label']} (-{sp} pts)")

        # --- Pillar 3: DNS & Email Anti-Spoofing Posture (Max 20 pts) ---
        dns_items: list[dict[str, Any]] = []
        dns_points = 0
        ipv4s = dns_r.get("ipv4_addresses", []) if isinstance(dns_r, dict) else []
        ipv6s = dns_r.get("ipv6_addresses", []) if isinstance(dns_r, dict) else []
        if ipv4s or ipv6s:
            dns_points += 5
            dns_items.append({
                "criterion": "Resolução DNS Pública (A / AAAA)",
                "earned": 5, "max": 5, "status": "ok",
                "reason": f"{len(ipv4s)} IPv4 e {len(ipv6s)} IPv6 resolvidos ({', '.join(ipv4s[:3])})",
            })
        else:
            dns_items.append({
                "criterion": "Resolução DNS Pública (A / AAAA)",
                "earned": 0, "max": 5, "status": "fail",
                "reason": "Nenhum endereço IP resolvido para o host",
            })
            lost_reasons.append("Falha na resolução DNS (-5 pts)")

        em = dns_r.get("email_security_posture", {}) if isinstance(dns_r, dict) else {}
        is_sub = bool(dns_r.get("is_subdomain")) if isinstance(dns_r, dict) else False
        has_mx = bool(dns_r.get("receives_email_mx")) if isinstance(dns_r, dict) else False
        spf_rec = str(em.get("spf_record") or "")

        if em.get("has_spf"):
            if "-all" in spf_rec:
                spf_pts, spf_st = 7, "ok"
            elif "~all" in spf_rec:
                spf_pts, spf_st = 6, "ok"
                lost_reasons.append("SPF usa ~all Softfail em vez de -all Hardfail (-1 pt)")
            else:
                spf_pts, spf_st = 2, "partial"
                lost_reasons.append("SPF permissivo sem -all/~all (-5 pts)")
            spf_reason = f"{em.get('spf_assessment', '')} ({spf_rec[:60]})"
        elif is_sub and not has_mx:
            spf_pts, spf_st = 5, "partial"
            spf_reason = "Subdomínio Web sem servidor de e-mail (0 MX): risco reduzido. Publique TXT 'v=spf1 -all' para somar +2 pts."
            lost_reasons.append("Subdomínio sem TXT null-SPF 'v=spf1 -all' explícito (-2 pts)")
        else:
            spf_pts, spf_st = 0, "fail"
            spf_reason = "Sem registro SPF — qualquer servidor externo pode tentar enviar e-mails falsificando este domínio."
            lost_reasons.append("Ausência de registro SPF no domínio (-7 pts)")
        dns_points += spf_pts
        dns_items.append({"criterion": "Política Anti-Spoofing SPF (TXT)", "earned": spf_pts, "max": 7, "status": spf_st, "reason": spf_reason})

        dmarc_mode = str(em.get("dmarc_policy_mode") or "missing").lower()
        inh = em.get("dmarc_inherited_from")
        inh_note = f" (herdado do domínio raiz {inh} via RFC 7489)" if inh else ""
        if em.get("has_dmarc"):
            if dmarc_mode in ("reject", "quarantine"):
                dm_pts, dm_st = 8, "ok"
                dm_reason = f"Proteção ativa p={dmarc_mode.upper()}{inh_note}"
            else:
                dm_pts, dm_st = 5, "partial"
                dm_reason = f"DMARC presente em modo monitoramento (p={dmarc_mode.upper()}){inh_note}; mude para quarantine/reject para +3 pts"
                lost_reasons.append(f"DMARC em modo p={dmarc_mode} sem bloqueio ativo (-3 pts)")
        else:
            dm_pts, dm_st = 0, "fail"
            dm_reason = "Sem política DMARC no host nem no domínio raiz organizacional."
            lost_reasons.append("Ausência de política DMARC (-8 pts)")
        dns_points += dm_pts
        dns_items.append({"criterion": "Política Anti-Spoofing DMARC", "earned": dm_pts, "max": 8, "status": dm_st, "reason": dm_reason})

        surface_score = max(0, min(100, tls_points + hdr_points + dns_points))
        grade = "A" if surface_score >= 85 else ("B" if surface_score >= 70 else ("C" if surface_score >= 50 else "D"))

        score_breakdown = [
            {
                "pillar": "1. Criptografia & Certificado HTTPS/TLS",
                "earned_points": tls_points,
                "max_points": 35,
                "status": "ok" if tls_points >= 32 else ("partial" if tls_points >= 20 else "fail"),
                "items": tls_items,
            },
            {
                "pillar": "2. Cabeçalhos de Proteção HTTP (OWASP Secure Headers)",
                "earned_points": hdr_points,
                "max_points": 45,
                "status": "ok" if hdr_points >= 36 else ("partial" if hdr_points >= 20 else "fail"),
                "items": hdr_items,
            },
            {
                "pillar": "3. DNS & Proteção Anti-Spoofing de E-mail (SPF / DMARC)",
                "earned_points": dns_points,
                "max_points": 20,
                "status": "ok" if dns_points >= 17 else ("partial" if dns_points >= 10 else "fail"),
                "items": dns_items,
            },
        ]

        if lost_reasons:
            why_this_score = (
                f"Nota {surface_score}/100 (Conceito {grade}): "
                f"HTTPS/TLS somou {tls_points}/35 pts, Cabeçalhos HTTP somaram {hdr_points}/45 pts e DNS/E-mail somou {dns_points}/20 pts. "
                f"Onde perdeu pontos ({100 - surface_score} pts): " + "; ".join(lost_reasons) + "."
            )
        else:
            why_this_score = (
                f"Nota máxima {surface_score}/100 (Conceito A): todos os critérios de TLS (35/35), "
                f"Cabeçalhos HTTP OWASP (45/45) e DNS/SPF/DMARC (20/20) foram atendidos!"
            )

        emit(f"📊 Auditoria concluída — Nota {surface_score}/100 (Conceito {grade}): TLS {tls_points}/35 + HTTP {hdr_points}/45 + DNS {dns_points}/20.")

        return {
            "suite": "Auditoria Completa de Superfície Web (DNS + TLS + HTTP)",
            "domain": host,
            "url": url,
            "surface_score": surface_score,
            "grade": grade,
            "why_this_score": why_this_score,
            "score_breakdown": score_breakdown,
            "dns_posture": dns_r,
            "tls_certificate": tls_r,
            "http_headers": hdr_r,
        }

    return {"error": f"Unknown composite suite: {tool_name}"}


async def execute_tool_endpoint(request: Request):
    """Execute any registered MCP tool or composite suite and return output with metrics."""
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
        if tool_name in ("suite_codebase_audit", "suite_domain_surface_audit"):
            parsed_data = await asyncio.to_thread(_run_composite_suite_sync, tool_name, arguments)
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            raw_text = json.dumps(parsed_data, ensure_ascii=False, indent=2)
            is_err = isinstance(parsed_data, dict) and "error" in parsed_data
            return JSONResponse({
                "tool": tool_name,
                "success": not is_err,
                "is_error": is_err,
                "duration_ms": duration_ms,
                "data": parsed_data,
                "raw_text": raw_text,
            })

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


async def stream_tool_endpoint(request: Request):
    """Execute any MCP tool or composite suite and stream real-time verbose progress logs via SSE."""
    tool_name = request.path_params.get("tool_name", "")
    try:
        body = await request.json()
    except Exception:
        body = {}

    arguments = body.get("arguments", {})
    if not isinstance(arguments, dict):
        arguments = {}

    queue: asyncio.Queue[tuple[str, Any] | None] = asyncio.Queue()
    loop = asyncio.get_running_loop()
    start_time = time.perf_counter()

    def push_log(msg: str) -> None:
        elapsed = round(time.perf_counter() - start_time, 2)
        loop.call_soon_threadsafe(queue.put_nowait, ("log", {"t": f"+{elapsed:05.2f}s", "msg": msg}))

    async def worker() -> None:
        try:
            guide = TOOL_IO_GUIDES.get(tool_name, {})
            engine_lbl = guide.get("engine_badge", "MCP Engine")
            push_log(f"▶ Iniciando `{tool_name}` (Motor: {engine_lbl})...")
            arg_keys = list(arguments.keys())
            if arg_keys:
                preview_args = ", ".join(f"{k}={repr(arguments[k])[:45]}" for k in arg_keys[:5])
                push_log(f"⚙ Parâmetros: {preview_args}")
            else:
                push_log("⚙ Execução direta sem parâmetros obrigatórios.")

            if tool_name in ("suite_codebase_audit", "suite_domain_surface_audit"):
                parsed_data = await asyncio.to_thread(_run_composite_suite_sync, tool_name, arguments, push_log)
                duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                raw_text = json.dumps(parsed_data, ensure_ascii=False, indent=2)
                is_err = isinstance(parsed_data, dict) and "error" in parsed_data
            else:
                push_log(f"⏳ Invocando motor MCP `{tool_name}` no servidor...")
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
                if is_err:
                    err_msg = parsed_data.get("error") if isinstance(parsed_data, dict) else str(parsed_data)
                    push_log(f"❌ Erro em {duration_ms}ms: {err_msg}")
                else:
                    push_log(f"✅ Concluído em {duration_ms}ms ({len(raw_text)} bytes).")

            loop.call_soon_threadsafe(queue.put_nowait, ("result", {
                "tool": tool_name,
                "success": not is_err,
                "is_error": is_err,
                "duration_ms": duration_ms,
                "data": parsed_data,
                "raw_text": raw_text,
            }))
        except Exception as exc:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            push_log(f"💥 Exceção em {duration_ms}ms: {exc}")
            loop.call_soon_threadsafe(queue.put_nowait, ("result", {
                "tool": tool_name,
                "success": False,
                "is_error": True,
                "error": str(exc),
                "duration_ms": duration_ms,
                "data": {"error": str(exc)},
            }))
        finally:
            loop.call_soon_threadsafe(queue.put_nowait, None)

    async def event_generator():
        task = asyncio.create_task(worker())
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                ev_name, payload = item
                yield f"event: {ev_name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
        except asyncio.CancelledError:
            task.cancel()
            raise

    return StreamingResponse(event_generator(), media_type="text/event-stream", headers={
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
    })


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


async def workspace_samples_endpoint(request: Request):
    """List workspace directories, manifests, and uploaded binary samples for quick input selection."""
    root = Path(__file__).resolve().parent.parent.parent.parent
    samples: list[dict[str, str]] = []
    for rel in ("src", "pyproject.toml", "requirements.txt", "package.json", ".mcp_memory/uploads"):
        p = root / rel
        if p.exists():
            samples.append({"label": rel, "path": rel, "kind": "dir" if p.is_dir() else "file"})
    if UPLOAD_DIR.exists():
        for entry in sorted(UPLOAD_DIR.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True)[:12]:
            samples.append({
                "label": f"upload: {entry.name}",
                "path": str(entry),
                "kind": "dir" if entry.is_dir() else "file",
            })
    return JSONResponse({"samples": samples})


routes = [
    Route("/", endpoint=index_endpoint, methods=["GET"]),
    Route("/api/info", endpoint=info_endpoint, methods=["GET"]),
    Route("/api/workspace/samples", endpoint=workspace_samples_endpoint, methods=["GET"]),
    Route("/api/skills", endpoint=skills_endpoint, methods=["GET"]),
    Route("/api/tools", endpoint=tools_endpoint, methods=["GET"]),
    Route("/api/tools/abort", endpoint=abort_tool_endpoint, methods=["POST"]),
    Route("/api/tools/stress/status", endpoint=stress_status_endpoint, methods=["GET"]),
    Route("/api/tools/stress/report", endpoint=stress_report_endpoint, methods=["GET"]),
    Route("/api/tools/stress/append-docx", endpoint=stress_append_docx_endpoint, methods=["POST"]),
    Route("/api/reports/download-docx", endpoint=download_docx_endpoint, methods=["GET"]),
    Route("/api/stress-test/export-kit", endpoint=download_stress_kit_endpoint, methods=["GET"]),
    Route("/api/tools/{tool_name}/execute", endpoint=execute_tool_endpoint, methods=["POST"]),
    Route("/api/tools/{tool_name}/stream", endpoint=stream_tool_endpoint, methods=["POST"]),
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
