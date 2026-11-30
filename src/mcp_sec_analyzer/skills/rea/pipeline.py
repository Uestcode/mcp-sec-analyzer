"""Unified REA Pipeline: Consolidated, step-by-step reverse engineering analysis conveyor."""

from __future__ import annotations

import datetime
import math
import os
from pathlib import Path
from typing import Any

from ...core.memory import unified_memory
from .apk_analyzer import analyze_apk_archive
from .disassembler import disassemble_window
from .framework_detector import detect_framework
from .gemini_bridge import dispatch_to_gemini_session, format_rea_gemini_prompt
from .session import AnalysisSession, active_session
from .strings_analyzer import analyze_strings
from .triage import triage_file


def execute_rea_conveyor_pipeline(
    file_path: str,
    extract_strings_flag: bool = True,
    disassemble_entry_flag: bool = True,
    dispatch_to_gemini_flag: bool = True,
) -> dict[str, Any]:
    """Executes the complete, sequential 8-stage Reverse Engineering Conveyor Pipeline on a binary target.
    
    Consolidates triage, hashing, architecture detection, framework identification,
    security posture audit, critical API surface check, IOC string extraction,
    entry point disassembly, and AI Copilot handover into a single step-by-step pipeline.
    """
    path = Path(file_path).resolve()
    if not path.exists():
        return {"error": f"Arquivo ou pasta não encontrado: {file_path}"}

    is_dir = path.is_dir()
    if is_dir:
        apk_files = list(path.glob("*.apk"))
        has_manifest = (path / "manifest.json").exists()
        if not apk_files and not has_manifest:
            return {"error": f"O diretório '{file_path}' não é um arquivo e não contém arquivos .apk ou pacote XAPK divididos."}
        file_size = sum(f.stat().st_size for f in path.iterdir() if f.is_file())
    else:
        file_size = path.stat().st_size

    file_size_human = f"{file_size / (1024 * 1024):.2f} MB" if file_size >= 1048576 else f"{file_size / 1024:.2f} KB"

    steps: list[dict[str, Any]] = []
    critical_risks_count = 0
    warnings_count = 0

    # =========================================================================
    # ETAPA 1: Ingestão, Hashing & Entropia de Shannon
    # =========================================================================
    triage_raw = triage_file(str(path))
    hashes = triage_raw.get("hashes", {})
    entropy = triage_raw.get("overall_entropy", 0.0)
    entropy_assessment = triage_raw.get("entropy_assessment", "")
    apk_data = triage_raw.get("apk_analysis") or {}
    is_split_bundle = apk_data.get("is_split_bundle", False)

    step1_status = "success"
    step1_alerts = []
    if is_split_bundle:
        total_splits = apk_data.get("total_splits_joined", 1)
        step1_alerts.append(
            f"Pacote XAPK Consolidado: {total_splits} arquivos divididos (Base APK + Splits de Arquitetura/Densidade + Manifesto) foram unificados para análise estática conjunta."
        )

    if entropy > 7.1:
        step1_status = "danger"
        critical_risks_count += 1
        step1_alerts.append("Entropia muito alta (>7.1): alta probabilidade de código empacotado (packer), cifrado ou compactado.")
    elif entropy > 6.0:
        step1_status = "warning"
        warnings_count += 1
        step1_alerts.append("Entropia moderada/alta (>6.0): possível presença de recursos comprimidos ou ofuscados.")

    step1_badge = f"XAPK ({apk_data.get('total_splits_joined', 1)} arquivos unidos)" if is_split_bundle else "Integridade & Packer"

    steps.append({
        "step": 1,
        "id": "triage_integrity",
        "name": "1. Ingestão, Hashing & Entropia de Shannon",
        "icon": "📥",
        "badge": step1_badge,
        "status": step1_status,
        "explanation": (
            "Calcula os hashes criptográficos (MD5, SHA-1, SHA-256) para identificar a amostra e "
            "compara a Entropia de Shannon (escala 0.0 a 8.0). Em pacotes XAPK divididos, une e contabiliza "
            "todos os arquivos componentes (base.apk, splits de arquitetura e manifesto) em uma análise unificada."
        ),
        "data": {
            "file_name": path.name,
            "file_size": file_size,
            "file_size_human": file_size_human,
            "is_split_bundle": is_split_bundle,
            "total_splits_joined": apk_data.get("total_splits_joined", 1) if is_split_bundle else 1,
            "splits_detail": apk_data.get("splits_detail", []),
            "base_split_name": apk_data.get("base_split_name", ""),
            "entropy": round(entropy, 4),
            "entropy_max": 8.0,
            "entropy_assessment": entropy_assessment,
            "hashes": hashes,
            "alerts": step1_alerts,
        },
    })

    # =========================================================================
    # ETAPA 2: Formato de Executável & Arquitetura
    # =========================================================================
    format_detected = triage_raw.get("format", "Generic")
    format_desc = triage_raw.get("description", "Formato não identificado")
    arch_info = "Genérica / Multiplataforma"

    if triage_raw.get("pe_analysis"):
        arch_info = triage_raw["pe_analysis"].get("architecture", "x86/x64 PE")
    elif triage_raw.get("elf_analysis"):
        arch_info = triage_raw["elf_analysis"].get("architecture", "Linux ELF")
    elif is_split_bundle:
        abis = list(apk_data.get("native_libraries", {}).keys())
        arch_info = f"Dalvik/ART + Nativas ({', '.join(abis)})" if abis else "Android Dalvik / ART (DEX Multi-Split)"
    elif format_detected in ("APK", "XAPK"):
        arch_info = "Android Dalvik / ART (DEX)"

    step2_badge = f"XAPK ({apk_data.get('total_splits_joined', 1)} arquivos unidos)" if is_split_bundle else format_detected

    steps.append({
        "step": 2,
        "id": "format_architecture",
        "name": "2. Formato de Executável & Arquitetura de CPU",
        "icon": "🏷️",
        "badge": step2_badge,
        "status": "success",
        "explanation": (
            "Decodifica os bytes mágicos do cabeçalho binário para validar a estrutura formal do artefato: "
            "Portable Executable (Windows .EXE/.DLL), ELF (Linux/.so), Android APK/XAPK (DEX/ZIP), "
            "Mach-O (macOS/iOS) ou ASAR (Electron). Em pacotes XAPK, lista cada split individual (base, arquitetura, telas)."
        ),
        "data": {
            "format": format_detected,
            "description": format_desc,
            "architecture": arch_info,
            "is_archive": format_detected in ("APK", "XAPK", "ZIP", "7Z"),
            "is_split_bundle": is_split_bundle,
            "total_splits_joined": apk_data.get("total_splits_joined", 1) if is_split_bundle else 1,
            "splits_detail": apk_data.get("splits_detail", []),
            "base_split_name": apk_data.get("base_split_name", ""),
        },
    })

    # =========================================================================
    # ETAPA 3: Detecção de Stack Tecnológica & Runtime
    # =========================================================================
    fw_data = detect_framework(str(path))
    findings = list(fw_data.get("findings", []))
    workflows = list(fw_data.get("recommended_workflow", []))

    # Incorporate APK/XAPK consolidated frameworks
    if apk_data and apk_data.get("frameworks_detected"):
        existing_names = {f.get("framework") for f in findings}
        for afw in apk_data["frameworks_detected"]:
            fw_name = afw.get("name", "")
            if fw_name and fw_name not in existing_names:
                existing_names.add(fw_name)
                findings.append({
                    "framework": fw_name,
                    "confidence": "Alta",
                    "details": afw.get("details", ""),
                })
                if afw.get("reverse_advice") and afw["reverse_advice"] not in workflows:
                    workflows.append(afw["reverse_advice"])

    primary_framework = findings[0]["framework"] if findings else "Binário Nativo C/C++"

    steps.append({
        "step": 3,
        "id": "stack_runtime",
        "name": "3. Detecção de Stack Tecnológica & Runtime",
        "icon": "🧩",
        "badge": primary_framework,
        "status": "success",
        "explanation": (
            "Identifica a linguagem e o framework de compilação da aplicação (Flutter/Dart, React Native, "
            "Unity 3D/IL2CPP, .NET/CLR, Golang, Rust, Python empacotado ou Nativo C/C++), direcionando "
            "o roteiro ótimo de engenharia reversa correspondente."
        ),
        "data": {
            "primary_framework": primary_framework,
            "all_findings": findings,
            "recommended_workflows": workflows,
        },
    })

    # =========================================================================
    # ETAPA 4: Auditoria de Segurança, Mitigações & Permissões
    # =========================================================================
    step4_status = "success"
    step4_details: dict[str, Any] = {}

    # Ramo A: Android (APK / XAPK)
    if format_detected in ("APK", "XAPK") or triage_raw.get("apk_analysis"):
        apk_data = triage_raw.get("apk_analysis") or analyze_apk_archive(path)
        manifest = apk_data.get("manifest_analysis", {})
        perms = manifest.get("permissions", [])
        dang_count = manifest.get("dangerous_count", 0)
        flags = manifest.get("security_flags", {})

        if dang_count > 0:
            critical_risks_count += dang_count
            step4_status = "danger" if dang_count >= 3 else "warning"

        if flags.get("debuggable"):
            critical_risks_count += 1
            step4_status = "danger"

        if flags.get("usesCleartextTraffic"):
            warnings_count += 1
            if step4_status == "success":
                step4_status = "warning"

        step4_details = {
            "target_type": "Android XAPK Consolidado (Split APKs)" if is_split_bundle else "Android Package (APK/XAPK)",
            "is_split_bundle": is_split_bundle,
            "total_splits_joined": apk_data.get("total_splits_joined", 1),
            "base_split_name": apk_data.get("base_split_name", ""),
            "splits_detail": apk_data.get("splits_detail", []),
            "package_name": manifest.get("package_name", "Desconhecido"),
            "dangerous_permissions_count": dang_count,
            "total_permissions_count": len(perms),
            "permissions": perms,
            "security_flags": flags,
            "dex_files_count": apk_data.get("total_dex_count", 1),
            "dex_total_size_mb": round((apk_data.get("total_dex_size_bytes", 0) / (1024 * 1024)), 2),
            "native_libraries_abis": list(apk_data.get("native_libraries", {}).keys()),
            "sensitive_assets_found": apk_data.get("sensitive_assets", []),
            "summary": apk_data.get("summary", ""),
        }

    # Ramo B: Windows PE (.exe / .dll)
    elif triage_raw.get("pe_analysis"):
        pe = triage_raw["pe_analysis"]
        mit = pe.get("security_mitigations", {})
        susp_sections = pe.get("suspicious_sections", [])

        if susp_sections:
            critical_risks_count += len(susp_sections)
            step4_status = "danger"

        if not mit.get("aslr") or not mit.get("dep_nx"):
            warnings_count += 1
            if step4_status == "success":
                step4_status = "warning"

        step4_details = {
            "target_type": "Windows Portable Executable (PE)",
            "entry_point": pe.get("entry_point"),
            "image_base": pe.get("image_base"),
            "mitigations": mit,
            "suspicious_sections": susp_sections,
            "sections_count": len(pe.get("sections", [])),
        }

    # Ramo C: Linux ELF
    elif triage_raw.get("elf_analysis"):
        elf = triage_raw["elf_analysis"]
        mit = elf.get("security_mitigations", {})
        if not mit.get("nx"):
            critical_risks_count += 1
            step4_status = "danger"

        step4_details = {
            "target_type": "Linux Executable & Linkable Format (ELF)",
            "entry_point": elf.get("entry_point"),
            "mitigations": mit,
            "shared_libraries": elf.get("shared_libraries", []),
        }
    else:
        step4_details = {
            "target_type": "Binário Genérico",
            "info": "Formato sem tabela formal de mitigações executáveis nativas.",
        }

    steps.append({
        "step": 4,
        "id": "security_posture",
        "name": "4. Mitigações de Exploit & Permissões Declaradas",
        "icon": "🛡️",
        "badge": "Superfície de Ataque",
        "status": step4_status,
        "explanation": (
            "Examina defesas de memória do binário (ASLR, DEP/NX, Control Flow Guard, PIE, RELRO, Assinatura Authenticode). "
            "Para pacotes Android (APK/XAPK), audita permissões perigosas (SMS, Câmera, Gravação, Localização contínua, Overlay) "
            "e flags de vulnerabilidade no AndroidManifest (`debuggable`, `usesCleartextTraffic`, `allowBackup`)."
        ),
        "data": step4_details,
    })

    # =========================================================================
    # ETAPA 5: Superfície de APIs & Imports Críticos
    # =========================================================================
    step5_status = "success"
    flagged_apis: dict[str, list[str]] = {}

    if triage_raw.get("pe_analysis"):
        imports_summary = triage_raw["pe_analysis"].get("imports_summary", {})
        flagged_apis = imports_summary.get("flagged_security_apis", {})
        if flagged_apis:
            step5_status = "warning"
            total_flagged = sum(len(v) for v in flagged_apis.values())
            if any(cat in flagged_apis for cat in ("Process Injection / Memory", "Process Execution / Shell")):
                step5_status = "danger"
                critical_risks_count += 1
    elif format_detected in ("APK", "XAPK") or apk_data:
        so_by_abi = apk_data.get("native_libraries", {})
        flagged_native = []
        for abi, so_list in so_by_abi.items():
            if so_list:
                flagged_apis[f"Bibliotecas Nativas C/C++ ({abi})"] = so_list
            for so in so_list:
                for p in apk_data.get("packers_detected", []):
                    if p.get("matched_signature", "") in so:
                        flagged_native.append(f"{so} [{abi}] ({p.get('packer')})")
        if flagged_native:
            flagged_apis["Packers / Bibliotecas Nativas Ofuscadas"] = flagged_native
            step5_status = "danger"
            critical_risks_count += 1
        manifest_perms = apk_data.get("manifest_analysis", {}).get("permissions", [])
        billing_or_hw = [
            p["permission"] for p in manifest_perms
            if any(k in p["permission"] for k in ("BILLING", "CHECK_LICENSE", "USB", "CAMERA", "AUDIO", "STORAGE", "LOCATION", "SMS"))
        ]
        if billing_or_hw:
            flagged_apis["APIs de Sistema, Licenciamento & Hardware"] = billing_or_hw

    steps.append({
        "step": 5,
        "id": "api_surface",
        "name": "5. Triagem de APIs Sensíveis & Bibliotecas Nativas",
        "icon": "⚡",
        "badge": f"{sum(len(v) for v in flagged_apis.values())} Módulos / APIs" if flagged_apis else "Normal",
        "status": step5_status,
        "explanation": (
            "Analisa a tabela de símbolos importados (IAT/Dynamic Imports) e chamadas nativas em busca de funções de "
            "alto risco frequentemente usadas para injeção de processos, execução oculta de comandos, persistência no "
            "Registro e canais de comando & controle (C2)."
        ),
        "data": {
            "flagged_apis_by_category": flagged_apis,
            "total_flagged_count": sum(len(v) for v in flagged_apis.values()),
        },
    })

    # =========================================================================
    # ETAPA 6: Inteligência de Strings, IOCs & Segredos
    # =========================================================================
    strings_data: dict[str, Any] = {}
    if extract_strings_flag:
        strings_res = analyze_strings(str(path), min_length=5, max_results=150)
        strings_data = {
            "total_extracted": strings_res.get("total_strings", 0),
            "urls": strings_res.get("categorized", {}).get("urls", [])[:15],
            "ipv4": strings_res.get("categorized", {}).get("ipv4", [])[:15],
            "suspicious_commands": strings_res.get("categorized", {}).get("suspicious_commands", [])[:15],
            "windows_paths": strings_res.get("categorized", {}).get("windows_paths", [])[:10],
            "registry_keys": strings_res.get("categorized", {}).get("registry_keys", [])[:10],
        }

    steps.append({
        "step": 6,
        "id": "string_intelligence",
        "name": "6. Inteligência de Strings, IOCs & Segredos",
        "icon": "🔍",
        "badge": f"{len(strings_data.get('urls', []))} URLs / {len(strings_data.get('ipv4', []))} IPs" if extract_strings_flag else "Omitido",
        "status": "warning" if (len(strings_data.get("urls", [])) > 0 or len(strings_data.get("ipv4", [])) > 0) else "success",
        "explanation": (
            "Filtra strings legíveis nos formatos ASCII e UTF-16, categorizando-as heuristicamente em "
            "Indicadores de Comprometimento (IOCs): URLs externas, endereços IPv4, domínios de rede, caminhos no sistema "
            "e chaves ou certificados embutidos."
        ),
        "data": strings_data,
    })

    # =========================================================================
    # ETAPA 7: Desmonte Estático de Ponto de Entrada (Entry Point)
    # =========================================================================
    disasm_info: dict[str, Any] = {"disassembled": False, "instructions": []}
    if disassemble_entry_flag and format_detected in ("PE", "ELF"):
        try:
            temp_session = AnalysisSession()
            temp_session.load(str(path))
            if temp_session.entry_point_va:
                disasm_res = disassemble_window(temp_session, temp_session.entry_point_va, limit=20)
                if not disasm_res.get("error"):
                    disasm_info = {
                        "disassembled": True,
                        "entry_point": hex(temp_session.entry_point_va),
                        "architecture": temp_session.arch,
                        "instructions_count": len(disasm_res.get("instructions", [])),
                        "instructions": disasm_res.get("instructions", []),
                    }
        except Exception as e:
            disasm_info["error"] = str(e)
    elif format_detected in ("APK", "XAPK") and apk_data.get("native_libraries"):
        abis = list(apk_data["native_libraries"].keys())
        disasm_info = {
            "disassembled": False,
            "architecture": f"Dalvik DEX + Nativas ({', '.join(abis)})",
            "instructions_count": 0,
            "instructions": [],
            "note": f"Pacote Android consolidado com {apk_data.get('total_dex_count', 1)} arquivos DEX e bibliotecas nativas compiladas para {', '.join(abis)}. Instruções nativas (.so) disponíveis nos splits de arquitetura; descompilação Java/Kotlin via JADX.",
        }

    steps.append({
        "step": 7,
        "id": "entry_disassembly",
        "name": "7. Desmonte Estático de Ponto de Entrada (Entry Point)",
        "icon": "⚙️",
        "badge": f"{len(disasm_info.get('instructions', []))} Instruções" if disasm_info.get("disassembled") else "N/A para o Formato",
        "status": "success" if disasm_info.get("disassembled") else "info",
        "explanation": (
            "Se a amostra for um binário executável nativo (PE/ELF), o motor Capstone decodifica as instruções de "
            "máquina iniciais no Ponto de Entrada (Entry Point) em Assembly legível (x86/x64/ARM), permitindo "
            "inspecionar o prólogo da função antes da execução."
        ),
        "data": disasm_info,
    })

    # =========================================================================
    # ETAPA 8: Handover do Copiloto IA (VS Code Gemini)
    # =========================================================================
    prompt_text = format_rea_gemini_prompt(
        file_name=path.name,
        file_path=str(path),
        file_size_human=file_size_human,
        file_format=format_detected,
        hashes=hashes,
        entropy=entropy,
        entropy_assessment=entropy_assessment,
        framework_info=fw_data,
        deep_analysis=triage_raw.get("apk_analysis") or triage_raw.get("pe_analysis") or triage_raw.get("elf_analysis"),
    )

    dispatch_result = {"success": False}
    if dispatch_to_gemini_flag:
        dispatch_result = dispatch_to_gemini_session(
            prompt_text=prompt_text,
            title=f"Esteira REA: {path.name}",
        )

    # Record complete conveyor run in persistent memory
    unified_memory.record_event(
        skill="rea",
        tool_name="run_rea_pipeline",
        parameters={"file_path": str(path), "size": file_size},
        status="SUCCESS",
        summary=f"Esteira REA de 8 etapas concluída para {path.name} ({format_detected})",
        details={
            "format": format_detected,
            "entropy": entropy,
            "critical_risks": critical_risks_count,
            "gemini_dispatched": dispatch_result.get("success", False),
        },
    )

    steps.append({
        "step": 8,
        "id": "gemini_copilot",
        "name": "8. Handover do Copiloto IA (VS Code Gemini)",
        "icon": "✨",
        "badge": "Gemini Conectado" if dispatch_result.get("success") else "Prompt Pronto",
        "status": "success",
        "explanation": (
            "Consolida os achados de toda a esteira em um relatório técnico estruturado, registra o evento "
            "na Memória Universal SQLite e transmite automaticamente o prompt técnico para a sessão aberta "
            "do VS Code Gemini, preparando o assistente de IA para guiar o analista nos passos avançados."
        ),
        "data": {
            "gemini_dispatched": dispatch_result.get("success", False),
            "conversation_id": dispatch_result.get("conversation_id"),
            "prompt_preview": prompt_text[:600] + "...",
            "full_prompt": prompt_text,
            "dispatch_details": dispatch_result,
        },
    })

    # Overall Verdict
    overall_risk = "CLEAN"
    risk_score = 100 - (critical_risks_count * 25 + warnings_count * 10)
    risk_score = max(0, min(100, risk_score))

    if critical_risks_count > 0:
        overall_risk = "CRITICAL" if critical_risks_count >= 2 else "HIGH"
    elif warnings_count > 0:
        overall_risk = "MEDIUM"

    return {
        "success": True,
        "file_name": path.name,
        "file_path": str(path),
        "file_size": file_size,
        "file_size_human": file_size_human,
        "format": format_detected,
        "overall_verdict": {
            "risk_level": overall_risk,
            "security_score": risk_score,
            "critical_issues": critical_risks_count,
            "warnings": warnings_count,
            "summary": f"Esteira REA concluída com {len(steps)} etapas analisadas. {critical_risks_count} alertas críticos e {warnings_count} avisos identificados.",
        },
        "pipeline_steps": steps,
        "prompt": prompt_text,
        "generated_prompt": prompt_text,
        "triage": triage_raw,
        "framework": fw_data,
        "gemini_dispatched": dispatch_result.get("success", False),
        "conversation_id": dispatch_result.get("conversation_id"),
        "dispatch_details": dispatch_result,
    }
