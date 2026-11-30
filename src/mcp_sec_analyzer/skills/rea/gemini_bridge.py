"""Gemini & VS Code session bridge for autonomous reverse engineering assistance."""

from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
from typing import Any
import uuid

from ...core.memory import unified_memory


def find_active_gemini_conversation() -> str | None:
    """Find the most recently active Antigravity/Gemini conversation ID."""
    base_brain = Path("/home/ruan-oliveira/.gemini/antigravity/brain")
    if not base_brain.exists():
        # Fallback to checking ~/.gemini/antigravity
        return None

    try:
        candidates = []
        for entry in base_brain.iterdir():
            if entry.is_dir() and len(entry.name) >= 32 and "-" in entry.name:
                mtime = entry.stat().st_mtime
                candidates.append((mtime, entry.name))

        if candidates:
            candidates.sort(key=lambda x: x[0], reverse=True)
            return candidates[0][1]
    except Exception:
        pass

    return None


def format_rea_gemini_prompt(
    file_name: str,
    file_path: str,
    file_size_human: str,
    file_format: str,
    hashes: dict[str, str],
    entropy: float,
    entropy_assessment: str,
    framework_info: dict[str, Any] | None = None,
    deep_analysis: dict[str, Any] | None = None,
) -> str:
    """Generate a structured, technical prompt for the VS Code Gemini Assistant."""
    lines = [
        f"🔬 **[REA Studio] Nova Amostra Submetida para Engenharia Reversa Automatizada**",
        "",
        f"Olá Gemini! Uma nova amostra binária foi carregada através do SOC Dashboard e necessita de investigação técnica:",
        "",
        f"### 📦 Metadados do Arquivo:",
        f"- **Nome do Arquivo:** `{file_name}`",
        f"- **Caminho Completo no Disco:** `{file_path}`",
        f"- **Formato Identificado:** `{file_format}`",
        f"- **Tamanho:** `{file_size_human}`",
        f"- **Entropia de Shannon:** `{entropy:.4f}` ({entropy_assessment})",
        f"- **Hashes Criptográficos:**",
        f"  - **SHA-256:** `{hashes.get('sha256', 'N/A')}`",
        f"  - **MD5:** `{hashes.get('md5', 'N/A')}`",
        "",
    ]

    # Framework detection highlights
    if framework_info and framework_info.get("findings"):
        lines.append("### 🧩 Frameworks & Tecnologias Detectadas:")
        for f in framework_info["findings"]:
            lines.append(f"- **{f.get('framework', 'Desconhecido')}** ({f.get('confidence', 'Média')} Confiança): {f.get('details', '')}")
        if framework_info.get("recommended_workflow"):
            lines.append("- **Recomendação de Fluxo:**")
            for rw in framework_info["recommended_workflow"]:
                lines.append(f"  - {rw}")
        lines.append("")

    # Deep Analysis Highlights (APK/XAPK or PE or ELF)
    if deep_analysis:
        if "manifest_analysis" in deep_analysis:
            ma = deep_analysis["manifest_analysis"]
            pkg = ma.get("package_name", "Desconhecido")
            perms = ma.get("permissions", [])
            dang = ma.get("dangerous_count", 0)
            sec_flags = ma.get("security_flags", {})

            lines.append("### 📱 Análise Mobile Android (APK / XAPK):")
            if deep_analysis.get("is_split_bundle"):
                lines.append(f"- **📦 Pacote XAPK Consolidado:** `{deep_analysis.get('total_splits_joined', 1)}` arquivos unidos (Base: `{deep_analysis.get('base_split_name')}`).")
                for sp in deep_analysis.get("splits_detail", [])[:6]:
                    lines.append(f"  - 📄 `{sp.get('filename')}` -> **{sp.get('role')}**: {sp.get('description')}")
            lines.append(f"- **Package Name:** `{pkg}`")
            lines.append(f"- **DEX Bytecode:** {deep_analysis.get('total_dex_count', 1)} arquivo(s) DEX ({deep_analysis.get('total_dex_size_bytes', 0) / (1024*1024):.2f} MB)")
            lines.append(f"- **Permissões Críticas/Perigosas:** `{dang}` detectadas de um total de `{len(perms)}`")
            for p in perms[:8]:
                if p.get("risk") in ("CRITICAL", "HIGH"):
                    lines.append(f"  - ⚠️ `[{p.get('risk')}]` `{p.get('permission')}`: {p.get('description', '')}")

            flags_warn = []
            if sec_flags.get("debuggable"):
                flags_warn.append("`android:debuggable=true` (Risco Crítico de Depuração)")
            if sec_flags.get("usesCleartextTraffic"):
                flags_warn.append("`usesCleartextTraffic=true` (Tráfego HTTP sem criptografia)")
            if sec_flags.get("allowBackup"):
                flags_warn.append("`allowBackup=true` (Backup ADB habilitado)")
            if flags_warn:
                lines.append(f"- **Flags de Risco no Manifest:** {', '.join(flags_warn)}")

            if deep_analysis.get("native_libraries"):
                abis = list(deep_analysis["native_libraries"].keys())
                lines.append(f"- **Arquiteturas Nativas (.so):** `{', '.join(abis)}`")

            if deep_analysis.get("frameworks_detected"):
                for fw in deep_analysis["frameworks_detected"]:
                    lines.append(f"- **Stack Mobile:** **{fw.get('name')}** - {fw.get('reverse_advice')}")

            if deep_analysis.get("sensitive_assets"):
                lines.append(f"- **Assets Sensíveis Embutidos:** {len(deep_analysis['sensitive_assets'])} arquivos encontrados (`{', '.join(deep_analysis['sensitive_assets'][:5])}`...)")
            lines.append("")

        elif "pe_analysis" in deep_analysis:
            pe = deep_analysis["pe_analysis"]
            mit = pe.get("security_mitigations", {})
            lines.append("### 🪟 Análise de Executável Windows (PE):")
            lines.append(f"- **Arquitetura:** `{pe.get('architecture')}` | **Entry Point:** `{pe.get('entry_point')}`")
            lines.append(f"- **Mitigações de Exploit:** ASLR={mit.get('aslr')}, DEP/NX={mit.get('dep_nx')}, CFG={mit.get('cfg')}, Assinado={mit.get('authenticode_signed')}")
            if pe.get("suspicious_sections"):
                lines.append(f"- **Seções Suspeitas com Anomalias:** {len(pe['suspicious_sections'])} seções detectadas:")
                for ss in pe["suspicious_sections"][:4]:
                    lines.append(f"  - Seção `{ss.get('section')}` (Entropia: {ss.get('entropy')}): {'; '.join(ss.get('anomalies', []))}")

            flagged = pe.get("imports_summary", {}).get("flagged_security_apis", {})
            if flagged:
                lines.append(f"- **APIs de Risco Importadas:**")
                for cat, apis in flagged.items():
                    lines.append(f"  - **{cat}:** `{', '.join(apis[:5])}`")
            lines.append("")

        elif "elf_analysis" in deep_analysis:
            elf = deep_analysis["elf_analysis"]
            mit = elf.get("security_mitigations", {})
            lines.append("### 🐧 Análise de Binário Linux (ELF):")
            lines.append(f"- **Arquitetura:** `{elf.get('architecture')}` | **Entry Point:** `{elf.get('entry_point')}`")
            lines.append(f"- **Mitigações de Memória:** NX={mit.get('nx')}, PIE={mit.get('pie')}, RELRO={mit.get('relro')}")
            lines.append(f"- **Bibliotecas Dinâmicas:** `{', '.join(elf.get('shared_libraries', [])[:6])}`")
            lines.append("")

    lines.extend([
        "---",
        "### 🎯 Objetivos de Orientação para o Assistente Gemini:",
        f"1. **Carregar o arquivo:** Utilize `open_binary(file_path=\"{file_path}\")` ou `detect_framework` no terminal/MCP.",
        "2. **Inspeção de Código e Procedimentos:** Se for binário compilado nativo, examine procedimentos principais com `read_function_instructions` ou `procedure_pseudo_code`.",
        "3. **Mapeamento de Ameaças:** Avalie se há indícios de malware, spyware, packers comerciais, persistência maliciosa ou vulnerabilidades de segurança.",
        "4. **Recomendações Práticas:** Apresente ao analista um plano claro dos próximos passos de descompilação ou engenharia reversa especializada.",
        "",
        "*Aguardando seu parecer técnico detalhado sobre esta amostra.*",
    ])

    return "\n".join(lines)


def dispatch_to_gemini_session(
    prompt_text: str,
    conversation_id: str | None = None,
    title: str = "Nova Amostra REA",
) -> dict[str, Any]:
    """Dispatch the prompt to the active Gemini/Antigravity conversation via the system message queue."""
    conv_id = conversation_id or find_active_gemini_conversation()
    msg_id = str(uuid.uuid4())
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()

    # Always persist locally in workspace memory
    workspace_prompt_file = Path("/home/ruan-oliveira/Documentos/Segurança/MCP/mcp-sec-analyzer/.mcp_memory/active_rea_prompt.md")
    workspace_prompt_file.parent.mkdir(parents=True, exist_ok=True)
    workspace_prompt_file.write_text(prompt_text, encoding="utf-8")

    result = {
        "success": False,
        "conversation_id": conv_id,
        "message_id": msg_id,
        "timestamp": timestamp,
        "local_file": str(workspace_prompt_file),
    }

    if not conv_id:
        result["error"] = "Nenhuma conversa ativa do Gemini/Antigravity foi localizada em ~/.gemini/antigravity/brain."
        return result

    messages_dir = Path("/home/ruan-oliveira/.gemini/antigravity/brain") / conv_id / ".system_generated" / "messages"
    if not messages_dir.exists():
        try:
            messages_dir.mkdir(parents=True, exist_ok=True)
        except Exception as e:
            result["error"] = f"Não foi possível acessar a fila de mensagens: {str(e)}"
            return result

    # Build Antigravity compliant message structure
    message_payload = {
        "id": msg_id,
        "recipient": conv_id,
        "sender": "mcp-sec-analyzer/rea-studio",
        "priority": "MESSAGE_PRIORITY_HIGH",
        "timestamp": timestamp,
        "renderDetails": {
            "messageTitle": f"🔬 REA Studio: {title}"
        },
        "content": prompt_text,
    }

    try:
        msg_file = messages_dir / f"{msg_id}.json"
        msg_file.write_text(json.dumps(message_payload, ensure_ascii=False, indent=2), encoding="utf-8")
        result["success"] = True
        result["message_file"] = str(msg_file)

        # Audit event in universal persistent memory
        unified_memory.record_event(
            skill="rea",
            tool_name="gemini_bridge_dispatch",
            parameters={"conversation_id": conv_id, "title": title},
            status="SUCCESS",
            summary=f"Prompt de engenharia reversa disparado para sessão Gemini ({conv_id[:8]}...)",
            details={"message_id": msg_id, "title": title},
        )
    except Exception as e:
        result["error"] = f"Falha ao gravar mensagem na sessão do Gemini: {str(e)}"

    return result

