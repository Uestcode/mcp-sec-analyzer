"""Android APK and XAPK reverse engineering triage module."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import re
import struct
from typing import Any
import zipfile

from .strings_analyzer import extract_raw_strings


# High-risk & sensitive Android permissions
DANGEROUS_PERMISSIONS = {
    # Privacy / Surveillance
    "android.permission.RECORD_AUDIO": {"risk": "HIGH", "category": "Audio / Microfone", "desc": "Gravação de áudio sem consentimento direto"},
    "android.permission.CAMERA": {"risk": "HIGH", "category": "Câmera / Vídeo", "desc": "Acesso a captura de fotos e vídeos"},
    "android.permission.ACCESS_FINE_LOCATION": {"risk": "HIGH", "category": "Geolocalização GPS", "desc": "Acesso a localização física exata"},
    "android.permission.ACCESS_COARSE_LOCATION": {"risk": "MEDIUM", "category": "Geolocalização Aproximada", "desc": "Acesso a localização por rede/Wi-Fi"},
    "android.permission.ACCESS_BACKGROUND_LOCATION": {"risk": "CRITICAL", "category": "Geolocalização Contínua", "desc": "Rastreamento contínuo em segundo plano"},

    # SMS & Chamadas (Fraud / Spyware Risk)
    "android.permission.SEND_SMS": {"risk": "CRITICAL", "category": "Telefonia / SMS", "desc": "Envio autônomo de SMS (risco de fraude tarifária)"},
    "android.permission.READ_SMS": {"risk": "CRITICAL", "category": "Telefonia / SMS", "desc": "Leitura de mensagens SMS (risco de interceptação 2FA)"},
    "android.permission.RECEIVE_SMS": {"risk": "CRITICAL", "category": "Telefonia / SMS", "desc": "Interceptação de recebimento de SMS e códigos OTP"},
    "android.permission.READ_CALL_LOG": {"risk": "HIGH", "category": "Histórico de Chamadas", "desc": "Leitura de contatos discados e recebidos"},
    "android.permission.CALL_PHONE": {"risk": "HIGH", "category": "Discagem Direta", "desc": "Realização de chamadas sem interface do discador"},

    # Contatos & Contas
    "android.permission.READ_CONTACTS": {"risk": "HIGH", "category": "Contatos da Agenda", "desc": "Exportação da lista completa de contatos"},
    "android.permission.WRITE_CONTACTS": {"risk": "HIGH", "category": "Contatos da Agenda", "desc": "Modificação ou exclusão de contatos"},
    "android.permission.GET_ACCOUNTS": {"risk": "MEDIUM", "category": "Contas do Aparelho", "desc": "Acesso a lista de contas autenticadas no dispositivo"},

    # Persistência & Evasão de Segurança
    "android.permission.SYSTEM_ALERT_WINDOW": {"risk": "CRITICAL", "category": "Sobreposição de Tela (Overlay)", "desc": "Ataques de sobreposição de tela / Clickjacking de credenciais"},
    "android.permission.BIND_ACCESSIBILITY_SERVICE": {"risk": "CRITICAL", "category": "Acessibilidade (Keylogging)", "desc": "Captura de teclas, leitura de telas e automação abusiva"},
    "android.permission.REQUEST_INSTALL_PACKAGES": {"risk": "CRITICAL", "category": "Instalação de APKs Silenciosa", "desc": "Capacidade de dropar e instalar outros APKs sem aviso"},
    "android.permission.BIND_DEVICE_ADMIN": {"risk": "CRITICAL", "category": "Administrador do Dispositivo", "desc": "Dificulta desinstalação e controla bloqueio do aparelho"},
    "android.permission.RECEIVE_BOOT_COMPLETED": {"risk": "MEDIUM", "category": "Persistência no Boot", "desc": "Inicialização automática quando o dispositivo liga"},
    "android.permission.QUERY_ALL_PACKAGES": {"risk": "MEDIUM", "category": "Inventário de Apps", "desc": "Enumeração de todos os aplicativos instalados (anti-análise/targeting)"},

    # Armazenamento
    "android.permission.READ_EXTERNAL_STORAGE": {"risk": "MEDIUM", "category": "Armazenamento", "desc": "Leitura de fotos, documentos e mídias no SD card"},
    "android.permission.WRITE_EXTERNAL_STORAGE": {"risk": "MEDIUM", "category": "Armazenamento", "desc": "Gravação ou alteração de arquivos no armazenamento compartilhado"},
    "android.permission.MANAGE_EXTERNAL_STORAGE": {"risk": "HIGH", "category": "Acesso Total ao Disco", "desc": "Acesso irrestrito a todos os arquivos de dados do dispositivo"},
}

# Known Android Protections, Packers & Obfuscators signatures
KNOWN_PACKERS = {
    "SecShell / Bangcle": ["libSecShell.so", "libsecexe.so", "libsecmain.so", "com.secshell"],
    "Tencent Legu": ["libtxloader.so", "libshell.so", "com.tencent.StubShell", "libtup.so"],
    "Qihoo 360 / Jiagu": ["libprotectClass.so", "libjiagu.so", "libjiagu_art.so", "libjiagu_x86.so"],
    "Ijiami (爱加密)": ["libijm_rom.so", "libexec.so", "libexecmain.so"],
    "DexGuard / ProGuard": ["DexGuard", "proguard", "com.guardsquare"],
    "Alibaba / AliPay Protect": ["libmobisec.so", "libfakejni.so", "aliprotect"],
    "Baidu Protect": ["libbaiduprotect.so", "baiduprotect"],
    "Medusa / nProtect": ["libnpca.so", "libnprotect.so"],
}


def parse_axml_strings(data: bytes) -> list[str]:
    """Extract string pool from Android Binary XML (AXML) format."""
    strings: list[str] = []
    if len(data) < 8:
        return strings

    try:
        magic, _ = struct.unpack("<II", data[:8])
        # RES_XML_TYPE = 0x00080003
        if magic != 0x00080003:
            # Fallback to general printable string extraction
            return extract_raw_strings(data, min_length=3)

        offset = 8
        while offset + 8 <= len(data):
            chunk_type, chunk_size = struct.unpack("<II", data[offset:offset + 8])
            if chunk_size < 8 or offset + chunk_size > len(data):
                break

            # RES_STRING_POOL_TYPE = 0x001C0001
            if chunk_type == 0x001C0001:
                string_count, style_count, flags, strings_start, _ = struct.unpack(
                    "<IIIII", data[offset + 8:offset + 28]
                )
                is_utf8 = bool(flags & 0x00000100)
                offsets_start = offset + 28
                pool_data_start = offset + strings_start

                if offsets_start + (string_count * 4) > len(data):
                    break

                for i in range(min(string_count, 15000)):
                    off = struct.unpack(
                        "<I", data[offsets_start + i * 4:offsets_start + (i + 1) * 4]
                    )[0]
                    str_off = pool_data_start + off
                    if str_off >= len(data):
                        continue

                    if is_utf8:
                        # UTF-8 string: char length + byte length then data
                        if str_off >= len(data):
                            continue
                        l1 = data[str_off]
                        str_off += 2 if (l1 & 0x80) else 1

                        if str_off >= len(data):
                            continue
                        bl = data[str_off]
                        if bl & 0x80:
                            if str_off + 1 < len(data):
                                bl = ((bl & 0x7F) << 8) | data[str_off + 1]
                                str_off += 2
                            else:
                                continue
                        else:
                            str_off += 1

                        if str_off + bl <= len(data):
                            s = data[str_off:str_off + bl].decode("utf-8", errors="ignore")
                            if s:
                                strings.append(s)
                    else:
                        # UTF-16LE string
                        if str_off + 2 <= len(data):
                            l1 = struct.unpack("<H", data[str_off:str_off + 2])[0]
                            str_off += 2
                            if l1 & 0x8000:
                                str_off += 2
                            byte_len = l1 * 2
                            if str_off + byte_len <= len(data):
                                s = data[str_off:str_off + byte_len].decode("utf-16le", errors="ignore")
                                if s:
                                    strings.append(s)
                break
            offset += chunk_size
    except Exception:
        # Fallback regex extraction if parsing is interrupted
        strings = extract_raw_strings(data, min_length=3)

    return strings


def extract_manifest_insights(strings: list[str]) -> dict[str, Any]:
    """Infer package name, permissions, and security flags from manifest strings."""
    permissions: list[dict[str, Any]] = []
    seen_perms: set[str] = set()
    components: dict[str, list[str]] = {
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
    }
    security_flags: dict[str, Any] = {
        "debuggable": False,
        "allowBackup": True,  # default in many standard manifests unless false
        "usesCleartextTraffic": False,
        "networkSecurityConfig": False,
        "testOnly": False,
    }

    package_name = "Unknown"
    target_sdk = None
    min_sdk = None

    for s in strings:
        s_clean = s.strip()
        # Detect Package Name
        if re.match(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]+)+$", s_clean):
            if any(term in s_clean for term in ["com.", "br.", "org.", "net.", "io.", "app."]):
                if package_name == "Unknown" and not s_clean.startswith("android.") and not s_clean.startswith("androidx."):
                    package_name = s_clean

        # Detect Permissions
        if "permission" in s_clean.lower() or s_clean.startswith("android.permission."):
            if s_clean not in seen_perms:
                seen_perms.add(s_clean)
                risk_info = DANGEROUS_PERMISSIONS.get(s_clean, {
                    "risk": "LOW" if not s_clean.startswith("android.permission.") else "STANDARD",
                    "category": "Geral / Específica",
                    "desc": "Permissão declarada do Android",
                })
                permissions.append({
                    "permission": s_clean,
                    "risk": risk_info["risk"],
                    "category": risk_info["category"],
                    "description": risk_info["desc"],
                })

        # Security Flags
        if s_clean.lower() == "debuggable" or "debuggable" in s_clean:
            security_flags["debuggable"] = True
        if "usescleartexttraffic" in s_clean.lower():
            security_flags["usesCleartextTraffic"] = True
        if "networksecurityconfig" in s_clean.lower():
            security_flags["networkSecurityConfig"] = True
        if "testonly" in s_clean.lower():
            security_flags["testOnly"] = True

        # Components classification
        if s_clean.endswith("Activity") or "activity" in s_clean.lower() and "." in s_clean:
            if s_clean not in components["activities"] and len(components["activities"]) < 30:
                components["activities"].append(s_clean)
        elif s_clean.endswith("Service") or "service" in s_clean.lower() and "." in s_clean:
            if s_clean not in components["services"] and len(components["services"]) < 30:
                components["services"].append(s_clean)
        elif s_clean.endswith("Receiver") or "receiver" in s_clean.lower() and "." in s_clean:
            if s_clean not in components["receivers"] and len(components["receivers"]) < 30:
                components["receivers"].append(s_clean)
        elif s_clean.endswith("Provider") or "provider" in s_clean.lower() and "." in s_clean:
            if s_clean not in components["providers"] and len(components["providers"]) < 20:
                components["providers"].append(s_clean)

    # Sort permissions by risk (CRITICAL first, then HIGH, etc.)
    priority = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "STANDARD": 3, "LOW": 4}
    permissions.sort(key=lambda x: priority.get(x["risk"], 5))

    return {
        "package_name": package_name,
        "permissions": permissions,
        "dangerous_count": sum(1 for p in permissions if p["risk"] in ("CRITICAL", "HIGH")),
        "security_flags": security_flags,
        "components_summary": {
            "total_activities": len(components["activities"]),
            "total_services": len(components["services"]),
            "total_receivers": len(components["receivers"]),
            "total_providers": len(components["providers"]),
            "samples": components,
        },
    }


def categorize_split_filename(filename: str) -> dict[str, Any]:
    """Classify the role of an inner or sibling file in a split APK / XAPK set."""
    fn_lower = filename.lower()

    # 1. Base APK
    if fn_lower == "base.apk" or fn_lower.endswith("/base.apk"):
        return {
            "type": "base",
            "role": "APK Base Principal",
            "description": "Contém o AndroidManifest.xml primário, atividades principais, permissões e DEX base.",
            "is_base": True,
        }

    # 2. Architecture / ABI Splits
    if "arm64_v8a" in fn_lower or "arm64-v8a" in fn_lower:
        return {
            "type": "abi",
            "role": "Split de Arquitetura (ARM64-v8a)",
            "description": "Contém as bibliotecas nativas de 64-bit compiladas em C/C++ (lib/arm64-v8a/*.so).",
            "is_base": False,
        }
    if "armeabi_v7a" in fn_lower or "armeabi-v7a" in fn_lower:
        return {
            "type": "abi",
            "role": "Split de Arquitetura (ARMv7-a)",
            "description": "Contém bibliotecas nativas de 32-bit para processadores ARM legados.",
            "is_base": False,
        }
    if "x86_64" in fn_lower:
        return {
            "type": "abi",
            "role": "Split de Arquitetura (x86_64)",
            "description": "Contém bibliotecas nativas de 64-bit para emuladores e dispositivos Intel/AMD.",
            "is_base": False,
        }
    if "x86" in fn_lower:
        return {
            "type": "abi",
            "role": "Split de Arquitetura (x86)",
            "description": "Contém bibliotecas nativas de 32-bit para emuladores x86.",
            "is_base": False,
        }

    # 3. Density Splits
    if any(d in fn_lower for d in ["xxxhdpi", "xxhdpi", "xhdpi", "hdpi", "mdpi", "ldpi"]):
        return {
            "type": "density",
            "role": "Split de Densidade de Tela",
            "description": "Contém assets visuais e gráficos otimizados para resoluções específicas de tela.",
            "is_base": False,
        }

    # 4. Locale / Language Splits
    if re.search(r"config\.[a-z]{2}(_[a-z]{2})?\.apk", fn_lower) or "config.en" in fn_lower or "config.pt" in fn_lower or "config.es" in fn_lower:
        return {
            "type": "locale",
            "role": "Split de Idioma / Localização",
            "description": "Contém recursos traduzidos e strings para idiomas específicos.",
            "is_base": False,
        }

    # 5. Dynamic Feature Splits
    if "split_" in fn_lower or "feature" in fn_lower:
        return {
            "type": "feature",
            "role": "Módulo Dinâmico (Dynamic Feature)",
            "description": "Módulo de código sob demanda com telas e lógicas adicionais.",
            "is_base": False,
        }

    # 6. Manifest / OBB / Icon
    if fn_lower.endswith("manifest.json"):
        return {
            "type": "manifest",
            "role": "Manifesto XAPK (manifest.json)",
            "description": "Metadados do instalador XAPK com mapeamento de splits e versão.",
            "is_base": False,
        }
    if fn_lower.endswith(".obb"):
        return {
            "type": "obb",
            "role": "Arquivo de Expansão OBB",
            "description": "Pacote de expansão de dados brutos e assets multimídia (Unity / Unreal).",
            "is_base": False,
        }
    if fn_lower.endswith(".png") or fn_lower.endswith(".webp") or "icon" in fn_lower:
        return {
            "type": "icon",
            "role": "Ícone do Aplicativo",
            "description": "Identidade visual exibida pelo launcher do Android.",
            "is_base": False,
        }

    return {
        "type": "other",
        "role": "Componente APK / Recurso",
        "description": "Componente auxiliar do conjunto dividido.",
        "is_base": False,
    }


def inspect_single_apk_stream(zf: zipfile.ZipFile, split_name: str, uncompressed_size: int = 0) -> dict[str, Any]:
    """Inspect internal contents of an individual APK stream (standalone or inner split)."""
    file_names = zf.namelist()
    cat = categorize_split_filename(split_name)

    manifest_analysis: dict[str, Any] = {}
    manifest_bytes = None
    if "AndroidManifest.xml" in file_names:
        manifest_bytes = zf.read("AndroidManifest.xml")
    elif any(fn.endswith("AndroidManifest.xml") for fn in file_names):
        for fn in file_names:
            if fn.endswith("AndroidManifest.xml"):
                manifest_bytes = zf.read(fn)
                break

    if manifest_bytes:
        m_strings = parse_axml_strings(manifest_bytes)
        manifest_analysis = extract_manifest_insights(m_strings)

    # DEX Files
    dex_names = [f for f in file_names if f.startswith("classes") and f.endswith(".dex")]
    if cat.get("type") in ("base", "other") and len(dex_names) > 0:
        cat["is_base"] = True
        cat["type"] = "base"
        cat["role"] = "APK Base Principal"
        cat["description"] = "Contém o AndroidManifest.xml primário, atividades principais, permissões e bytecode DEX."
    dex_files = []
    total_dex_size = 0
    for dex_name in dex_names:
        info = zf.getinfo(dex_name)
        total_dex_size += info.file_size
        dex_files.append({
            "name": f"{split_name}:{dex_name}",
            "raw_name": dex_name,
            "origin_split": split_name,
            "uncompressed_size_bytes": info.file_size,
            "human_size": f"{info.file_size / (1024 * 1024):.2f} MB" if info.file_size >= 1048576 else f"{info.file_size / 1024:.2f} KB",
        })

    # Native Libraries (lib/<abi>/*.so)
    native_libraries: dict[str, list[str]] = {}
    for fn in file_names:
        if fn.startswith("lib/") and fn.endswith(".so"):
            parts = fn.split("/")
            if len(parts) >= 3:
                abi = parts[1]
                so_name = parts[2]
                native_libraries.setdefault(abi, []).append(so_name)

    # Technology & Framework Detection
    frameworks = []
    all_files_str = " ".join(file_names)

    # Flutter
    if "libflutter.so" in all_files_str or "flutter_assets/" in all_files_str or "libapp.so" in all_files_str:
        frameworks.append({
            "name": "Flutter / Dart (Google)",
            "type": "Cross-Platform Framework",
            "details": f"Dart AOT / Flutter em {split_name} (libapp.so / libflutter.so)",
            "reverse_advice": "Descompilar código Dart AOT via Doldrums ou re-Ghidra Dart snapshots.",
        })

    # React Native
    if "libreactnativejni.so" in all_files_str or "assets/index.android.bundle" in all_files_str or "libhermes.so" in all_files_str:
        engine = "Hermes Bytecode" if "libhermes.so" in all_files_str else "JavaScript Core / Metro"
        frameworks.append({
            "name": f"React Native ({engine})",
            "type": "Cross-Platform Framework",
            "details": f"Bundle JavaScript / Hermes em {split_name}",
            "reverse_advice": "Extrair o bundle e utilizar 'hbctool' para descompilar bytecode Hermes ou desobfuscar JS.",
        })

    # Unity 3D
    if "libunity.so" in all_files_str or "libil2cpp.so" in all_files_str or "bin/Data/Managed/" in all_files_str:
        backend = "IL2CPP (Compilado Nativo C++)" if "libil2cpp.so" in all_files_str else "Mono Managed C#"
        frameworks.append({
            "name": f"Unity 3D Engine ({backend})",
            "type": "Game / 3D Framework",
            "details": f"Engine Unity em {split_name}",
            "reverse_advice": "Utilizar Il2CppDumper com global-metadata.dat para recuperar símbolos, structs e métodos.",
        })

    # Xamarin / .NET MAUI
    if "libmonosgen-2.0.so" in all_files_str or "libxamarin-app.so" in all_files_str or "assemblies/" in all_files_str:
        frameworks.append({
            "name": "Xamarin / .NET MAUI (Microsoft)",
            "type": "Managed .NET Framework",
            "details": f"Assemblies CIL em {split_name}",
            "reverse_advice": "Extrair DLLs de assemblies/ e inspecionar diretamente com ILSpy ou dnSpy.",
        })

    # Cordova / Capacitor
    if "assets/www/index.html" in all_files_str or "assets/public/index.html" in all_files_str:
        frameworks.append({
            "name": "Apache Cordova / Capacitor / WebView Hybrid",
            "type": "Hybrid Web Mobile",
            "details": f"HTML/CSS/JS em {split_name}",
            "reverse_advice": "Inspecione diretamente os arquivos web em assets/www/ com auditoria SAST de JavaScript.",
        })

    # Kotlin / Jetpack (AndroidX)
    if "DebugProbesKt.bin" in all_files_str or "META-INF/androidx." in all_files_str or "kotlin/" in all_files_str:
        frameworks.append({
            "name": "Kotlin / Android Jetpack (AndroidX)",
            "type": "Android Modern Runtime",
            "details": f"Bytecode Dalvik DEX compilado em Kotlin com bibliotecas Jetpack em {split_name}",
            "reverse_advice": "Descompile o(s) arquivo(s) classes.dex com JADX-GUI habilitando decompilação de metadados Kotlin (@Metadata).",
        })

    # Android NDK / C++ JNI Native Modules
    if native_libraries:
        total_so = sum(len(v) for v in native_libraries.values())
        abis_str = ", ".join(native_libraries.keys())
        sample_so = []
        for v in native_libraries.values():
            sample_so.extend(v[:6])
        frameworks.append({
            "name": f"Android NDK / C++ JNI ({total_so} bibliotecas .so)",
            "type": "Native C/C++ Engine",
            "details": f"Módulos ELF C/C++ em {split_name} [{abis_str}]: {', '.join(sample_so[:6])}",
            "reverse_advice": "Analise as bibliotecas .so com Ghidra/IDA ou radare2 focando em funções JNI_OnLoad e Java_<pacote>_*.",
        })

    # Packers & Protectors
    packers = []
    for packer_name, sigs in KNOWN_PACKERS.items():
        for sig in sigs:
            if sig in all_files_str:
                packers.append({
                    "packer": packer_name,
                    "matched_signature": sig,
                    "split_origin": split_name,
                    "desc": f"Proteção de APK detectada em {split_name}",
                })
                break

    # Sensitive Assets
    sensitive_assets = []
    sensitive_patterns = [
        r"\.pem$", r"\.key$", r"\.cer$", r"\.crt$", r"\.jks$", r"\.p12$", r"\.bks$",
        r"\.sqlite$", r"\.db$", r"\.sqlite3$",
        r"firebase.*\.json$", r"google-services.*\.json$",
        r"\.env$", r"\.properties$", r"\.conf$"
    ]
    for fn in file_names:
        for pat in sensitive_patterns:
            if re.search(pat, fn, re.IGNORECASE):
                sensitive_assets.append(f"{split_name}:{fn}")
                break

    # Signing / Certs
    signing_info = {"has_v1_signature": False, "certificates": []}
    for fn in file_names:
        if fn.startswith("META-INF/") and fn.endswith((".RSA", ".DSA", ".EC")):
            signing_info["has_v1_signature"] = True
            signing_info["certificates"].append(f"{split_name}:{fn}")

    return {
        "filename": split_name,
        "role_info": cat,
        "is_base": cat.get("is_base", False),
        "total_files": len(file_names),
        "uncompressed_size": uncompressed_size,
        "manifest_analysis": manifest_analysis,
        "dex_files": dex_files,
        "total_dex_size": total_dex_size,
        "native_libraries": native_libraries,
        "frameworks_detected": frameworks,
        "packers_detected": packers,
        "sensitive_assets": sensitive_assets,
        "signing_info": signing_info,
    }


def consolidate_split_apks(
    splits: list[dict[str, Any]],
    xapk_manifest: dict[str, Any] | None = None,
    bundle_name: str = "XAPK_Bundle",
) -> dict[str, Any]:
    """Unify and consolidate multiple split APK files into a single, comprehensive reverse engineering result."""
    if not splits:
        return {"error": "Nenhum arquivo APK fornecido para consolidação."}

    # 1. Identify Base APK
    base_split = None
    # Prefer explicit base flag
    for s in splits:
        if s.get("is_base") or s["filename"].lower() in ("base.apk", "base"):
            base_split = s
            break
    # Fallback to largest APK or the one with activities
    if not base_split:
        splits_sorted = sorted(
            splits,
            key=lambda x: (
                x.get("manifest_analysis", {}).get("components_summary", {}).get("total_activities", 0),
                x.get("total_dex_size", 0),
            ),
            reverse=True,
        )
        base_split = splits_sorted[0]
        base_split["is_base"] = True
        base_split["role_info"]["is_base"] = True
        base_split["role_info"]["role"] = "APK Base Principal"

    # 2. Consolidate Manifest & Package info
    merged_perms_dict: dict[str, dict[str, Any]] = {}
    merged_flags = {
        "debuggable": False,
        "usesCleartextTraffic": False,
        "allowBackup": True,
        "networkSecurityConfig": False,
        "testOnly": False,
    }
    merged_components = {"activities": [], "services": [], "receivers": [], "providers": []}

    package_name = (xapk_manifest or {}).get("package_name") or "Unknown"

    for s in splits:
        ma = s.get("manifest_analysis", {})
        if not ma:
            continue
        if package_name == "Unknown" and ma.get("package_name") and ma["package_name"] != "Unknown":
            package_name = ma["package_name"]

        # Merge permissions
        for p in ma.get("permissions", []):
            p_name = p["permission"]
            if p_name not in merged_perms_dict:
                merged_perms_dict[p_name] = p
            else:
                # Keep highest risk
                priority = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "STANDARD": 3, "LOW": 4}
                current_prio = priority.get(merged_perms_dict[p_name].get("risk", "STANDARD"), 5)
                new_prio = priority.get(p.get("risk", "STANDARD"), 5)
                if new_prio < current_prio:
                    merged_perms_dict[p_name] = p

        # Merge security flags (OR condition)
        sf = ma.get("security_flags", {})
        if sf.get("debuggable"):
            merged_flags["debuggable"] = True
        if sf.get("usesCleartextTraffic"):
            merged_flags["usesCleartextTraffic"] = True
        if sf.get("testOnly"):
            merged_flags["testOnly"] = True
        if not sf.get("allowBackup", True):
            merged_flags["allowBackup"] = False
        if sf.get("networkSecurityConfig"):
            merged_flags["networkSecurityConfig"] = True

        # Merge components
        cs = ma.get("components_summary", {}).get("samples", {})
        for cat_name in ["activities", "services", "receivers", "providers"]:
            for item in cs.get(cat_name, []):
                if item not in merged_components[cat_name]:
                    merged_components[cat_name].append(item)

    # Also incorporate declared permissions from manifest.json if present
    if xapk_manifest and "permissions" in xapk_manifest:
        for raw_p in xapk_manifest["permissions"]:
            if raw_p not in merged_perms_dict:
                risk_info = DANGEROUS_PERMISSIONS.get(raw_p, {
                    "risk": "STANDARD",
                    "category": "Manifest XAPK",
                    "desc": "Permissão declarada no manifest.json do XAPK",
                })
                merged_perms_dict[raw_p] = {
                    "permission": raw_p,
                    "risk": risk_info["risk"],
                    "category": risk_info["category"],
                    "description": risk_info["desc"],
                }

    priority = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "STANDARD": 3, "LOW": 4}
    merged_permissions = list(merged_perms_dict.values())
    merged_permissions.sort(key=lambda x: priority.get(x["risk"], 5))

    consolidated_manifest = {
        "package_name": package_name,
        "permissions": merged_permissions,
        "dangerous_count": sum(1 for p in merged_permissions if p["risk"] in ("CRITICAL", "HIGH")),
        "security_flags": merged_flags,
        "components_summary": {
            "total_activities": len(merged_components["activities"]),
            "total_services": len(merged_components["services"]),
            "total_receivers": len(merged_components["receivers"]),
            "total_providers": len(merged_components["providers"]),
            "samples": merged_components,
        },
    }

    # 3. Consolidate DEX Files
    all_dex = []
    total_dex_bytes = 0
    for s in splits:
        for dex in s.get("dex_files", []):
            all_dex.append(dex)
            total_dex_bytes += dex.get("uncompressed_size_bytes", 0)

    # 4. Consolidate Native Libraries
    consolidated_so: dict[str, list[str]] = {}
    for s in splits:
        for abi, so_list in s.get("native_libraries", {}).items():
            consolidated_so.setdefault(abi, [])
            for so in so_list:
                if so not in consolidated_so[abi]:
                    consolidated_so[abi].append(so)

    # 5. Consolidate Frameworks & Packers
    consolidated_frameworks: list[dict[str, str]] = []
    seen_fw = set()
    for s in splits:
        for fw in s.get("frameworks_detected", []):
            fw_name = fw.get("name")
            if fw_name and fw_name not in seen_fw:
                seen_fw.add(fw_name)
                consolidated_frameworks.append(fw)

    consolidated_packers: list[dict[str, str]] = []
    seen_packers = set()
    for s in splits:
        for p in s.get("packers_detected", []):
            p_name = p.get("packer")
            if p_name and p_name not in seen_packers:
                seen_packers.add(p_name)
                consolidated_packers.append(p)

    # 6. Consolidate Sensitive Assets
    consolidated_assets = []
    for s in splits:
        consolidated_assets.extend(s.get("sensitive_assets", []))

    # 7. Formulate Split Details
    splits_detail = []
    for s in splits:
        fn = s["filename"]
        r = s.get("role_info", {})
        splits_detail.append({
            "filename": fn,
            "role": r.get("role", "Split APK"),
            "description": r.get("description", ""),
            "type": r.get("type", "split"),
            "is_base": s.get("is_base", False),
            "dex_count": len(s.get("dex_files", [])),
            "native_abis": list(s.get("native_libraries", {}).keys()),
            "total_files": s.get("total_files", 0),
        })

    summary_text = (
        f"Pacote XAPK consolidado com {len(splits)} arquivos unidos: "
        f"{base_split['filename']} (Base) + {len(splits) - 1} splits adicionais. "
        f"Total de {len(all_dex)} arquivos DEX ({total_dex_bytes / (1024 * 1024):.2f} MB), "
        f"suporte a {len(consolidated_so)} arquiteturas ({', '.join(consolidated_so.keys()) or 'Nenhuma'}) "
        f"e {len(merged_permissions)} permissões unificadas."
    )

    return {
        "is_xapk": True,
        "is_split_bundle": True,
        "bundle_name": bundle_name,
        "total_splits_joined": len(splits),
        "base_split_name": base_split["filename"],
        "splits_detail": splits_detail,
        "manifest_analysis": consolidated_manifest,
        "dex_files": all_dex,
        "total_dex_count": len(all_dex),
        "total_dex_size_bytes": total_dex_bytes,
        "multidex": len(all_dex) > 1,
        "native_libraries": consolidated_so,
        "frameworks_detected": consolidated_frameworks,
        "packers_detected": consolidated_packers,
        "sensitive_assets": consolidated_assets,
        "xapk_manifest": xapk_manifest or {},
        "summary": summary_text,
    }


def analyze_split_apk_folder(folder_path: Path) -> dict[str, Any]:
    """Inspect and merge an extracted XAPK folder containing multiple split APKs (base.apk, config.*.apk, manifest.json)."""
    p = Path(folder_path).resolve()
    if not p.exists() or not p.is_dir():
        return {"error": f"Diretório não encontrado ou inválido: {folder_path}"}

    apk_files = sorted(p.glob("*.apk"))
    if not apk_files:
        return {"error": f"Nenhum arquivo .apk encontrado no diretório: {folder_path}"}

    xapk_manifest = None
    manifest_json_path = p / "manifest.json"
    if manifest_json_path.exists():
        try:
            xapk_manifest = json.loads(manifest_json_path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            pass

    splits_data: list[dict[str, Any]] = []
    for apk_file in apk_files:
        try:
            with zipfile.ZipFile(str(apk_file), "r") as zf:
                s_data = inspect_single_apk_stream(zf, apk_file.name, uncompressed_size=apk_file.stat().st_size)
                splits_data.append(s_data)
        except Exception as e:
            splits_data.append({
                "filename": apk_file.name,
                "role_info": categorize_split_filename(apk_file.name),
                "is_base": False,
                "error": str(e),
                "dex_files": [],
                "native_libraries": {},
            })

    result = consolidate_split_apks(splits_data, xapk_manifest=xapk_manifest, bundle_name=p.name)
    result["folder_path"] = str(p)
    return result


def analyze_apk_archive(file_path: Path) -> dict[str, Any]:
    """Inspect internal contents of an APK, XAPK file, or a folder with split APKs."""
    path = Path(file_path).resolve()
    if not path.exists():
        return {"error": f"Arquivo ou pasta não encontrado: {file_path}"}

    # If target is a directory containing split APKs
    if path.is_dir():
        return analyze_split_apk_folder(path)

    if not zipfile.is_zipfile(str(path)):
        return {"error": "Arquivo não é um pacote ZIP / APK válido"}

    is_xapk = path.suffix.lower() == ".xapk"

    try:
        with zipfile.ZipFile(str(path), "r") as zf:
            file_names = zf.namelist()
            inner_apks = [fn for fn in file_names if fn.endswith(".apk")]

            # If it contains inner APKs, it is an XAPK or APK bundle!
            if len(inner_apks) > 0:
                splits_data: list[dict[str, Any]] = []
                xapk_manifest = None
                if "manifest.json" in file_names:
                    try:
                        raw_json = zf.read("manifest.json").decode("utf-8", errors="ignore")
                        xapk_manifest = json.loads(raw_json)
                    except Exception:
                        pass

                for inner_name in inner_apks:
                    try:
                        apk_bytes = zf.read(inner_name)
                        with zipfile.ZipFile(io.BytesIO(apk_bytes), "r") as inner_zf:
                            s_data = inspect_single_apk_stream(inner_zf, os.path.basename(inner_name), uncompressed_size=len(apk_bytes))
                            splits_data.append(s_data)
                    except Exception as e:
                        splits_data.append({
                            "filename": inner_name,
                            "role_info": categorize_split_filename(inner_name),
                            "is_base": False,
                            "error": str(e),
                            "dex_files": [],
                            "native_libraries": {},
                        })

                return consolidate_split_apks(splits_data, xapk_manifest=xapk_manifest, bundle_name=path.name)

            # Standalone single APK
            single_data = inspect_single_apk_stream(zf, path.name, uncompressed_size=path.stat().st_size)
            return {
                "is_xapk": False,
                "is_split_bundle": False,
                "total_files_in_archive": len(file_names),
                "manifest_analysis": single_data.get("manifest_analysis", {}),
                "dex_files": single_data.get("dex_files", []),
                "total_dex_count": len(single_data.get("dex_files", [])),
                "total_dex_size_bytes": single_data.get("total_dex_size", 0),
                "multidex": len(single_data.get("dex_files", [])) > 1,
                "native_libraries": single_data.get("native_libraries", {}),
                "frameworks_detected": single_data.get("frameworks_detected", []),
                "packers_detected": single_data.get("packers_detected", []),
                "sensitive_assets": single_data.get("sensitive_assets", []),
                "signing_info": single_data.get("signing_info", {}),
            }

    except Exception as e:
        return {"error": f"Erro na análise do arquivo APK / XAPK: {str(e)}"}

