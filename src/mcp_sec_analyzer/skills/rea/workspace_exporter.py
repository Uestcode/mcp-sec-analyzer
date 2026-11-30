"""Workspace Reconstructor & Binary Copy Exporter for Reverse Engineering (REA).

Creates a complete, organized folder inside ~/Documentos/<Tool_Or_App_Name>/ containing:
1. COMO_FUNCIONA_E_ARQUITETURA.md: Deep explanation of how the binary/app works, its internal architecture,
   classes, JNI bridge, native libraries, permissions, and execution flow.
2. 1_COPIA_PRONTA/: Ready-to-use copy of the original binary, plus a merged standalone Universal APK
   when the input is a multi-file XAPK split bundle.
3. 2_CODIGO_FONTE_RECONSTRUIDO/: Reconstructed source code files (.kt/.java classes from DEX, C++ JNI stubs
   and Capstone ARM64/x86 disassembly from .so/PE/ELF, reconstructed AndroidManifest.xml, build.gradle.kts, CMakeLists.txt).
4. 3_BIBLIOTECAS_E_RECURSOS_EXTRAIDOS/: Extracted DEX bytecode, native .so libraries, JSON presets, and configs.
"""

from __future__ import annotations

import datetime
import io
import json
import os
import re
import shutil
import struct
import subprocess
import zipfile
from pathlib import Path
from typing import Any

try:
    from elftools.elf.elffile import ELFFile
    HAS_ELFTOOLS = True
except ImportError:
    HAS_ELFTOOLS = False

try:
    import capstone
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False


# Knowledge Base of Native Libraries (.so / .dll) to explain how the app works
NATIVE_LIB_KNOWLEDGE_BASE: dict[str, str] = {
    "libmidisynthapp.so": "Núcleo nativo JNI principal do aplicativo: gerencia o sintetizador MIDI em tempo real, canais de áudio, presets SoundFont (.sf2), equalizador (Bass/Mid/Treble), Reverb, Sustain e Pads contínuos.",
    "libfluidsynth.so": "Motor de síntese de áudio FluidSynth C/C++: renderiza amostras SoundFont (.sf2/.sf3) em tempo real a partir de eventos MIDI (noteOn, noteOff, controlChange).",
    "liboboe.so": "Motor de áudio C++ de baixíssima latência do Google (Oboe): comunica-se diretamente com o hardware de som Android via AAudio / OpenSL ES.",
    "libinstpatch-1.0.so": "Biblioteca libInstPatch: realiza o parsing e carregamento estrutural de bancos de instrumentos SoundFont (.sf2) em memória.",
    "libsndfile.so": "Biblioteca C de leitura e escrita de frames de áudio digital (WAV, AIFF, FLAC, Ogg).",
    "libflac.so": "Codec nativo de compressão e descompressão de áudio sem perdas (Free Lossless Audio Codec).",
    "libogg.so": "Demultiplexador de containers de bitstream multimídia Ogg.",
    "libvorbis.so": "Codec de síntese e decodificação de áudio comprimido Ogg Vorbis.",
    "libvorbisenc.so": "Codificador de fluxos de áudio Ogg Vorbis.",
    "libvorbisfile.so": " Camada de transporte e busca rápida em arquivos de áudio Ogg Vorbis.",
    "libopus.so": "Codec de áudio interativo de ultra-baixa latência (Opus).",
    "libglib-2.0.so": "Runtime base GNOME GLib em C (estruturas de dados, loops de eventos e utilitários de memória usados pelo FluidSynth).",
    "libgobject-2.0.so": "Sistema de tipos dinâmicos e objetos em C da plataforma GLib.",
    "libgthread-2.0.so": "Abstração de multithreading e sincronização POSIX para o motor de síntese.",
    "libgmodule-2.0.so": "Carregador dinâmico de plugins e módulos em tempo de execução (GLib).",
    "libgio-2.0.so": "Camada de Entrada/Saída virtual (VFS), streams de arquivos e rede da GLib.",
    "libpcre.so": "Motor de expressões regulares compatível com Perl (PCRE) em C.",
    "libdatastore_shared_counter.so": "Módulo nativo do Android Jetpack DataStore para sincronização atômica multi-processo de preferências.",
    "libc++_shared.so": "Biblioteca padrão C++ (LLVM libc++) compartilhada entre os módulos NDK.",
    "libflutter.so": "Motor gráfico e runtime da engine Flutter (Skia/Impeller + Dart VM).",
    "libapp.so": "Payload AOT (Ahead-of-Time) contendo a lógica compilada em Dart do aplicativo Flutter.",
    "libunity.so": "Núcleo do motor gráfico 3D Unity.",
    "libil2cpp.so": "Código C# da aplicação convertido e compilado nativamente em C++ via IL2CPP.",
    "libhermes.so": "Máquina virtual JavaScript Hermes otimizada para React Native.",
    "libreactnativejni.so": "Ponte JNI entre o código Java/Kotlin e o runtime JavaScript do React Native.",
}


def get_documents_directory() -> Path:
    """Locate the user's Documentos (or Documents) directory reliably."""
    home = Path.home()
    for candidate in ("Documentos", "Documents"):
        p = home / candidate
        if p.exists() and p.is_dir():
            return p
    # Create Documentos if neither exists
    target = home / "Documentos"
    target.mkdir(parents=True, exist_ok=True)
    return target


def _format_jvm_type(desc: str) -> str:
    """Convert JVM type descriptor (e.g. Lcom/example/Foo;, I, Z, [B) into readable Kotlin/Java type."""
    if not desc:
        return "Unit"
    arr_depth = 0
    while desc.startswith("["):
        arr_depth += 1
        desc = desc[1:]

    primitives = {
        "V": "Unit",
        "Z": "Boolean",
        "B": "Byte",
        "S": "Short",
        "C": "Char",
        "I": "Int",
        "J": "Long",
        "F": "Float",
        "D": "Double",
    }
    if desc in primitives:
        base = primitives[desc]
    elif desc.startswith("L") and desc.endswith(";"):
        base = desc[1:-1].replace("/", ".")
        if base.startswith("java.lang."):
            base = base.split(".")[-1]
    else:
        base = desc

    for _ in range(arr_depth):
        base = f"Array<{base}>"
    return base


def parse_dex_classes_and_methods(dex_bytes: bytes, package_prefix: str = "") -> dict[str, dict[str, Any]]:
    """Fast pure-Python parser for Dalvik DEX files to extract app classes, fields, and method signatures."""
    if len(dex_bytes) < 112 or not dex_bytes.startswith(b"dex\n"):
        return {}

    try:
        (
            magic, checksum, sig, file_size, header_size, endian,
            link_sz, link_off, map_off,
            str_sz, str_off,
            type_sz, type_off,
            proto_sz, proto_off,
            field_sz, field_off,
            meth_sz, meth_off,
            cls_sz, cls_off,
        ) = struct.unpack("<8sI20sIIIIIIIIIIIIIIIIII", dex_bytes[:104])
    except Exception:
        return {}

    def read_uleb128(pos: int) -> tuple[int, int]:
        res, shift = 0, 0
        while pos < len(dex_bytes):
            byte = dex_bytes[pos]
            pos += 1
            res |= (byte & 0x7F) << shift
            if (byte & 0x80) == 0:
                break
            shift += 7
        return res, pos

    str_cache: dict[int, str] = {}

    def get_str(idx: int) -> str:
        if idx in str_cache:
            return str_cache[idx]
        if idx < 0 or idx >= str_sz:
            return ""
        off = struct.unpack_from("<I", dex_bytes, str_off + idx * 4)[0]
        _, pos = read_uleb128(off)
        end = dex_bytes.find(b"\x00", pos)
        val = dex_bytes[pos:end].decode("utf-8", errors="replace") if end != -1 else ""
        str_cache[idx] = val
        return val

    def get_type(idx: int) -> str:
        if idx < 0 or idx >= type_sz:
            return ""
        s_idx = struct.unpack_from("<I", dex_bytes, type_off + idx * 4)[0]
        return get_str(s_idx)

    def get_proto(idx: int) -> tuple[str, list[str]]:
        if idx < 0 or idx >= proto_sz:
            return ("Unit", [])
        shorty_idx, ret_type_idx, params_off = struct.unpack_from("<III", dex_bytes, proto_off + idx * 12)
        ret_type = _format_jvm_type(get_type(ret_type_idx))
        params: list[str] = []
        if params_off > 0 and params_off + 4 <= len(dex_bytes):
            count = struct.unpack_from("<I", dex_bytes, params_off)[0]
            for i in range(min(count, 32)):
                t_idx = struct.unpack_from("<H", dex_bytes, params_off + 4 + i * 2)[0]
                params.append(_format_jvm_type(get_type(t_idx)))
        return ret_type, params

    jvm_prefix = "L" + package_prefix.replace(".", "/") if package_prefix and package_prefix != "Unknown" else ""

    classes_map: dict[str, dict[str, Any]] = {}

    # Scan class_defs to find target package classes
    for i in range(cls_sz):
        c_idx, access_flags, super_idx, interfaces_off, src_file_idx, annot_off, class_data_off, static_vals_off = (
            struct.unpack_from("<IIIIIIII", dex_bytes, cls_off + i * 32)
        )
        cname_raw = get_type(c_idx)
        if not cname_raw.startswith("L"):
            continue
        if jvm_prefix and not cname_raw.startswith(jvm_prefix):
            continue
        # Exclude standard libraries if package_prefix was unknown
        if not jvm_prefix and any(
            cname_raw.startswith(p)
            for p in ("Landroid/", "Landroidx/", "Lkotlin/", "Lkotlinx/", "Lcom/google/", "Ljava/", "Ljavax/", "Lorg/")
        ):
            continue

        clean_class = cname_raw[1:-1].replace("/", ".")
        super_raw = get_type(super_idx) if super_idx != 0xFFFFFFFF else "Ljava/lang/Object;"
        src_file = get_str(src_file_idx) if src_file_idx != 0xFFFFFFFF else f"{clean_class.split('.')[-1]}.kt"

        classes_map[clean_class] = {
            "class_name": clean_class,
            "simple_name": clean_class.split(".")[-1],
            "jvm_descriptor": cname_raw,
            "superclass": _format_jvm_type(super_raw),
            "source_file": src_file,
            "fields": [],
            "methods": [],
        }

    # Collect fields belonging to matched classes
    for i in range(field_sz):
        c_idx, t_idx, n_idx = struct.unpack_from("<HHI", dex_bytes, field_off + i * 8)
        cname_raw = get_type(c_idx)
        if not cname_raw.startswith("L"):
            continue
        clean_class = cname_raw[1:-1].replace("/", ".")
        if clean_class in classes_map:
            fname = get_str(n_idx)
            ftype = _format_jvm_type(get_type(t_idx))
            classes_map[clean_class]["fields"].append({"name": fname, "type": ftype})

    # Collect methods belonging to matched classes
    for i in range(meth_sz):
        c_idx, p_idx, n_idx = struct.unpack_from("<HHI", dex_bytes, meth_off + i * 8)
        cname_raw = get_type(c_idx)
        if not cname_raw.startswith("L"):
            continue
        clean_class = cname_raw[1:-1].replace("/", ".")
        if clean_class in classes_map:
            mname = get_str(n_idx)
            ret_type, params = get_proto(p_idx)
            classes_map[clean_class]["methods"].append({
                "name": mname,
                "return_type": ret_type,
                "params": params,
            })

    return classes_map


def extract_elf_jni_and_disassembly(so_bytes: bytes, so_name: str) -> dict[str, Any]:
    """Extract exported JNI functions, imported symbols, and Capstone ARM64/x86 disassembly from a native .so ELF."""
    result: dict[str, Any] = {
        "library": so_name,
        "purpose": NATIVE_LIB_KNOWLEDGE_BASE.get(so_name.lower(), "Biblioteca nativa C/C++ compilada com Android NDK."),
        "jni_exports": [],
        "other_exports": [],
        "imports": [],
        "disassembled_jni": {},
    }
    if not HAS_ELFTOOLS:
        return result

    try:
        elf = ELFFile(io.BytesIO(so_bytes))
        dynsym = elf.get_section_by_name(".dynsym")
        if not dynsym:
            return result

        machine = elf["e_machine"]
        jni_symbols = []

        for sym in dynsym.iter_symbols():
            name = sym.name
            if not name:
                continue
            bind = sym["st_info"]["bind"]
            shndx = sym["st_shndx"]
            val = sym["st_value"]
            size = sym["st_size"]

            if shndx == "SHN_UNDEF":
                if len(result["imports"]) < 80:
                    result["imports"].append(name)
            elif bind in ("STB_GLOBAL", "STB_WEAK"):
                if name.startswith("Java_") or name.startswith("JNI_"):
                    result["jni_exports"].append({
                        "name": name,
                        "address": hex(val),
                        "size": size,
                    })
                    jni_symbols.append((name, val, size))
                elif len(result["other_exports"]) < 60:
                    result["other_exports"].append(name)

        # Disassemble JNI functions using Capstone if available
        if HAS_CAPSTONE and jni_symbols:
            md = None
            if machine == "EM_AARCH64":
                md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
            elif machine == "EM_ARM":
                md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
            elif machine == "EM_X86_64":
                md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            elif machine == "EM_386":
                md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

            if md:
                for sym_name, vaddr, sym_size in jni_symbols[:25]:
                    # Convert virtual address to file offset via PT_LOAD segments
                    file_off = None
                    for seg in elf.iter_segments():
                        if seg["p_type"] == "PT_LOAD":
                            seg_start = seg["p_vaddr"]
                            seg_end = seg_start + seg["p_filesz"]
                            if seg_start <= vaddr < seg_end:
                                file_off = seg["p_offset"] + (vaddr - seg_start)
                                break
                    if file_off is not None:
                        read_len = min(max(sym_size, 64), 256)
                        code_slice = so_bytes[file_off:file_off + read_len]
                        insns = []
                        for ins in md.disasm(code_slice, vaddr):
                            insns.append(f"0x{ins.address:08x}:  {ins.mnemonic:<8} {ins.op_str}")
                            if len(insns) >= 35:
                                break
                        if insns:
                            result["disassembled_jni"][sym_name] = insns
    except Exception:
        pass

    return result


def _reconstruct_kotlin_source(cls_info: dict[str, Any], jni_method_names: set[str], package_name: str) -> str:
    """Generate a clean, readable reconstructed Kotlin (.kt) source file from extracted DEX class metadata."""
    cname = cls_info["class_name"]
    simple = cls_info["simple_name"]
    pkg = ".".join(cname.split(".")[:-1]) or package_name
    super_cls = cls_info.get("superclass", "Any")

    lines = [
        f"// ============================================================================",
        f"// ARQUIVO RECONSTRUÍDO A PARTIR DO BYTECODE DALVIK (classes.dex)",
        f"// Classe Original: {cname}",
        f"// Arquivo Fonte Original: {cls_info.get('source_file', simple + '.kt')}",
        f"// Superclasse: {super_cls}",
        f"// ============================================================================",
        f"package {pkg}",
        "",
    ]

    if super_cls and super_cls not in ("Object", "Any", "java.lang.Object"):
        lines.append(f"import {super_cls}")
        lines.append("")

    super_short = super_cls.split(".")[-1] if super_cls not in ("Object", "Any") else ""
    inheritance = f" : {super_short}()" if super_short else ""

    lines.append(f"class {simple}{inheritance} {{")
    lines.append("")

    # Fields
    fields = cls_info.get("fields", [])
    if fields:
        lines.append("    // --- Propriedades & Campos Internos Extraídos do DEX ---")
        seen_fields = set()
        for f in fields:
            fn = f["name"]
            if fn in seen_fields:
                continue
            seen_fields.add(fn)
            lines.append(f"    var {fn}: {f['type']}? = null")
        lines.append("")

    # Methods
    methods = cls_info.get("methods", [])
    if methods:
        lines.append("    // --- Métodos & Assinaturas Extraídos do DEX ---")
        seen_sigs = set()
        for m in methods:
            mn = m["name"]
            if mn in ("<init>", "<clinit>") or "$" in mn:
                continue
            param_list = [f"p{idx}: {ptype}" for idx, ptype in enumerate(m.get("params", []))]
            sig_key = f"{mn}({','.join(param_list)})"
            if sig_key in seen_sigs:
                continue
            seen_sigs.add(sig_key)

            ret = m.get("return_type", "Unit")
            ret_str = f": {ret}" if ret and ret != "Unit" else ""
            is_jni = mn in jni_method_names

            if is_jni:
                lines.append(f"    external fun {mn}({', '.join(param_list)}){ret_str} // -> Implementado em C++ via JNI (libmidisynthapp.so)")
            else:
                lines.append(f"    fun {mn}({', '.join(param_list)}){ret_str} {{")
                lines.append(f"        // Lógica compilada no bytecode DEX de {simple}.{mn}")
                lines.append(f"    }}")
            lines.append("")

    # If class has JNI methods, include companion object with System.loadLibrary
    if any(m["name"] in jni_method_names for m in methods):
        lines.extend([
            "    companion object {",
            "        init {",
            '            System.loadLibrary("midisynthapp")',
            "        }",
            "    }",
        ])

    lines.append("}")
    return "\n".join(lines) + "\n"


def _build_merged_universal_apk(split_files: list[Path], base_apk_path: Path, output_apk_path: Path) -> bool:
    """Merge a split APK set (base.apk + config.arm64_v8a.apk + config.<lang>.apk + config.<dpi>.apk) into a single standalone .apk."""
    try:
        # First copy base_apk_path directly using fast OS copy
        shutil.copy2(base_apk_path, output_apk_path)

        # Now append all non-duplicate native libraries (lib/*), assets/*, and resources from the auxiliary splits
        with zipfile.ZipFile(output_apk_path, "a") as out_zf:
            existing_entries = set(out_zf.namelist())
            for split_path in split_files:
                if split_path.resolve() == base_apk_path.resolve():
                    continue
                if not split_path.name.lower().endswith(".apk") or not zipfile.is_zipfile(split_path):
                    continue
                with zipfile.ZipFile(split_path, "r") as in_zf:
                    for item in in_zf.infolist():
                        fn = item.filename
                        # Skip duplicate metadata/manifests from config splits
                        if fn in existing_entries or fn == "AndroidManifest.xml" or fn.startswith("META-INF/"):
                            continue
                        if fn.startswith(("lib/", "assets/", "res/")):
                            data = in_zf.read(fn)
                            out_zf.writestr(item, data)
                            existing_entries.add(fn)
        return True
    except Exception:
        return False


def export_reconstructed_workspace(
    file_path: str,
    open_folder: bool = True,
    base_output_dir: str | None = None,
) -> dict[str, Any]:
    """Create a complete copy and reverse-engineered project structure inside ~/Documentos/<App_Name>/."""
    source_path = Path(file_path).resolve()
    if not source_path.exists():
        return {"error": f"Arquivo ou diretório de origem não encontrado: {file_path}"}

    # Run pipeline without re-dispatching to get all consolidated analysis data
    from mcp_sec_analyzer.skills.rea.pipeline import execute_rea_conveyor_pipeline
    pipeline_data = execute_rea_conveyor_pipeline(
        file_path=str(source_path),
        extract_strings_flag=True,
        disassemble_entry_flag=True,
        dispatch_to_gemini_flag=False,
    )
    if pipeline_data.get("error"):
        return pipeline_data

    triage = pipeline_data.get("triage", {})
    apk_data = triage.get("apk_analysis") or {}
    pe_data = triage.get("pe_analysis") or {}
    elf_data = triage.get("elf_analysis") or {}
    file_format = pipeline_data.get("format", "Binário")

    # Determine clean project folder name in ~/Documentos
    xapk_manifest: dict[str, Any] = {}
    if source_path.is_dir() and (source_path / "manifest.json").exists():
        try:
            xapk_manifest = json.loads((source_path / "manifest.json").read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            pass

    pkg_name = (
        xapk_manifest.get("package_name")
        or apk_data.get("manifest_analysis", {}).get("package_name")
        or ""
    )
    app_display_name = xapk_manifest.get("name") or ""

    if app_display_name and pkg_name and pkg_name != "Unknown":
        raw_folder_name = f"{app_display_name}_{pkg_name}"
    elif pkg_name and pkg_name != "Unknown":
        raw_folder_name = pkg_name
    else:
        stem = source_path.stem if source_path.is_file() else source_path.name
        raw_folder_name = re.sub(r"_xapk$|^xapk_bundle_", "", stem)

    safe_folder_name = re.sub(r"[^a-zA-Z0-9_.-]", "_", raw_folder_name).strip("_") or "Projeto_Engenharia_Reversa"

    docs_dir = Path(base_output_dir).resolve() if base_output_dir else get_documents_directory()
    docs_dir.mkdir(parents=True, exist_ok=True)
    project_dir = docs_dir / safe_folder_name
    project_dir.mkdir(parents=True, exist_ok=True)

    # Create standard subdirectories
    dir_copia = project_dir / "1_COPIA_PRONTA"
    dir_codigo = project_dir / "2_CODIGO_FONTE_RECONSTRUIDO"
    dir_extraidos = project_dir / "3_BIBLIOTECAS_E_RECURSOS_EXTRAIDOS"

    dir_copia.mkdir(parents=True, exist_ok=True)
    dir_codigo.mkdir(parents=True, exist_ok=True)
    dir_extraidos.mkdir(parents=True, exist_ok=True)

    created_files: list[str] = []

    def _record(p: Path) -> None:
        try:
            rel = str(p.relative_to(project_dir))
        except ValueError:
            rel = str(p)
        if rel not in created_files:
            created_files.append(rel)

    # =========================================================================
    # BRANCH A: ANDROID APK / XAPK (Single APK or Split APK Bundle)
    # =========================================================================
    jni_analyses: list[dict[str, Any]] = []
    all_jni_method_shorts: set[str] = set()
    dex_classes_all: dict[str, dict[str, Any]] = {}
    extracted_assets_catalog: list[dict[str, Any]] = []
    merged_apk_path: Path | None = None

    if file_format in ("APK", "XAPK") or apk_data:
        apk_files_list: list[Path] = []
        if source_path.is_dir():
            # Copy all original files into 1_COPIA_PRONTA/splits_originais/
            splits_orig_dir = dir_copia / "splits_originais"
            splits_orig_dir.mkdir(parents=True, exist_ok=True)
            for item in sorted(source_path.iterdir()):
                if item.is_file():
                    dest_item = splits_orig_dir / item.name
                    shutil.copy2(item, dest_item)
                    _record(dest_item)
                    if item.name.lower().endswith(".apk"):
                        apk_files_list.append(item)

            # Determine base APK
            base_name = apk_data.get("base_split_name", "")
            base_apk = source_path / base_name if base_name and (source_path / base_name).exists() else (apk_files_list[0] if apk_files_list else None)

            # Create Merged Standalone Universal APK in 1_COPIA_PRONTA/
            if base_apk and len(apk_files_list) > 1:
                merged_apk_path = dir_copia / f"{safe_folder_name}_UNIFICADO_COMPLETO.apk"
                if _build_merged_universal_apk(apk_files_list, base_apk, merged_apk_path):
                    _record(merged_apk_path)
        else:
            # Single APK or .xapk archive file
            dest_copy = dir_copia / source_path.name
            shutil.copy2(source_path, dest_copy)
            _record(dest_copy)
            if source_path.name.lower().endswith(".apk"):
                apk_files_list.append(source_path)

        # Extract internal components from all APK files (.dex, .so, assets, configs)
        dex_out_dir = dir_extraidos / "bytecode_dex"
        so_out_dir = dir_extraidos / "native_libs_so"
        assets_out_dir = dir_extraidos / "assets_e_configs"
        dex_out_dir.mkdir(parents=True, exist_ok=True)
        so_out_dir.mkdir(parents=True, exist_ok=True)
        assets_out_dir.mkdir(parents=True, exist_ok=True)

        if xapk_manifest:
            manifest_json_out = assets_out_dir / "manifest.json"
            manifest_json_out.write_text(json.dumps(xapk_manifest, indent=2, ensure_ascii=False), encoding="utf-8")
            _record(manifest_json_out)

        for apk_f in apk_files_list:
            if not zipfile.is_zipfile(apk_f):
                continue
            with zipfile.ZipFile(apk_f, "r") as zf:
                for info in zf.infolist():
                    fn = info.filename
                    # 1. Extract DEX bytecode and parse classes/methods
                    if fn.startswith("classes") and fn.endswith(".dex"):
                        dex_bytes = zf.read(fn)
                        out_dex = dex_out_dir / f"{apk_f.stem}_{fn}"
                        out_dex.write_bytes(dex_bytes)
                        _record(out_dex)
                        parsed_cls = parse_dex_classes_and_methods(dex_bytes, pkg_name)
                        dex_classes_all.update(parsed_cls)

                    # 2. Extract Native .so libraries & run ELF JNI / Capstone disassembly
                    elif fn.startswith("lib/") and fn.endswith(".so"):
                        so_bytes = zf.read(fn)
                        rel_so = Path(fn)  # lib/<abi>/libfoo.so
                        out_so = so_out_dir / rel_so.relative_to("lib")
                        out_so.parent.mkdir(parents=True, exist_ok=True)
                        out_so.write_bytes(so_bytes)
                        _record(out_so)

                        so_analysis = extract_elf_jni_and_disassembly(so_bytes, out_so.name)
                        jni_analyses.append(so_analysis)
                        for jexp in so_analysis.get("jni_exports", []):
                            # e.g. Java_com_worshipkeys_midi_AudioEngine_initNativeSynth -> initNativeSynth
                            parts = jexp["name"].split("_")
                            if len(parts) >= 2:
                                all_jni_method_shorts.add(parts[-1])

                    # 3. Extract JSON/XML/properties configs & catalog large SoundFonts/media
                    elif fn.startswith("assets/") or fn.startswith("res/raw/"):
                        if fn.endswith("/"):
                            continue
                        extracted_assets_catalog.append({
                            "path": fn,
                            "origin_split": apk_f.name,
                            "size_bytes": info.file_size,
                            "size_human": f"{info.file_size / (1024 * 1024):.2f} MB" if info.file_size >= 1048576 else f"{info.file_size / 1024:.2f} KB",
                        })
                        # Extract config files or assets <= 10 MB directly
                        if info.file_size <= 10 * 1024 * 1024:
                            out_asset = assets_out_dir / Path(fn).name
                            out_asset.write_bytes(zf.read(fn))
                            _record(out_asset)

        # Save Assets & SoundFonts catalog JSON
        if extracted_assets_catalog:
            cat_file = assets_out_dir / "catalogo_assets_internos.json"
            cat_file.write_text(json.dumps(extracted_assets_catalog, indent=2, ensure_ascii=False), encoding="utf-8")
            _record(cat_file)

        # Reconstruct Android Studio / Gradle Project in 2_CODIGO_FONTE_RECONSTRUIDO/
        pkg_slash = (pkg_name if pkg_name and pkg_name != "Unknown" else "com.reconstructed.app").replace(".", "/")
        kt_src_dir = dir_codigo / "app" / "src" / "main" / "java" / pkg_slash
        cpp_src_dir = dir_codigo / "app" / "src" / "main" / "cpp"
        kt_src_dir.mkdir(parents=True, exist_ok=True)
        cpp_src_dir.mkdir(parents=True, exist_ok=True)

        # Write reconstructed .kt files for every application class found in DEX
        for cname, cls_info in sorted(dex_classes_all.items()):
            simple = cls_info["simple_name"]
            # Group inner classes or write top-level classes
            if "$" in simple:
                continue
            kt_code = _reconstruct_kotlin_source(cls_info, all_jni_method_shorts, pkg_name)
            kt_file = kt_src_dir / f"{simple}.kt"
            kt_file.write_text(kt_code, encoding="utf-8")
            _record(kt_file)

        # Write reconstructed C++ JNI bridge + ARM64 Disassembly
        cpp_lines = [
            "// ============================================================================",
            "// PONTE NATIVA C/C++ (JNI) & DESMONTE ARM64 EXTRAÍDO DAS BIBLIOTECAS .SO",
            "// ============================================================================",
            "#include <jni.h>",
            "#include <string>",
            "",
        ]
        for j_info in jni_analyses:
            if not j_info.get("jni_exports"):
                continue
            cpp_lines.append(f"// Biblioteca Origem: {j_info['library']}")
            cpp_lines.append(f"// Função: {j_info['purpose']}")
            cpp_lines.append("")
            disasm_map = j_info.get("disassembled_jni", {})
            for jexp in j_info["jni_exports"]:
                fn_name = jexp["name"]
                cpp_lines.append(f'extern "C" JNIEXPORT void JNICALL {fn_name}(JNIEnv* env, jobject thiz) {{')
                cpp_lines.append(f"    // Endereço Virtual no Binário: {jexp['address']} (Tamanho: {jexp['size']} bytes)")
                if fn_name in disasm_map:
                    cpp_lines.append("    /* Instruções de Máquina ARM64 Desmontadas (Capstone):")
                    for ins_line in disasm_map[fn_name]:
                        cpp_lines.append(f"       {ins_line}")
                    cpp_lines.append("    */")
                cpp_lines.append("}")
                cpp_lines.append("")

        cpp_file = cpp_src_dir / "native_jni_bridge.cpp"
        cpp_file.write_text("\n".join(cpp_lines), encoding="utf-8")
        _record(cpp_file)

        # Write CMakeLists.txt
        so_names = [j["library"] for j in jni_analyses]
        cmake_content = f"""cmake_minimum_required(VERSION 3.22.1)
project("{safe_folder_name}" LANGUAGES C CXX)

add_library(midisynthapp SHARED native_jni_bridge.cpp)

# Bibliotecas nativas originais extraídas em 3_BIBLIOTECAS_E_RECURSOS_EXTRAIDOS/native_libs_so:
# {', '.join(so_names)}

find_library(log-lib log)
find_library(android-lib android)
target_link_libraries(midisynthapp ${{log-lib}} ${{android-lib}})
"""
        cmake_file = cpp_src_dir / "CMakeLists.txt"
        cmake_file.write_text(cmake_content, encoding="utf-8")
        _record(cmake_file)

        # Write reconstructed AndroidManifest.xml
        ma = apk_data.get("manifest_analysis", {})
        perms = ma.get("permissions", [])
        activities = [c["simple_name"] for c in dex_classes_all.values() if "Activity" in c["simple_name"] and "$" not in c["simple_name"]]
        manifest_xml_lines = [
            '<?xml version="1.0" encoding="utf-8"?>',
            f'<manifest xmlns:android="http://schemas.android.com/apk/res/android"',
            f'    package="{pkg_name or "com.reconstructed.app"}"',
            f'    android:versionCode="{xapk_manifest.get("version_code", "1")}"',
            f'    android:versionName="{xapk_manifest.get("version_name", "1.0.0")}">',
            "",
        ]
        for p in perms:
            manifest_xml_lines.append(f'    <uses-permission android:name="{p["permission"]}" />')
        manifest_xml_lines.append("")
        manifest_xml_lines.append("    <application")
        manifest_xml_lines.append(f'        android:label="{app_display_name or safe_folder_name}"')
        manifest_xml_lines.append('        android:allowBackup="true">')
        for act in activities:
            manifest_xml_lines.append(f'        <activity android:name=".{act}" android:exported="true" />')
        manifest_xml_lines.append("    </application>")
        manifest_xml_lines.append("</manifest>")

        manifest_xml_file = dir_codigo / "app" / "src" / "main" / "AndroidManifest.xml"
        manifest_xml_file.write_text("\n".join(manifest_xml_lines) + "\n", encoding="utf-8")
        _record(manifest_xml_file)

        # Write build.gradle.kts
        gradle_content = f"""plugins {{
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}}

android {{
    namespace = "{pkg_name or 'com.reconstructed.app'}"
    compileSdk = {xapk_manifest.get("target_sdk_version", "34")}

    defaultConfig {{
        applicationId = "{pkg_name or 'com.reconstructed.app'}"
        minSdk = {xapk_manifest.get("min_sdk_version", "24")}
        targetSdk = {xapk_manifest.get("target_sdk_version", "34")}
        versionCode = {xapk_manifest.get("version_code", "1")}
        versionName = "{xapk_manifest.get("version_name", "1.0")}"

        ndk {{
            abiFilters += listOf({', '.join(f'"{abi}"' for abi in apk_data.get("native_libraries", {}).keys()) or '"arm64-v8a"'})
        }}
    }}

    externalNativeBuild {{
        cmake {{
            path = file("src/main/cpp/CMakeLists.txt")
        }}
    }}
}}
"""
        gradle_file = dir_codigo / "app" / "build.gradle.kts"
        gradle_file.write_text(gradle_content, encoding="utf-8")
        _record(gradle_file)

    # =========================================================================
    # BRANCH B: WINDOWS PE (.EXE / .DLL) OR LINUX ELF OR GENERIC BINARY
    # =========================================================================
    else:
        if source_path.is_file():
            dest_copy = dir_copia / source_path.name
            shutil.copy2(source_path, dest_copy)
            _record(dest_copy)

        step5 = next((s for s in pipeline_data.get("pipeline_steps", []) if s.get("step") == 5), {})
        step6 = next((s for s in pipeline_data.get("pipeline_steps", []) if s.get("step") == 6), {})
        step7 = next((s for s in pipeline_data.get("pipeline_steps", []) if s.get("step") == 7), {})

        # Save Disassembly & Structure
        instrs = step7.get("data", {}).get("instructions", [])
        if instrs:
            asm_lines = [
                f"; Desmonte Estático do Ponto de Entrada ({source_path.name})",
                f"; Arquitetura: {step7.get('data', {}).get('architecture', 'Nativa')}",
                f"; Endereço Inicial: {step7.get('data', {}).get('disassembled_address', '0x0')}",
                "",
            ]
            for ins in instrs:
                asm_lines.append(f"{ins.get('address', '')}:  {ins.get('bytes', ''):<24}  {ins.get('mnemonic', ''):<8} {ins.get('op_str', '')}")
            asm_file = dir_codigo / "entry_point_disassembly.asm"
            asm_file.write_text("\n".join(asm_lines) + "\n", encoding="utf-8")
            _record(asm_file)

        # Extract imported libraries and functions for C/C++ reconstruction
        imports_list = pe_data.get("imports", []) or elf_data.get("imported_libraries", []) or step5.get("data", {}).get("native_imports", [])
        exports_list = pe_data.get("exports", []) or elf_data.get("exported_symbols", [])
        sections_list = pe_data.get("sections", []) or elf_data.get("sections", [])
        flagged_apis = step5.get("data", {}).get("flagged_apis_by_category", {})

        c_skeleton = [
            "/* ============================================================================",
            f" * CÓDIGO-FONTE C/C++ RECONSTRUÍDO DO EXECUTÁVEL: {source_path.name}",
            f" * Formato: {file_format} | Arquitetura: {pipeline_data.get('architecture', 'Nativa')}",
            " * ============================================================================ */",
            "#include <stdio.h>",
            "#include <stdlib.h>",
            "#include <stdint.h>",
        ]
        if "PE" in file_format or source_path.suffix.lower() in (".exe", ".dll"):
            c_skeleton.append("#include <windows.h>")
        else:
            c_skeleton.append("#include <unistd.h>")
            c_skeleton.append("#include <dlfcn.h>")
        c_skeleton.append("")

        if imports_list:
            c_skeleton.append("/* --- Bibliotecas / Símbolos Importados Detectados na Tabela IAT/PLT --- */")
            for imp in imports_list[:40]:
                if isinstance(imp, dict):
                    dll_name = imp.get("dll", "unknown.dll")
                    funcs = ", ".join(imp.get("functions", [])[:10])
                    c_skeleton.append(f'// #pragma comment(lib, "{dll_name}") // Funções: {funcs}')
                else:
                    c_skeleton.append(f"// Símbolo importado: {imp}")
            c_skeleton.append("")

        if flagged_apis:
            c_skeleton.append("/* --- Superfície de APIs Sensíveis Identificadas --- */")
            for cat, apis in flagged_apis.items():
                c_skeleton.append(f"// [{cat}]: {', '.join(apis)}")
            c_skeleton.append("")

        if exports_list:
            c_skeleton.append("/* --- Funções Exportadas Reconstruídas --- */")
            for exp in exports_list[:25]:
                exp_name = exp.get("name", str(exp)) if isinstance(exp, dict) else str(exp)
                safe_fn = re.sub(r"[^a-zA-Z0-9_]", "_", exp_name)
                c_skeleton.extend([
                    f"void {safe_fn}(void) {{",
                    f'    // Stub reconstruído para símbolo exportado: {exp_name}',
                    "}",
                    "",
                ])

        c_skeleton.extend([
            "/* --- Ponto de Entrada Principal Reconstruído (Entry Point) --- */",
            "int main(int argc, char** argv) {",
            f'    printf("[+] Inicializando cópia reconstruída de {source_path.name}...\\n");',
        ])
        if instrs:
            c_skeleton.append("    /* Primeiras instruções de máquina no Entry Point:")
            for ins in instrs[:10]:
                c_skeleton.append(f"     * {ins.get('address', '')}: {ins.get('mnemonic', '')} {ins.get('op_str', '')}")
            c_skeleton.append("     */")
        c_skeleton.extend([
            "    return 0;",
            "}",
        ])

        c_file = dir_codigo / "main_reconstructed.c"
        c_file.write_text("\n".join(c_skeleton) + "\n", encoding="utf-8")
        _record(c_file)

        # Write CMakeLists.txt & Makefile for easy compilation of reconstructed C code
        cmake_bin = dir_codigo / "CMakeLists.txt"
        cmake_bin.write_text(
            f'cmake_minimum_required(VERSION 3.16)\nproject("{safe_folder_name}_reconstructed" C)\nadd_executable({safe_folder_name} main_reconstructed.c)\n',
            encoding="utf-8",
        )
        _record(cmake_bin)

        # Save extracted sections, imports/exports and strings into 3_BIBLIOTECAS_E_RECURSOS_EXTRAIDOS
        struct_file = dir_extraidos / "estrutura_secoes_e_imports.json"
        struct_file.write_text(
            json.dumps(
                {
                    "sections": sections_list,
                    "imports": imports_list,
                    "exports": exports_list,
                    "flagged_apis": flagged_apis,
                    "strings_and_iocs": step6.get("data", {}),
                },
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        _record(struct_file)

    # Save full technical JSON dossier in 3_BIBLIOTECAS_E_RECURSOS_EXTRAIDOS
    dossier_json_file = dir_extraidos / "dossie_tecnico_completo.json"
    dossier_json_file.write_text(
        json.dumps(
            {
                "file_name": pipeline_data.get("file_name"),
                "format": file_format,
                "verdict": pipeline_data.get("overall_verdict"),
                "classes_extracted": list(dex_classes_all.keys()),
                "jni_libraries": jni_analyses,
                "assets_catalog": extracted_assets_catalog,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    _record(dossier_json_file)

    # =========================================================================
    # GENERATE COMPREHENSIVE "COMO_FUNCIONA_E_ARQUITETURA.md" BLUEPRINT
    # =========================================================================
    md_lines = [
        f"# 🔬 Dossiê de Engenharia Reversa & Como Funciona: `{app_display_name or safe_folder_name}`",
        "",
        f"> **Pasta do Projeto Gerada em:** `{project_dir}`  ",
        f"> **Pacote / Identificador:** `{pkg_name or source_path.name}`  ",
        f"> **Formato Analisado:** `{file_format}` ({pipeline_data.get('file_size_human', '')})  ",
        f"> **Data da Reconstrução:** `{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}`",
        "",
        "---",
        "",
        "## 🧠 1. Como Este Aplicativo / Binário Funciona (Arquitetura Interna)",
        "",
    ]

    if file_format in ("APK", "XAPK") or apk_data:
        splits_detail = apk_data.get("splits_detail", [])
        md_lines.extend([
            "### 📦 Estrutura Modular (Splits XAPK / App Bundle)",
            f"Este aplicativo utiliza a arquitetura de pacotes divididos do Android (**{len(splits_detail)} arquivos integrados**):",
            "",
        ])
        for s in splits_detail:
            md_lines.append(
                f"- **`{s['filename']}`** (*{s['role']}*): {s.get('description', '')} "
                f"[DEX: `{s.get('dex_count', 0)}`, ABIs: `{', '.join(s.get('native_abis', [])) or 'N/A'}`, Arquivos internos: `{s.get('total_files', 0)}`]"
            )
        if merged_apk_path:
            md_lines.extend([
                "",
                f"✅ **Cópia Unificada Pronta Gerada:** Todos os {len(splits_detail)} splits acima foram fundidos automaticamente no arquivo único **`1_COPIA_PRONTA/{merged_apk_path.name}`**, além das cópias individuais em `1_COPIA_PRONTA/splits_originais/`.",
            ])

        if dex_classes_all:
            md_lines.extend([
                "",
                "### 📱 Fluxo das Classes Principais (Camada Kotlin / Java DEX)",
                "A descompilação estrutural do `classes.dex` revelou as seguintes classes de domínio da aplicação (código-fonte reconstruído em `2_CODIGO_FONTE_RECONSTRUIDO/app/src/main/java/`):",
                "",
            ])
            for cname, cinfo in sorted(dex_classes_all.items()):
                if "$" in cinfo["simple_name"]:
                    continue
                m_names = [m["name"] for m in cinfo.get("methods", []) if m["name"] not in ("<init>", "<clinit>") and "$" not in m["name"]]
                f_names = [f["name"] for f in cinfo.get("fields", [])]
                md_lines.append(f"- **`{cname}`** (`{cinfo['simple_name']}.kt`):")
                if f_names:
                    md_lines.append(f"  - *Propriedades ({len(f_names)}):* `{', '.join(f_names[:12])}`")
                if m_names:
                    md_lines.append(f"  - *Métodos ({len(m_names)}):* `{', '.join(m_names[:18])}`")

        if jni_analyses:
            md_lines.extend([
                "",
                "### ⚙️ Motor Nativo C/C++ (Bibliotecas `.so` e Ponte JNI)",
                "O processamento pesado de baixo nível é executado em C/C++ nativo (ARM64) através das seguintes bibliotecas extraídas em `3_BIBLIOTECAS_E_RECURSOS_EXTRAIDOS/native_libs_so/`:",
                "",
            ])
            for j in jni_analyses:
                md_lines.append(f"- **`{j['library']}`**: {j['purpose']}")
                if j.get("jni_exports"):
                    jni_list = [x["name"] for x in j["jni_exports"]]
                    md_lines.append(f"  - **Funções JNI Exportadas ({len(jni_list)}):** `{', '.join(jni_list)}`")

        if extracted_assets_catalog:
            md_lines.extend([
                "",
                "### 🎹 Bancos de Dados, SoundFonts (`.sf2`) e Assets Internos",
                "Foram mapeados os seguintes recursos internos e bancos de áudio dentro do pacote:",
                "",
            ])
            for asset in extracted_assets_catalog:
                md_lines.append(f"- `{asset['path']}` (**{asset['size_human']}** — origem: `{asset['origin_split']}`)")

    else:
        md_lines.extend([
            f"O binário `{source_path.name}` foi analisado estaticamente através das 8 etapas da esteira REA.",
            f"- **Resumo Executivo:** {pipeline_data.get('overall_verdict', {}).get('summary', '')}",
        ])

    md_lines.extend([
        "",
        "---",
        "",
        "## 📂 2. Mapa dos Arquivos Criados Nesta Pasta",
        "",
        "Abaixo estão todos os arquivos gerados automaticamente para você copiar, estudar ou abrir no VS Code / Android Studio:",
        "",
    ])
    for rel_f in created_files:
        md_lines.append(f"- `{rel_f}`")

    readme_path = project_dir / "COMO_FUNCIONA_E_ARQUITETURA.md"
    readme_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    _record(readme_path)

    # Optionally open the folder in the system file manager (Linux xdg-open)
    opened_in_os = False
    if open_folder:
        try:
            subprocess.Popen(
                ["xdg-open", str(project_dir)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            opened_in_os = True
        except Exception:
            pass

    return {
        "success": True,
        "project_name": safe_folder_name,
        "project_dir": str(project_dir),
        "readme_path": str(readme_path),
        "merged_apk_path": str(merged_apk_path) if merged_apk_path else None,
        "opened_in_file_manager": opened_in_os,
        "total_files_created": len(created_files),
        "files_created": created_files,
        "classes_reconstructed_count": len([c for c in dex_classes_all if "$" not in c]),
        "jni_functions_extracted_count": sum(len(j.get("jni_exports", [])) for j in jni_analyses),
        "how_it_works_markdown": "\n".join(md_lines),
    }