"""Cross-reference (XREF) discovery engine."""

from __future__ import annotations

from typing import Any
import capstone

from .session import AnalysisSession
from .disassembler import get_capstone_engine


def find_xrefs_to_name(
    session: AnalysisSession,
    target_name: str,
    max_results: int = 50,
) -> dict[str, Any]:
    """Find code cross-references (xrefs) to a function, string, symbol, or address in PE/ELF binaries."""
    if not session.is_loaded():
        return {"error": "No binary loaded. Use 'open_binary' first."}

    # Resolve target to address if possible
    target_va: int | None = None
    try:
        target_va = session.resolve_target_va(target_name)
    except Exception:
        pass

    # If target is not a known symbol or address, search binary bytes for target as string
    string_vas: list[int] = []
    if target_va is None:
        target_bytes = target_name.encode("utf-8")
        idx = session.file_bytes.find(target_bytes)
        while idx != -1:
            sva = session.raw_offset_to_va(idx)
            if sva is not None:
                string_vas.append(sva)
            idx = session.file_bytes.find(target_bytes, idx + 1)
            if len(string_vas) >= 10:
                break

    all_target_vas = set()
    if target_va is not None:
        all_target_vas.add(target_va)
    for sva in string_vas:
        all_target_vas.add(sva)

    if not all_target_vas:
        return {
            "target": target_name,
            "message": f"Could not find address or string matches for '{target_name}'",
            "xrefs_found": 0,
            "xrefs": [],
        }

    exec_sections = session.iter_executable_sections()
    if not exec_sections:
        return {
            "target": target_name,
            "error": "No executable code sections found in binary for XREF scanning.",
            "xrefs_found": 0,
            "xrefs": [],
        }

    cs = get_capstone_engine(session.arch)
    results = []
    sorted_proc_vas = sorted(session.procedures.keys())

    for _, sec_va, sec_data in exec_sections:
        for insn in cs.disasm(sec_data, sec_va):
            ref_found = False

            if insn.operands:
                for op in insn.operands:
                    if session.arch in ("x86", "x64"):
                        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                            resolved_addr = insn.address + insn.size + op.mem.disp
                            if resolved_addr in all_target_vas:
                                ref_found = True
                                break
                        elif op.type == capstone.x86.X86_OP_IMM and op.imm in all_target_vas:
                            ref_found = True
                            break
                    elif session.arch == "arm64" and hasattr(capstone, "arm64"):
                        if op.type == capstone.arm64.ARM64_OP_IMM and op.imm in all_target_vas:
                            ref_found = True
                            break
                    elif session.arch == "arm" and hasattr(capstone, "arm"):
                        if op.type == capstone.arm.ARM_OP_IMM and op.imm in all_target_vas:
                            ref_found = True
                            break

            if ref_found:
                enclosing = session.procedures.get(insn.address, {}).get("name")
                if not enclosing and sorted_proc_vas:
                    candidates = [va for va in sorted_proc_vas if va <= insn.address]
                    if candidates:
                        enclosing = session.procedures[candidates[-1]].get("name")

                results.append({
                    "referrer_address": hex(insn.address),
                    "instruction": f"{insn.mnemonic} {insn.op_str}",
                    "enclosing_procedure": enclosing or "sub_" + hex(insn.address),
                    "target": target_name,
                })

                if len(results) >= max_results:
                    break
        if len(results) >= max_results:
            break

    return {
        "target": target_name,
        "format": session.format,
        "architecture": session.arch,
        "matched_addresses": [hex(v) for v in all_target_vas],
        "xrefs_found": len(results),
        "xrefs": results,
    }
