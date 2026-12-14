"""Call graph analysis: callers and callees reconstruction."""

from __future__ import annotations

from typing import Any
import capstone

from .session import AnalysisSession
from .disassembler import get_capstone_engine, get_procedure_instructions


def _resolve_call_operand(session: AnalysisSession, insn: capstone.CsInsn) -> tuple[int | None, str | None]:
    """Resolve call target VA and symbol across x86, x64, ARM, and ARM64."""
    if not insn.operands:
        return None, None
    op = insn.operands[0]
    if session.arch in ("x86", "x64"):
        if op.type == capstone.x86.X86_OP_IMM:
            va = op.imm
            return va, session.procedures.get(va, {}).get("name", hex(va))
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            va = insn.address + insn.size + op.mem.disp
            return va, session.procedures.get(va, {}).get("name", f"GOT_IAT_{hex(va)}")
    elif session.arch == "arm64" and hasattr(capstone, "arm64"):
        if op.type == capstone.arm64.ARM64_OP_IMM:
            va = op.imm
            return va, session.procedures.get(va, {}).get("name", hex(va))
    elif session.arch == "arm" and hasattr(capstone, "arm"):
        if op.type == capstone.arm.ARM_OP_IMM:
            va = op.imm
            return va, session.procedures.get(va, {}).get("name", hex(va))
    return None, None


def extract_procedure_callees(session: AnalysisSession, target_va: int) -> list[dict[str, Any]]:
    """Extract all outgoing function calls made by a procedure."""
    instructions = get_procedure_instructions(session, target_va, max_instructions=200)
    callees: list[dict[str, Any]] = []
    seen: set[str] = set()

    for insn in instructions:
        if insn.mnemonic.lower() in ("call", "bl", "blr"):
            target_desc = insn.op_str
            resolved_va, resolved_name = _resolve_call_operand(session, insn)

            call_entry = {
                "call_site": hex(insn.address),
                "operand": target_desc,
                "target_address": hex(resolved_va) if resolved_va else None,
                "target_name": resolved_name or target_desc,
            }

            key = f"{call_entry['target_address']}_{call_entry['target_name']}"
            if key not in seen:
                seen.add(key)
                callees.append(call_entry)

    return callees


def find_procedure_callers(session: AnalysisSession, target_va: int, max_callers: int = 50) -> list[dict[str, Any]]:
    """Scan executable sections (PE, ELF, or raw) to discover callers invoking target_va."""
    if not session.is_loaded():
        return []

    exec_sections = session.iter_executable_sections()
    if not exec_sections:
        return []

    cs = get_capstone_engine(session.arch)
    callers: list[dict[str, Any]] = []
    proc_vas = sorted(session.procedures.keys())

    for _, sec_va, sec_data in exec_sections:
        for insn in cs.disasm(sec_data, sec_va):
            if insn.mnemonic.lower() in ("call", "bl") and insn.operands:
                resolved_va, _ = _resolve_call_operand(session, insn)
                if resolved_va == target_va:
                    caller_proc = session.procedures.get(insn.address, {}).get("name")
                    if not caller_proc and proc_vas:
                        preceding = [va for va in proc_vas if va <= insn.address]
                        if preceding:
                            caller_proc = session.procedures[preceding[-1]].get("name")
                    callers.append({
                        "caller_address": hex(insn.address),
                        "enclosing_symbol": caller_proc or "sub_" + hex(insn.address),
                        "instruction": f"{insn.mnemonic} {insn.op_str}",
                    })
                    if len(callers) >= max_callers:
                        return callers

    return callers


def build_call_graph(
    session: AnalysisSession,
    target: str | int,
    depth: int = 1,
) -> dict[str, Any]:
    """Reconstruct callers and callees for a given procedure."""
    if not session.is_loaded():
        return {"error": "No binary currently loaded. Use 'open_binary' first."}

    try:
        start_va = session.resolve_target_va(target)
    except Exception as e:
        return {"error": str(e)}

    proc_name = session.procedures.get(start_va, {}).get("name", hex(start_va))
    callees = extract_procedure_callees(session, start_va)
    callers = find_procedure_callers(session, start_va)

    graph_nodes = {
        "id": hex(start_va),
        "name": proc_name,
        "callees": callees,
        "callers": callers,
    }

    # Recursive expansion for depth > 1
    if depth > 1:
        nested_callees = []
        for callee in callees:
            if callee.get("target_address"):
                try:
                    c_va = int(callee["target_address"], 16)
                    nested = extract_procedure_callees(session, c_va)
                    nested_callees.append({
                        "procedure": callee["target_name"],
                        "address": callee["target_address"],
                        "callees": nested,
                    })
                except Exception:
                    pass
        graph_nodes["nested_callees"] = nested_callees

    return {
        "target": str(target),
        "procedure_name": proc_name,
        "address": hex(start_va),
        "total_callees": len(callees),
        "total_callers": len(callers),
        "graph": graph_nodes,
    }
