"""Binary analysis session state and address mapping manager."""

from __future__ import annotations

from pathlib import Path
from typing import Any
import pefile

from .triage import identify_magic


class AnalysisSession:
    """Manages an active binary analysis session with cached metadata and memory mappings."""

    def __init__(self) -> None:
        self.file_path: Path | None = None
        self.file_bytes: bytes = b""
        self.format: str = "Unknown"
        self.pe: pefile.PE | None = None
        self.elf_sections: list[dict[str, Any]] = []
        self.elf_segments: list[dict[str, int]] = []
        self.image_base: int = 0
        self.arch: str = "x64"  # Default assumption, updated on load
        self.entry_point_va: int = 0
        self.procedures: dict[int, dict[str, Any]] = {}  # VA -> info
        self.name_to_va: dict[str, int] = {}

    def is_loaded(self) -> bool:
        return self.file_path is not None and len(self.file_bytes) > 0

    def load(self, target_path: str) -> dict[str, Any]:
        """Load a target binary file into memory and initialize analysis structures."""
        path = Path(target_path).resolve()
        if not path.exists() or not path.is_file():
            raise FileNotFoundError(f"Binary file not found: {target_path}")

        self.file_path = path
        with path.open("rb") as f:
            self.file_bytes = f.read()

        magic = identify_magic(path)
        self.format = magic["format"]
        self.pe = None
        self.elf_sections.clear()
        self.elf_segments.clear()
        self.procedures.clear()
        self.name_to_va.clear()

        if self.format == "PE":
            self._load_pe()
        elif self.format == "ELF":
            self._load_elf()
        else:
            self.image_base = 0x10000000
            self.entry_point_va = self.image_base

        # Register session in persistent memory
        from ...core.memory import unified_memory
        from .triage import calculate_hashes
        hashes = calculate_hashes(self.file_path)
        unified_memory.get_or_create_session(
            skill="rea",
            target=str(self.file_path),
            target_metadata={"sha256": hashes.get("sha256"), "arch": self.arch, "format": self.format},
        )

        return {
            "file_name": self.file_path.name,
            "file_path": str(self.file_path),
            "format": self.format,
            "architecture": self.arch,
            "image_base": hex(self.image_base),
            "entry_point": hex(self.entry_point_va),
            "procedures_discovered": len(self.procedures),
            "file_size": len(self.file_bytes),
        }

    def _load_pe(self) -> None:
        self.pe = pefile.PE(data=self.file_bytes)
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase
        self.entry_point_va = self.image_base + self.pe.OPTIONAL_HEADER.AddressOfEntryPoint

        machine = self.pe.FILE_HEADER.Machine
        if machine == 0x8664:
            self.arch = "x64"
        elif machine == 0x14C:
            self.arch = "x86"
        elif machine in (0xAA64, 0x1C4):
            self.arch = "arm64"
        elif machine in (0x1C0, 0x1C2):
            self.arch = "arm"
        else:
            self.arch = "x64"

        # Register entry point as a procedure
        self.procedures[self.entry_point_va] = {
            "name": "entry_point",
            "address": hex(self.entry_point_va),
            "va": self.entry_point_va,
            "type": "entry",
        }
        self.name_to_va["entry_point"] = self.entry_point_va

        # Register exports
        if hasattr(self.pe, "DIRECTORY_ENTRY_EXPORT"):
            for exp in self.pe.DIRECTORY_ENTRY_EXPORT.symbols:
                name = exp.name.decode("utf-8", errors="ignore") if exp.name else f"Ordinal_{exp.ordinal}"
                va = self.image_base + exp.address
                self.procedures[va] = {
                    "name": name,
                    "address": hex(va),
                    "va": va,
                    "type": "export",
                    "ordinal": exp.ordinal,
                }
                self.name_to_va[name] = va

        # Register imported functions
        if hasattr(self.pe, "DIRECTORY_ENTRY_IMPORT"):
            for imp_entry in self.pe.DIRECTORY_ENTRY_IMPORT:
                dll = imp_entry.dll.decode("utf-8", errors="ignore").lower()
                for imp in imp_entry.imports:
                    if imp.name:
                        imp_name = imp.name.decode("utf-8", errors="ignore")
                        full_name = f"{dll}!{imp_name}"
                        va = imp.address
                        self.procedures[va] = {
                            "name": full_name,
                            "address": hex(va),
                            "va": va,
                            "type": "import",
                        }
                        self.name_to_va[imp_name] = va
                        self.name_to_va[full_name] = va

    def _load_elf(self) -> None:
        from elftools.elf.elffile import ELFFile
        import io

        elf = ELFFile(io.BytesIO(self.file_bytes))
        e_machine = str(elf.header.e_machine)
        if "AARCH64" in e_machine or "ARM64" in e_machine:
            self.arch = "arm64"
        elif "ARM" in e_machine:
            self.arch = "arm"
        elif elf.elfclass == 64:
            self.arch = "x64"
        else:
            self.arch = "x86"

        # Record PT_LOAD segments for accurate VA <-> raw offset translation
        min_vaddr: int | None = None
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_filesz"] > 0:
                vaddr = int(seg["p_vaddr"])
                offset = int(seg["p_offset"])
                filesz = int(seg["p_filesz"])
                self.elf_segments.append({"vaddr": vaddr, "offset": offset, "filesz": filesz})
                if min_vaddr is None or vaddr < min_vaddr:
                    min_vaddr = vaddr

        self.image_base = min_vaddr if min_vaddr is not None else 0x400000
        self.entry_point_va = elf.header.e_entry

        self.procedures[self.entry_point_va] = {
            "name": "entry_point",
            "address": hex(self.entry_point_va),
            "va": self.entry_point_va,
            "type": "entry",
        }
        self.name_to_va["entry_point"] = self.entry_point_va

        # Load sections (including SHF_EXECINSTR) and symbols
        for section in elf.iter_sections():
            sh_flags = int(section["sh_flags"])
            sh_addr = int(section["sh_addr"])
            sh_offset = int(section["sh_offset"])
            sh_size = int(section["sh_size"])
            is_exec = bool(sh_flags & 0x4)  # SHF_EXECINSTR
            if section["sh_type"] != "SHT_NOBITS" and sh_size > 0:
                self.elf_sections.append({
                    "name": section.name,
                    "va": sh_addr,
                    "offset": sh_offset,
                    "size": sh_size,
                    "executable": is_exec,
                })

            if section["sh_type"] in ("SHT_SYMTAB", "SHT_DYNSYM"):
                for sym in section.iter_symbols():
                    if sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] > 0:
                        name = sym.name
                        va = sym["st_value"]
                        self.procedures[va] = {
                            "name": name,
                            "address": hex(va),
                            "va": va,
                            "size": sym["st_size"],
                            "type": "function",
                        }
                        self.name_to_va[name] = va

    def resolve_target_va(self, target: str | int) -> int:
        """Resolve a procedure name, symbol, or hex address string to its Virtual Address."""
        if isinstance(target, int):
            return target

        s = str(target).strip()
        if s.startswith("0x") or s.startswith("0X"):
            try:
                return int(s, 16)
            except ValueError:
                pass

        if s in self.name_to_va:
            return self.name_to_va[s]

        # Case-insensitive search
        for name, va in self.name_to_va.items():
            if name.lower() == s.lower():
                return va

        try:
            return int(s, 16)
        except ValueError:
            raise ValueError(f"Could not resolve procedure or address: '{target}'")

    def va_to_offset(self, va: int) -> int | None:
        """Convert a Virtual Address (VA) to a raw file offset."""
        if self.pe:
            rva = va - self.image_base
            for section in self.pe.sections:
                sec_va = section.VirtualAddress
                sec_vsize = section.Misc_VirtualSize
                sec_rsize = section.SizeOfRawData
                sec_size = max(sec_vsize, sec_rsize)

                if sec_va <= rva < sec_va + sec_size:
                    offset = section.PointerToRawData + (rva - sec_va)
                    if offset < len(self.file_bytes):
                        return offset
            return None

        if self.elf_segments:
            for seg in self.elf_segments:
                if seg["vaddr"] <= va < seg["vaddr"] + seg["filesz"]:
                    offset = seg["offset"] + (va - seg["vaddr"])
                    if 0 <= offset < len(self.file_bytes):
                        return offset

        # Fallback for raw binaries
        if va >= self.image_base:
            offset = va - self.image_base
            if 0 <= offset < len(self.file_bytes):
                return offset
        return None

    def raw_offset_to_va(self, raw_offset: int) -> int | None:
        """Convert a raw file offset to its Virtual Address (VA)."""
        if self.pe:
            for sec in self.pe.sections:
                if sec.PointerToRawData <= raw_offset < sec.PointerToRawData + sec.SizeOfRawData:
                    return self.image_base + sec.VirtualAddress + (raw_offset - sec.PointerToRawData)
            return None

        if self.elf_segments:
            for seg in self.elf_segments:
                if seg["offset"] <= raw_offset < seg["offset"] + seg["filesz"]:
                    return seg["vaddr"] + (raw_offset - seg["offset"])
            return None

        return self.image_base + raw_offset

    def iter_executable_sections(self) -> list[tuple[str, int, bytes]]:
        """Return executable code sections as (name, start_va, bytes) for PE, ELF, or raw fallback."""
        sections_out: list[tuple[str, int, bytes]] = []
        if self.pe:
            for sec in self.pe.sections:
                if bool(sec.Characteristics & 0x20000000):  # IMAGE_SCN_MEM_EXECUTE
                    sec_va = self.image_base + sec.VirtualAddress
                    sec_data = sec.get_data()
                    if sec_data:
                        sec_name = sec.Name.decode("utf-8", errors="ignore").rstrip("\x00")
                        sections_out.append((sec_name or ".text", sec_va, sec_data))
        elif self.elf_sections:
            for sec in self.elf_sections:
                if sec["executable"] and sec["size"] > 0:
                    off = sec["offset"]
                    data = self.file_bytes[off : off + sec["size"]]
                    if data:
                        sections_out.append((sec["name"] or ".text", sec["va"], data))
        elif self.file_bytes:
            sections_out.append(("raw", self.image_base, self.file_bytes[: 4 * 1024 * 1024]))
        return sections_out

    def read_bytes_at_va(self, va: int, length: int) -> bytes:
        """Read a slice of bytes from a virtual address."""
        offset = self.va_to_offset(va)
        if offset is None or offset >= len(self.file_bytes):
            return b""
        return self.file_bytes[offset : offset + length]


# Global session instance
active_session = AnalysisSession()
