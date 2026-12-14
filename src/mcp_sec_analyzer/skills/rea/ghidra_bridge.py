"""Bridge module for optional Ghidra Headless integration."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
from typing import Any


def find_java_home() -> Path | None:
    """Locate JAVA_HOME from environment, PATH, or portable ~/.local/share/jdk21."""
    env_java = os.environ.get("JAVA_HOME")
    if env_java and (Path(env_java) / "bin" / "java").exists():
        return Path(env_java)
    which_java = shutil.which("java")
    if which_java:
        return Path(which_java).resolve().parent.parent
    portable = Path.home() / ".local" / "share" / "jdk21"
    if (portable / "bin" / "java").exists():
        return portable
    return None


def find_ghidra_headless() -> Path | None:
    """Locate analyzeHeadless executable in environment variables, portable ~/.local/share/ghidra, or system PATH."""
    env_vars = ["GHIDRA_HOME", "GHIDRA_INSTALL_DIR", "GHIDRA_PATH"]
    candidates_roots = [Path(os.environ[v]) for v in env_vars if os.environ.get(v)]
    candidates_roots.extend([
        Path.home() / ".local" / "share" / "ghidra",
        Path("/opt/ghidra"),
    ])

    names = (
        ("support/analyzeHeadless.bat", "analyzeHeadless.bat", "support/analyzeHeadless", "analyzeHeadless")
        if os.name == "nt"
        else ("support/analyzeHeadless", "analyzeHeadless", "support/analyzeHeadless.bat", "analyzeHeadless.bat")
    )
    for base in candidates_roots:
        for rel in names:
            candidate = base / rel
            if candidate.exists():
                return candidate

    which_headless = shutil.which("analyzeHeadless") or shutil.which("analyzeHeadless.bat")
    if which_headless:
        return Path(which_headless)

    return None


def check_ghidra_status() -> dict[str, Any]:
    """Check whether Ghidra Headless and Java are configured and operational."""
    headless_path = find_ghidra_headless()
    java_home = find_java_home()
    if not headless_path:
        return {
            "ghidra_installed": False,
            "java_installed": bool(java_home),
            "status": "Ghidra not detected in GHIDRA_HOME, ~/.local/share/ghidra, or system PATH",
            "fallback_engine": "Native Capstone + Internal Pseudocode Engine active (Zero-latency fast path)",
            "setup_guide": "To enable Ghidra, install Ghidra and set environment variable GHIDRA_HOME=<path_to_ghidra>",
        }

    return {
        "ghidra_installed": True,
        "java_installed": bool(java_home),
        "java_home": str(java_home) if java_home else None,
        "headless_path": str(headless_path),
        "status": "Ghidra Headless is installed and ready" if java_home else "Ghidra Headless found, awaiting JDK",
    }
