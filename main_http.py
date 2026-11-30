"""Entrypoint HTTP (streamable-http) do mcp-sec-analyzer, para o chat do ARTEX-CC."""

import sys
from pathlib import Path

src_path = Path(__file__).resolve().parent / "src"
if str(src_path) not in sys.path:
    sys.path.insert(0, str(src_path))

from mcp_sec_analyzer.server import server

if __name__ == "__main__":
    server.run(transport="streamable-http", host="127.0.0.1", port=9401)
