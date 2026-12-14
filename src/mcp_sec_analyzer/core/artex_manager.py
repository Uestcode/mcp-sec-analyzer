"""Process, PostgreSQL, and MCP Bridge Manager for ARTEX-CC Pentest Platform."""

from __future__ import annotations

import glob
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import time
from typing import Any
import urllib.error
import urllib.request

from .artex_antigravity_proxy import AGY_BIN, get_antigravity_models, load_agy_llm_cfg

HOME_DIR = Path.home()
ARTEX_BIN = Path(os.environ.get("ARTEX_BIN") or (HOME_DIR / ".local" / "bin" / "artex-cc"))
CLAUDE_BRIDGE_BIN = HOME_DIR / ".local" / "bin" / "artex-claude-agy-bridge"
ARTEX_MCP_SCRIPT = HOME_DIR / ".local" / "bin" / "artex-cc-mcp"
ARTEX_SHARE = HOME_DIR / ".local" / "share" / "artex-cc"
PG_HOME = ARTEX_SHARE / "postgres"
PG_DATA = ARTEX_SHARE / "pgdata"
PG_LOG = ARTEX_SHARE / "postgres.log"
ARTEX_DATA = ARTEX_SHARE / "data"
ARTEX_LOG = ARTEX_SHARE / "artex-web.log"
ARTEX_PROXY_LOG = ARTEX_SHARE / "artex-antigravity-proxy.log"

PG_HOST = "127.0.0.1"
PG_PORT = 5433
PG_DSN = f"postgres://ccartex@{PG_HOST}:{PG_PORT}/ccartex?sslmode=disable"

WEB_HOST = "127.0.0.1"
WEB_PORT = 9400
UPSTREAM_WEB_PORT = 9411
PROXY_HOST = "127.0.0.1"
PROXY_PORT = 8788

_TOOLS_CACHE: list[dict[str, Any]] | None = None


def is_port_open(host: str, port: int, timeout: float = 0.4) -> bool:
    """Return True if a TCP socket is listening on host:port."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _find_pg_ctl() -> Path | None:
    """Locate pg_ctl in portable ~/.local/share/artex-cc/postgres, system PostgreSQL dirs, or PATH."""
    portable = PG_HOME / "bin" / "pg_ctl"
    if portable.exists():
        return portable
    for cand in sorted(glob.glob("/usr/lib/postgresql/*/bin/pg_ctl"), reverse=True):
        if Path(cand).exists():
            return Path(cand)
    which_pg = shutil.which("pg_ctl")
    return Path(which_pg) if which_pg else None


def ensure_postgres() -> dict[str, Any]:
    """Start the portable PostgreSQL 16.16 instance if it is not already running."""
    if is_port_open(PG_HOST, PG_PORT):
        return {"running": True, "already_running": True, "port": PG_PORT}

    pg_ctl = _find_pg_ctl()
    if not pg_ctl or not PG_DATA.exists():
        return {"running": False, "error": "PostgreSQL não inicializado em ~/.local/share/artex-cc. Execute ./scripts/install_artex.sh."}

    env = os.environ.copy()
    if (PG_HOME / "lib").exists():
        env["LD_LIBRARY_PATH"] = f"{PG_HOME / 'lib'}:{env.get('LD_LIBRARY_PATH', '')}".rstrip(":")

    try:
        subprocess.run(
            [
                str(pg_ctl),
                "-D",
                str(PG_DATA),
                "-l",
                str(PG_LOG),
                "-o",
                f"-h {PG_HOST} -p {PG_PORT} -k {ARTEX_SHARE}",
                "start",
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=10,
        )
    except Exception as e:
        return {"running": False, "error": str(e)}

    for _ in range(20):
        if is_port_open(PG_HOST, PG_PORT):
            return {"running": True, "already_running": False, "port": PG_PORT}
        time.sleep(0.25)

    return {"running": False, "error": f"PostgreSQL não subiu na porta {PG_PORT}."}


def ensure_artex_web() -> dict[str, Any]:
    """Ensure PostgreSQL, ARTEX-CC upstream (:9401 + proxy :8788), and Antigravity multi-model proxy (:9400) are running."""
    if not ARTEX_BIN.exists():
        return {"running": False, "error": f"Binário artex-cc não encontrado em {ARTEX_BIN}"}

    pg_res = ensure_postgres()
    if not pg_res.get("running"):
        return {"running": False, "postgres": pg_res, "error": pg_res.get("error", "PostgreSQL offline")}

    # If both proxy (:9400) and upstream (:9401) are up, everything is already healthy
    if is_port_open(WEB_HOST, WEB_PORT) and is_port_open(WEB_HOST, UPSTREAM_WEB_PORT):
        return {
            "running": True,
            "already_running": True,
            "web_url": f"http://{WEB_HOST}:{WEB_PORT}",
            "proxy_url": f"http://{PROXY_HOST}:{PROXY_PORT}" if is_port_open(PROXY_HOST, PROXY_PORT) else None,
            "antigravity_enabled": os.path.exists(AGY_BIN),
            "postgres": pg_res,
        }

    # If legacy raw artex-cc bound :9400 directly without :9401 proxy split, restart cleanly
    if is_port_open(WEB_HOST, WEB_PORT) and not is_port_open(WEB_HOST, UPSTREAM_WEB_PORT):
        stop_artex_web()

    ARTEX_DATA.mkdir(parents=True, exist_ok=True)
    if not is_port_open(WEB_HOST, UPSTREAM_WEB_PORT):
        proxy_arg = "127.0.0.1:0" if is_port_open(PROXY_HOST, PROXY_PORT) else f"{PROXY_HOST}:{PROXY_PORT}"
        log_handle = ARTEX_LOG.open("a", encoding="utf-8")
        try:
            subprocess.Popen(
                [
                    str(ARTEX_BIN),
                    "serve",
                    "--listen",
                    f"{WEB_HOST}:{UPSTREAM_WEB_PORT}",
                    "--pg",
                    PG_DSN,
                    "--data",
                    str(ARTEX_DATA),
                    "--proxy",
                    proxy_arg,
                    "--web",
                    *(["--claude-bin", str(CLAUDE_BRIDGE_BIN)] if CLAUDE_BRIDGE_BIN.exists() else []),
                ],
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        except Exception as e:
            return {"running": False, "error": f"Falha ao iniciar artex-cc: {e}"}

        for _ in range(30):
            if is_port_open(WEB_HOST, UPSTREAM_WEB_PORT):
                break
            time.sleep(0.25)

    if not is_port_open(WEB_HOST, UPSTREAM_WEB_PORT):
        return {"running": False, "error": f"ARTEX-CC upstream não respondeu na porta {UPSTREAM_WEB_PORT}."}

    # Start the Antigravity Multi-Model reverse proxy on :9400 -> :9401
    if not is_port_open(WEB_HOST, WEB_PORT):
        proxy_log = ARTEX_PROXY_LOG.open("a", encoding="utf-8")
        env = os.environ.copy()
        src_dir = str(Path(__file__).resolve().parents[2])
        env["PYTHONPATH"] = f"{src_dir}:{env.get('PYTHONPATH', '')}".rstrip(":")
        env["ARTEX_UPSTREAM_URL"] = f"http://{WEB_HOST}:{UPSTREAM_WEB_PORT}"
        env["ARTEX_PROXY_LISTEN_HOST"] = WEB_HOST
        env["ARTEX_PROXY_LISTEN_PORT"] = str(WEB_PORT)
        try:
            subprocess.Popen(
                [sys.executable, "-m", "mcp_sec_analyzer.core.artex_antigravity_proxy"],
                env=env,
                stdout=proxy_log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        except Exception as e:
            return {"running": False, "error": f"Falha ao iniciar proxy Antigravity (:9400): {e}"}

        for _ in range(30):
            if is_port_open(WEB_HOST, WEB_PORT):
                break
            time.sleep(0.2)

    if is_port_open(WEB_HOST, WEB_PORT):
        return {
            "running": True,
            "already_running": False,
            "web_url": f"http://{WEB_HOST}:{WEB_PORT}",
            "proxy_url": f"http://{PROXY_HOST}:{PROXY_PORT}" if is_port_open(PROXY_HOST, PROXY_PORT) else None,
            "antigravity_enabled": os.path.exists(AGY_BIN),
            "postgres": pg_res,
        }

    return {"running": False, "error": f"ARTEX-CC Web UI/Proxy não respondeu na porta {WEB_PORT}."}


def stop_artex_web() -> dict[str, Any]:
    """Terminate running ARTEX-CC server and Antigravity reverse proxy processes cleanly."""
    stopped_pids: list[int] = []
    for pattern in (
        f"artex-cc serve --listen {WEB_HOST}:{UPSTREAM_WEB_PORT}",
        f"artex-cc serve --listen {WEB_HOST}:{WEB_PORT}",
        "mcp_sec_analyzer.core.artex_antigravity_proxy",
    ):
        try:
            res = subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True, check=False)
            for line in res.stdout.splitlines():
                line = line.strip()
                if line.isdigit():
                    pid = int(line)
                    if pid not in stopped_pids:
                        os.kill(pid, signal.SIGTERM)
                        stopped_pids.append(pid)
        except Exception:
            pass

    time.sleep(0.4)
    return {
        "stopped": True,
        "pids": stopped_pids,
        "web_running": is_port_open(WEB_HOST, WEB_PORT),
    }


def _read_mcp_token() -> str:
    token_file = ARTEX_DATA / "mcp-token"
    if token_file.exists():
        return token_file.read_text(encoding="utf-8").strip()
    return ""


def get_artex_tools(force_refresh: bool = False) -> list[dict[str, Any]]:
    """Load the 69 ARTEX-CC MCP tool schemas via `artex-cc tools --json`."""
    global _TOOLS_CACHE
    if _TOOLS_CACHE is not None and not force_refresh:
        return _TOOLS_CACHE

    if not ARTEX_BIN.exists():
        return []

    try:
        res = subprocess.run(
            [str(ARTEX_BIN), "tools", "--json"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        data = json.loads(res.stdout)
        if isinstance(data, list):
            _TOOLS_CACHE = data
            return data
    except Exception:
        pass
    return _TOOLS_CACHE or []


def call_artex_mcp_tool(tool_name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    """Invoke an ARTEX-CC tool over Streamable HTTP JSON-RPC (`http://127.0.0.1:9400/mcp`)."""
    web_state = ensure_artex_web()
    if not web_state.get("running"):
        return {"error": web_state.get("error", "ARTEX-CC offline")}

    token = _read_mcp_token()
    mcp_url = f"http://{WEB_HOST}:{WEB_PORT}/mcp"

    def _post(payload: dict[str, Any], session_id: str | None = None) -> tuple[str | None, str]:
        req = urllib.request.Request(mcp_url, data=json.dumps(payload).encode("utf-8"), method="POST")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", "application/json, text/event-stream")
        if session_id:
            req.add_header("Mcp-Session-Id", session_id)
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.headers.get("Mcp-Session-Id"), resp.read().decode("utf-8", errors="replace")

    try:
        sid, _ = _post(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "cybershield-mcp-hub", "version": "3.1.0"},
                },
            }
        )
        _post({"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
        _, raw_call = _post(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments or {}},
            },
            sid,
        )

        # Handle both pure JSON and SSE (`data: {...}`) responses
        body = raw_call.strip()
        if body.startswith("event:") or "\ndata:" in body or body.startswith("data:"):
            data_lines = [ln[5:].strip() for ln in body.splitlines() if ln.startswith("data:")]
            body = data_lines[-1] if data_lines else body

        rpc = json.loads(body)
        if "error" in rpc:
            return {"error": rpc["error"].get("message", str(rpc["error"])), "rpc_error": rpc["error"]}

        result = rpc.get("result", {})
        content = result.get("content", [])
        is_error = bool(result.get("isError", False))

        parsed_payload: Any = result
        raw_text = ""
        if content and isinstance(content, list) and isinstance(content[0], dict):
            raw_text = content[0].get("text", "")
            try:
                parsed_payload = json.loads(raw_text)
            except Exception:
                parsed_payload = raw_text

        return {
            "tool": tool_name,
            "success": not is_error,
            "is_error": is_error,
            "data": parsed_payload,
            "raw_text": raw_text,
        }
    except urllib.error.HTTPError as he:
        err_body = he.read().decode("utf-8", errors="replace")
        return {"error": f"HTTP {he.code} ao chamar {tool_name}: {err_body}"}
    except Exception as e:
        return {"error": f"Falha MCP HTTP em {tool_name}: {e}"}


def get_artex_status() -> dict[str, Any]:
    """Return full status for ARTEX-CC binary, Postgres, Web UI, Proxy, CA cert, and active graph overview."""
    installed = ARTEX_BIN.exists()
    version_info: dict[str, Any] = {}
    if installed:
        try:
            ver = subprocess.run([str(ARTEX_BIN), "version", "--json"], capture_output=True, text=True, timeout=5)
            if ver.returncode == 0:
                version_info = json.loads(ver.stdout)
        except Exception:
            pass

    pg_up = is_port_open(PG_HOST, PG_PORT)
    web_up = is_port_open(WEB_HOST, WEB_PORT)
    proxy_up = is_port_open(PROXY_HOST, PROXY_PORT)

    ca_cert = ARTEX_DATA / "traffic" / "_ca" / "mitmproxy-ca-cert.pem"
    token = _read_mcp_token()
    artex_meta: dict[str, Any] = {}
    artex_json = ARTEX_DATA / ".artex.json"
    if artex_json.exists():
        try:
            artex_meta = json.loads(artex_json.read_text(encoding="utf-8"))
        except Exception:
            pass

    overview: dict[str, Any] | None = None
    if web_up:
        res = call_artex_mcp_tool("graph_overview", {})
        if res.get("success") and isinstance(res.get("data"), dict):
            overview = res["data"]

    tools = get_artex_tools()
    agy_models = get_antigravity_models()
    agy_cfg = load_agy_llm_cfg()

    return {
        "installed": installed,
        "binary_path": str(ARTEX_BIN),
        "mcp_script_path": str(ARTEX_MCP_SCRIPT),
        "version": version_info.get("version", "0.9.0" if installed else None),
        "build_info": version_info,
        "postgres_running": pg_up,
        "postgres_port": PG_PORT,
        "web_running": web_up,
        "upstream_running": is_port_open(WEB_HOST, UPSTREAM_WEB_PORT),
        "web_url": f"http://{WEB_HOST}:{WEB_PORT}",
        "proxy_running": proxy_up,
        "proxy_url": f"http://{PROXY_HOST}:{PROXY_PORT}",
        "mcp_http_url": f"http://{WEB_HOST}:{WEB_PORT}/mcp",
        "mcp_token": token,
        "ca_cert_path": str(ca_cert),
        "ca_cert_exists": ca_cert.exists(),
        "data_dir": str(ARTEX_DATA),
        "total_tools": len(tools),
        "antigravity_connected": os.path.exists(AGY_BIN),
        "antigravity_models_count": len(agy_models),
        "antigravity_models": agy_models,
        "antigravity_llm_config": agy_cfg,
        "ide_session_connected": bool(os.environ.get("ANTIGRAVITY_LS_ADDRESS") and os.environ.get("ANTIGRAVITY_CSRF_TOKEN")),
        "artex_meta": artex_meta,
        "overview": overview,
        "mcp_configs": {
            "stdio": {
                "mcpServers": {
                    "artex-cc": {
                        "command": str(ARTEX_MCP_SCRIPT),
                        "args": [],
                    }
                }
            },
            "http": {
                "mcpServers": {
                    "artex-cc": {
                        "type": "http",
                        "url": f"http://{WEB_HOST}:{WEB_PORT}/mcp",
                        "headers": {
                            "Authorization": f"Bearer {token or '<token>'}"
                        },
                    }
                }
            },
        },
    }


def run_antigravity_pentest_prompt(
    prompt: str,
    model: str = "gemini-4-hydrogen-high",
    conversation_id: str | None = None,
    mode: str = "cli",
) -> dict[str, Any]:
    """Execute an ARTEX-CC security assessment prompt using Antigravity CLI (`agy`) or open a live Antigravity IDE conversation."""
    if not prompt.strip():
        return {"error": "Prompt não pode ser vazio."}

    ensure_artex_web()
    sanitized = prompt

    # Mode 'ide': Create a visible conversation directly in Antigravity IDE (if LS address/CSRF available)
    if mode == "ide":
        ls_addr = os.environ.get("ANTIGRAVITY_LS_ADDRESS")
        csrf = os.environ.get("ANTIGRAVITY_CSRF_TOKEN")
        project_id = os.environ.get("ANTIGRAVITY_PROJECT_ID")
        if ls_addr and csrf:
            payload: dict[str, Any] = {
                "title": f"ARTEX-CC: {sanitized[:48]}",
                "model": model,
                "tags": ["artex-cc", "security-assessment"],
                "prompt": [{
                    "text": (
                        f"{sanitized}\n\n"
                        "Use the 'artex-cc' MCP server tools via call_mcp_tool (e.g. graph_overview, insert_assets, "
                        "add_intent, record_fact, report_finding, traffic_search) to track the engagement live."
                    )
                }],
            }
            if project_id:
                payload["projectId"] = project_id
            req = urllib.request.Request(
                f"http://{ls_addr}/product.v1.ConversationService/CreateConversation",
                data=json.dumps(payload).encode("utf-8"),
                method="POST",
            )
            req.add_header("Content-Type", "application/json")
            req.add_header("Connect-Protocol-Version", "1")
            req.add_header("x-antigravity-csrf-token", csrf)
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    conv_data = json.loads(resp.read().decode("utf-8"))
                    return {
                        "success": True,
                        "mode": "ide",
                        "model": model,
                        "conversation_id": conv_data.get("conversation", {}).get("id"),
                        "conversation": conv_data.get("conversation"),
                        "response": "✅ Nova conversa iniciada diretamente no Antigravity IDE com o modelo selecionado e conectada ao MCP 'artex-cc'!",
                    }
            except Exception as e:
                return {"error": f"Falha ao criar conversa no Antigravity IDE: {e}"}
        return {"error": "Sessão LS do Antigravity IDE não detectada nas variáveis de ambiente; use o modo Direto (agy CLI)."}

    # Mode 'cli': Execute directly via `agy` binary with the chosen Antigravity model
    if not os.path.exists(AGY_BIN):
        return {"error": f"Binário Antigravity CLI não encontrado em {AGY_BIN}"}

    full_prompt = (
        f"{sanitized}\n\n"
        "Note: Invoke ARTEX-CC MCP tools via call_mcp_tool with ServerName='artex-cc' when reading or updating the engagement graph."
    )
    cmd = [
        AGY_BIN,
        f"--print={full_prompt}",
        "--output-format", "json",
        "--model", model,
        "--dangerously-skip-permissions",
    ]
    if conversation_id:
        cmd.extend(["--conversation", conversation_id])

    start_ts = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        dur_ms = round((time.perf_counter() - start_ts) * 1000, 2)
        out = proc.stdout.strip()
        if out.startswith("{"):
            parsed = json.loads(out)
            res = parsed.get("result", parsed)
            return {
                "success": res.get("status") != "ERROR" and proc.returncode == 0,
                "mode": "cli",
                "model": model,
                "conversation_id": res.get("conversation_id") or parsed.get("conversation_id"),
                "response": res.get("response", out),
                "usage": res.get("usage"),
                "duration_ms": dur_ms,
                "error": res.get("error"),
            }
        return {
            "success": proc.returncode == 0,
            "mode": "cli",
            "model": model,
            "response": out or proc.stderr.strip(),
            "duration_ms": dur_ms,
        }
    except subprocess.TimeoutExpired:
        return {"error": "Tempo limite (180s) excedido ao aguardar resposta do modelo Antigravity."}
    except Exception as e:
        return {"error": f"Erro ao executar modelo Antigravity: {e}"}
