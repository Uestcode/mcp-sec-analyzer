"""Multi-Model Antigravity Reverse Proxy for ARTEX-CC Web UI & MCP (127.0.0.1:9400 -> 127.0.0.1:9401).

Injects all Antigravity IDE/CLI (`agy`) models (Gemini 4 Hydrogen/Neon/Argon/Carbon,
Gemini 3.8 Flash, Orchestrator, Antigravity Claude 5.5, GPT-OSS 120B) into ARTEX-CC's
`/api/llm/status` and `/api/llm/settings` while streaming SSE, Web UI assets, and
Streamable HTTP `/mcp` seamlessly from the upstream ARTEX-CC server on `:9401`.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading
import time
from typing import Any

from aiohttp import ClientSession, ClientTimeout, web

UPSTREAM_URL = os.environ.get("ARTEX_UPSTREAM_URL", "http://127.0.0.1:9411")
LISTEN_HOST = os.environ.get("ARTEX_PROXY_LISTEN_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("ARTEX_PROXY_LISTEN_PORT", "9400"))
AGY_BIN = os.environ.get("AGY_BIN") or shutil.which("agy") or str(Path.home() / ".gemini" / "bin" / "agy")
ANTIGRAVITY_CFG = Path.home() / ".local" / "share" / "artex-cc" / "data" / "antigravity-llm.json"

FALLBACK_AGY_MODELS: list[dict[str, str]] = [
    {"id": "gemini-4-hydrogen-high", "label": "Gemini 4 Hydrogen (High)", "group": "Antigravity Gemini 4"},
    {"id": "gemini-4-hydrogen-xhigh", "label": "Gemini 4 Hydrogen (XHigh)", "group": "Antigravity Gemini 4"},
    {"id": "gemini-4-hydrogen-medium", "label": "Gemini 4 Hydrogen (Medium)", "group": "Antigravity Gemini 4"},
    {"id": "gemini-4-hydrogen-low", "label": "Gemini 4 Hydrogen (Low)", "group": "Antigravity Gemini 4"},
    {"id": "gemini-4-neon-high", "label": "Gemini 4 Neon (High)", "group": "Antigravity Gemini 4"},
    {"id": "gemini-4-neon-xhigh", "label": "Gemini 4 Neon (XHigh)", "group": "Antigravity Gemini 4"},
    {"id": "gemini-4-neon-medium", "label": "Gemini 4 Neon (Medium)", "group": "Antigravity Gemini 4"},
    {"id": "gemini-4-neon-low", "label": "Gemini 4 Neon (Low)", "group": "Antigravity Gemini 4"},
    {"id": "gemini-4-argon-high", "label": "Gemini 4 Argon (High)", "group": "Antigravity Gemini 4"},
    {"id": "gemini-4-argon-medium", "label": "Gemini 4 Argon (Medium)", "group": "Antigravity Gemini 4"},
    {"id": "gemini-4-argon-low", "label": "Gemini 4 Argon (Low)", "group": "Antigravity Gemini 4"},
    {"id": "gemini-4-carbon-high", "label": "Gemini 4 Carbon (High)", "group": "Antigravity Gemini 4"},
    {"id": "gemini-4-carbon-medium", "label": "Gemini 4 Carbon (Medium)", "group": "Antigravity Gemini 4"},
    {"id": "gemini-4-carbon-low", "label": "Gemini 4 Carbon (Low)", "group": "Antigravity Gemini 4"},
    {"id": "gemini-pro-orchestrator-neon", "label": "Orchestrator (Neon)", "group": "Antigravity Orchestrator & Flash"},
    {"id": "gemini-pro-orchestrator", "label": "Orchestrator (Carbon)", "group": "Antigravity Orchestrator & Flash"},
    {"id": "gemini-pro-orchestrator-argon", "label": "Orchestrator (Argon)", "group": "Antigravity Orchestrator & Flash"},
    {"id": "gemini-3.8-flash-high", "label": "Gemini 3.8 Flash (High)", "group": "Antigravity Orchestrator & Flash"},
    {"id": "gemini-3.8-flash-medium", "label": "Gemini 3.8 Flash (Medium)", "group": "Antigravity Orchestrator & Flash"},
    {"id": "gemini-3.8-flash-low", "label": "Gemini 3.8 Flash (Low)", "group": "Antigravity Orchestrator & Flash"},
    {"id": "claude-opus-5-5-high", "label": "Antigravity Claude Opus 5.5 (High)", "group": "Antigravity Claude & Open"},
    {"id": "claude-opus-5-5-medium", "label": "Antigravity Claude Opus 5.5 (Medium)", "group": "Antigravity Claude & Open"},
    {"id": "claude-opus-5-5-low", "label": "Antigravity Claude Opus 5.5 (Low)", "group": "Antigravity Claude & Open"},
    {"id": "claude-sonnet-5-5-high", "label": "Antigravity Claude Sonnet 5.5 (High)", "group": "Antigravity Claude & Open"},
    {"id": "claude-sonnet-5-5-medium", "label": "Antigravity Claude Sonnet 5.5 (Medium)", "group": "Antigravity Claude & Open"},
    {"id": "claude-sonnet-5-5-low", "label": "Antigravity Claude Sonnet 5.5 (Low)", "group": "Antigravity Claude & Open"},
    {"id": "gpt-oss-120b-medium", "label": "GPT-OSS 120B (Medium)", "group": "Antigravity Claude & Open"},
]

CLAUDE_NATIVE_MODELS = {
    "opus", "sonnet", "haiku", "fable",
    "claude-mythos-5-2", "claude-mythos-5-1",
    "claude-fable-5-2", "claude-fable-5-1", "claude-fable-5",
    "claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5",
    "claude-opus-5", "claude-sonnet-5",
    "claude-opus-4-8", "claude-opus-4-7", "claude-opus-4-6",
    "claude-sonnet-4-6", "claude-haiku-4-5",
}

_MODELS_CACHE: tuple[float, list[dict[str, str]]] = (0.0, [])
_MODELS_REFRESHING = False


def _refresh_antigravity_models_bg() -> None:
    global _MODELS_CACHE, _MODELS_REFRESHING
    try:
        if not os.path.exists(AGY_BIN):
            return
        res = subprocess.run([AGY_BIN, "models"], capture_output=True, text=True, timeout=12)
        if res.returncode == 0:
            parsed: list[dict[str, str]] = []
            for raw_line in res.stdout.splitlines():
                clean = re.sub(r"\x1b\[[0-9;]*[A-Za-z]|\r", "", raw_line).strip()
                if not clean or "Fetching available models" in clean:
                    continue
                m = re.match(r"^([a-z0-9][a-z0-9._-]+)\s{2,}(.+)$", clean)
                if m:
                    mid, lbl = m.group(1).strip(), m.group(2).strip()
                    parsed.append({"id": mid, "label": lbl, "group": classify_agy_group(mid, lbl)})
            if parsed:
                _MODELS_CACHE = (time.time(), parsed)
    except Exception:
        pass
    finally:
        _MODELS_REFRESHING = False


def classify_agy_group(model_id: str, label: str) -> str:
    if model_id.startswith("gemini-4-"):
        return "Antigravity Gemini 4"
    if "orchestrator" in model_id or "flash" in model_id:
        return "Antigravity Orchestrator & Flash"
    if model_id.startswith("claude-"):
        return "Antigravity Claude 5.5"
    return "Antigravity Open & Extra"


def get_antigravity_models(force: bool = False) -> list[dict[str, str]]:
    global _MODELS_REFRESHING
    now = time.time()
    if not force and _MODELS_CACHE[1] and (now - _MODELS_CACHE[0]) < 300:
        return _MODELS_CACHE[1]

    if not _MODELS_REFRESHING and os.path.exists(AGY_BIN):
        _MODELS_REFRESHING = True
        threading.Thread(target=_refresh_antigravity_models_bg, daemon=True).start()

    return _MODELS_CACHE[1] or FALLBACK_AGY_MODELS


def load_agy_llm_cfg() -> dict[str, Any]:
    # Real Claude is the default backend. The Antigravity/Gemini models are opt-in only:
    # the person must pick one explicitly in the model selector, or set backend="antigravity"
    # in the LLM settings. A native Claude model id is never silently rerouted to Gemini.
    defaults = {
        "backend": "claude",
        "default_model": "",
        "master_model": "",
        "subagent_model": "",
    }
    if ANTIGRAVITY_CFG.exists():
        try:
            saved = json.loads(ANTIGRAVITY_CFG.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                return {**defaults, **saved}
        except Exception:
            pass
    return defaults


def save_agy_llm_cfg(cfg: dict[str, Any]) -> None:
    ANTIGRAVITY_CFG.parent.mkdir(parents=True, exist_ok=True)
    ANTIGRAVITY_CFG.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def build_upstream_headers(req: web.Request) -> dict[str, str]:
    headers: dict[str, str] = {}
    upstream_host = UPSTREAM_URL.split("://", 1)[1]
    for k, v in req.headers.items():
        kl = k.lower()
        if kl in ("host", "content-length", "transfer-encoding", "connection"):
            continue
        if kl == "origin":
            headers["Origin"] = UPSTREAM_URL
            continue
        if kl == "referer":
            headers["Referer"] = v.replace(f"http://{req.host}", UPSTREAM_URL)
            continue
        headers[k] = v
    headers["Host"] = upstream_host
    return headers


async def handle_llm_status(req: web.Request) -> web.Response:
    session: ClientSession = req.app["client"]
    upstream_data: dict[str, Any] = {"backends": [], "models": []}
    try:
        async with session.get(f"{UPSTREAM_URL}/api/llm/status", headers=build_upstream_headers(req)) as resp:
            if resp.status == 200:
                upstream_data = await resp.json()
    except Exception:
        pass

    agy_models = get_antigravity_models()
    agy_available = os.path.exists(AGY_BIN)
    agy_backend = {
        "id": "antigravity",
        "name": "Antigravity IDE & CLI (agy)",
        "available": agy_available,
        "path": AGY_BIN,
        "version": f"Antigravity ({len(agy_models)} modelos Gemini / Orchestrator / Claude / GPT-OSS)",
        "enabled": True,
    }

    existing_backends = upstream_data.get("backends", [])
    existing_models = upstream_data.get("models", [])
    seen_ids = {m["id"] for m in agy_models}
    merged_models = agy_models + [m for m in existing_models if m.get("id") not in seen_ids]

    return web.json_response({
        "backends": [agy_backend] + existing_backends,
        "models": merged_models,
    })


async def handle_llm_settings(req: web.Request) -> web.Response:
    session: ClientSession = req.app["client"]
    if req.method == "GET":
        async with session.get(f"{UPSTREAM_URL}/api/llm/settings", headers=build_upstream_headers(req)) as resp:
            raw = await resp.read()
            if resp.status != 200:
                return web.Response(body=raw, status=resp.status, content_type=resp.content_type)
            data = json.loads(raw)
            agy_cfg = load_agy_llm_cfg()
            if agy_cfg.get("backend") == "antigravity":
                data["backend"] = "antigravity"
                for key in ("default_model", "master_model", "subagent_model"):
                    if agy_cfg.get(key):
                        data[key] = agy_cfg[key]
            return web.json_response(data)

    # PUT /api/llm/settings
    body = await req.json()
    req_backend = body.get("backend", "antigravity")
    agy_cfg = load_agy_llm_cfg()
    agy_cfg["backend"] = req_backend
    for key in ("default_model", "master_model", "subagent_model"):
        if key in body:
            agy_cfg[key] = body[key]
    save_agy_llm_cfg(agy_cfg)

    # Send Claude-validator-compatible payload upstream while keeping wrapup/max_turns/prompts intact
    upstream_body = dict(body)
    upstream_body["backend"] = "claude"
    if upstream_body.get("default_model") not in CLAUDE_NATIVE_MODELS:
        upstream_body["default_model"] = ""
    if upstream_body.get("master_model") not in CLAUDE_NATIVE_MODELS:
        upstream_body["master_model"] = "opus"
    if upstream_body.get("subagent_model") not in CLAUDE_NATIVE_MODELS:
        upstream_body["subagent_model"] = "sonnet"

    async with session.put(
        f"{UPSTREAM_URL}/api/llm/settings",
        json=upstream_body,
        headers=build_upstream_headers(req),
    ) as resp:
        raw = await resp.read()
        if resp.status != 200:
            return web.Response(body=raw, status=resp.status, content_type=resp.content_type)
        data = json.loads(raw)
        if req_backend == "antigravity":
            data["backend"] = "antigravity"
            for key in ("default_model", "master_model", "subagent_model"):
                if agy_cfg.get(key):
                    data[key] = agy_cfg[key]
        return web.json_response(data)


async def proxy_all(req: web.Request) -> web.StreamResponse:
    session: ClientSession = req.app["client"]
    target_url = f"{UPSTREAM_URL}{req.rel_url}"
    headers = build_upstream_headers(req)

    body_bytes: bytes | None = None
    if req.can_read_body:
        body_bytes = await req.read()

    # Inject Antigravity default_model when creating a new conversation with empty model
    if req.method == "POST" and req.path == "/api/conversations" and body_bytes:
        try:
            payload = json.loads(body_bytes)
            if isinstance(payload, dict) and not payload.get("model"):
                agy_cfg = load_agy_llm_cfg()
                if agy_cfg.get("backend") == "antigravity":
                    payload["model"] = agy_cfg.get("default_model") or "gemini-4-hydrogen-high"
                    body_bytes = json.dumps(payload).encode("utf-8")
        except Exception:
            pass

    timeout = ClientTimeout(total=None, sock_connect=10, sock_read=None)
    async with session.request(
        req.method,
        target_url,
        headers=headers,
        data=body_bytes,
        allow_redirects=False,
        timeout=timeout,
    ) as resp:
        resp_headers: dict[str, str] = {}
        for k, v in resp.headers.items():
            kl = k.lower()
            if kl in ("transfer-encoding", "content-encoding", "content-length", "connection"):
                continue
            resp_headers[k] = v

        ctype = resp.headers.get("Content-Type", "")
        if "text/event-stream" in ctype or req.path == "/api/events" or req.path.endswith("/events"):
            stream_resp = web.StreamResponse(status=resp.status, headers=resp_headers)
            await stream_resp.prepare(req)
            try:
                async for chunk in resp.content.iter_any():
                    await stream_resp.write(chunk)
            except (asyncio.CancelledError, ConnectionResetError):
                pass
            return stream_resp

        data = await resp.read()
        return web.Response(body=data, status=resp.status, headers=resp_headers)


async def create_proxy_app() -> web.Application:
    app = web.Application(client_max_size=64 * 1024 * 1024)
    session = ClientSession()
    app["client"] = session

    async def _cleanup(_app: web.Application) -> None:
        await session.close()

    app.on_cleanup.append(_cleanup)
    app.router.add_get("/api/llm/status", handle_llm_status)
    app.router.add_route("GET", "/api/llm/settings", handle_llm_settings)
    app.router.add_route("PUT", "/api/llm/settings", handle_llm_settings)
    app.router.add_route("*", "/{tail:.*}", proxy_all)
    return app


def main() -> None:
    web.run_app(create_proxy_app(), host=LISTEN_HOST, port=LISTEN_PORT, print=None)


if __name__ == "__main__":
    main()