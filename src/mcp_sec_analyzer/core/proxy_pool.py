"""
Rotating Proxies Pool Management for Load & Stress Testing.

Provides proxy pool rotation (Round-Robin, Rotating Gateway, and Tor SOCKS5),
connectivity diagnostics, and IP reflection verification for distributed load tests.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
import re
from typing import Any
import urllib.parse

logger = logging.getLogger("mcp_sec_analyzer.core.proxy_pool")

CONFIG_PATH = Path(".mcp_memory") / "proxy_pool_config.json"

DEFAULT_CONFIG: dict[str, Any] = {
    "enabled": False,
    "rotation_mode": "round_robin",  # "round_robin", "rotating_gateway", "tor_socks5"
    "gateway_url": "",
    "proxies": [],
    "last_tested": None,
    "last_status": "untested",
    "detected_ips": [],
    "active_count": 0,
}


def normalize_single_proxy(proxy_str: str) -> str:
    """Normalize a proxy string into a clean URL (e.g. http://ip:port or socks5h://...)."""
    clean = proxy_str.strip()
    if not clean:
        return ""
    if not clean.startswith(("http://", "https://", "socks5://", "socks5h://", "socks4://")):
        clean = f"http://{clean}"
    return clean


def parse_proxy_list(raw_input: str | list[str]) -> list[str]:
    """Parse raw multiline or comma-separated proxy strings into normalized proxy URLs."""
    if isinstance(raw_input, list):
        items = raw_input
    else:
        # Split by newlines, commas, or semicolons
        items = re.split(r"[\r\n,;]+", str(raw_input or ""))

    results = []
    for item in items:
        n = normalize_single_proxy(item)
        if n and n not in results:
            results.append(n)
    return results


def load_proxy_pool_config() -> dict[str, Any]:
    """Load persisted proxy pool configuration or default."""
    if CONFIG_PATH.exists():
        try:
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            merged = {**DEFAULT_CONFIG, **data}
            merged["active_count"] = len(merged.get("proxies", []))
            return merged
        except Exception as e:
            logger.warning(f"Error reading proxy pool config: {e}. Using defaults.")
    return dict(DEFAULT_CONFIG)


def save_proxy_pool_config(config: dict[str, Any]) -> None:
    """Save proxy pool configuration to disk."""
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    try:
        config["active_count"] = len(config.get("proxies", []))
        CONFIG_PATH.write_text(json.dumps(config, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception as e:
        logger.error(f"Failed to persist proxy pool config: {e}")


def is_proxy_pool_enabled() -> bool:
    """Return whether the proxy pool is currently enabled."""
    cfg = load_proxy_pool_config()
    return bool(cfg.get("enabled", False))


def configure_proxy_pool(
    enabled: bool = True,
    proxies: list[str] | str = "",
    rotation_mode: str = "round_robin",
    gateway_url: str = "",
) -> dict[str, Any]:
    """Configure and toggle the rotating proxy pool."""
    cfg = load_proxy_pool_config()
    parsed_list = parse_proxy_list(proxies) if proxies else cfg.get("proxies", [])
    clean_gateway = normalize_single_proxy(gateway_url) if gateway_url else cfg.get("gateway_url", "")

    cfg["enabled"] = bool(enabled)
    cfg["rotation_mode"] = rotation_mode if rotation_mode in ("round_robin", "rotating_gateway", "tor_socks5") else "round_robin"
    cfg["proxies"] = parsed_list
    cfg["gateway_url"] = clean_gateway
    cfg["active_count"] = len(parsed_list)

    save_proxy_pool_config(cfg)
    status_str = "LIGADO" if enabled else "DESLIGADO"

    return {
        "status": "success",
        "enabled": enabled,
        "rotation_mode": cfg["rotation_mode"],
        "proxies_count": len(parsed_list),
        "gateway_url": clean_gateway,
        "message": f"Pool de Proxies Rotativos {status_str}! ({len(parsed_list)} proxies configurados no modo '{cfg['rotation_mode']}').",
    }


def get_proxy_for_iteration(iteration: int, override_pool: list[str] | None = None) -> str | None:
    """
    Get the assigned proxy URL for a given session / iteration.
    Returns None if proxy pool is disabled and no override is provided.
    """
    if override_pool:
        clean_override = parse_proxy_list(override_pool)
        if clean_override:
            return clean_override[(iteration - 1) % len(clean_override)]

    cfg = load_proxy_pool_config()
    if not cfg.get("enabled", False):
        return None

    mode = cfg.get("rotation_mode", "round_robin")
    if mode == "tor_socks5":
        return "socks5h://127.0.0.1:9050"

    if mode == "rotating_gateway":
        gw = cfg.get("gateway_url", "")
        return gw if gw else None

    # round_robin mode across proxy list
    proxies = cfg.get("proxies", [])
    if not proxies:
        return None

    return proxies[(iteration - 1) % len(proxies)]


def test_proxy_connectivity(proxy_url: str, timeout: float = 6.0) -> dict[str, Any]:
    """Test a single proxy and reflect its public exit IP with intelligent diagnosis."""
    import socket
    import urllib.parse
    import requests

    norm = normalize_single_proxy(proxy_url)
    parsed = urllib.parse.urlparse(norm)
    host = parsed.hostname or ""
    port = parsed.port or (1080 if "socks" in parsed.scheme else 8080)

    # 1. Pre-check: is it a dummy private IP or unreachable host?
    is_dummy_rfc1918 = host.startswith(("10.", "192.168.")) or (
        host.startswith("172.") and len(host.split(".")) > 1 and host.split(".")[1].isdigit() and 16 <= int(host.split(".")[1]) <= 31
    )
    is_localhost = host in ("127.0.0.1", "localhost", "::1")

    # Fast TCP socket pre-check to prevent long connection hangs
    if host:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(min(2.5, timeout))
            conn_res = s.connect_ex((host, port))
            s.close()
            if conn_res != 0:
                if is_dummy_rfc1918:
                    msg = f"Inalcançável: O IP '{host}:{port}' é apenas um exemplo ilustrativo (rede privada). Insira proxies públicos ou corporativos reais."
                elif is_localhost:
                    msg = f"Inacessível: Nenhum serviço proxy ativo na porta local {port}. Se desejar usar Tor, abra o Tor Browser (porta 9150) ou inicie o daemon Tor."
                else:
                    msg = f"Host ou porta {host}:{port} inacessível (conexão recusada ou timeout)."
                return {
                    "proxy": norm,
                    "status": "offline",
                    "connected": False,
                    "exit_ip": None,
                    "error": f"Socket connect error (code {conn_res})",
                    "message": msg,
                }
        except Exception as se:
            if is_dummy_rfc1918:
                return {
                    "proxy": norm,
                    "status": "offline",
                    "connected": False,
                    "exit_ip": None,
                    "error": str(se),
                    "message": f"IP fictício de exemplo ({host}): Não há servidor proxy ativo neste endereço.",
                }

    # 2. Probe IP reflection services via the proxy
    proxies = {"http": norm, "https": norm}
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}

    probe_urls = [
        "https://api.ipify.org?format=json",
        "https://check.torproject.org/api/ip",
        "https://ifconfig.me/ip",
    ]

    last_err = ""
    for test_url in probe_urls:
        try:
            resp = requests.get(test_url, proxies=proxies, timeout=timeout, headers=headers)
            if resp.status_code == 200:
                body_text = resp.text.strip()
                ip = ""
                try:
                    ip = resp.json().get("ip") or resp.json().get("IP") or ""
                except Exception:
                    import re
                    m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", body_text)
                    if m:
                        ip = m.group(0)
                if ip:
                    return {
                        "proxy": norm,
                        "status": "online",
                        "connected": True,
                        "exit_ip": ip,
                        "latency_ms": round(resp.elapsed.total_seconds() * 1000, 1),
                        "message": f"Conectado com sucesso! IP de saída: {ip}",
                    }
        except Exception as e:
            last_err = str(e)
            continue

    return {
        "proxy": norm,
        "status": "offline",
        "connected": False,
        "exit_ip": None,
        "error": last_err or "Falha de conexão com os serviços de reflexão de IP",
        "message": f"Falha ao validar saída do proxy: {last_err[:160]}",
    }


def test_proxy_pool(
    proxy_list: list[str] | None = None,
    rotation_mode: str = "",
    gateway_url: str = "",
    max_to_test: int = 5,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Test connectivity of proxies in the pool and report active exit IPs."""
    cfg = load_proxy_pool_config()
    eff_mode = rotation_mode or cfg.get("rotation_mode", "round_robin")
    eff_list = parse_proxy_list(proxy_list) if proxy_list is not None else cfg.get("proxies", [])
    eff_gateway = normalize_single_proxy(gateway_url) if gateway_url else cfg.get("gateway_url", "")

    targets = []
    if eff_mode == "tor_socks5":
        targets = ["socks5h://127.0.0.1:9050"]
    elif eff_mode == "rotating_gateway":
        if eff_gateway:
            targets = [eff_gateway]
    else:
        targets = eff_list[:max_to_test]

    if not targets:
        return {
            "success": False,
            "tested_count": 0,
            "online_count": 0,
            "detected_ips": [],
            "results": [],
            "message": "Nenhum proxy informado para testar.",
        }

    results = []
    detected_ips = []
    online_count = 0

    for p in targets:
        r = test_proxy_connectivity(p, timeout=timeout)
        results.append(r)
        if r["connected"] and r["exit_ip"]:
            online_count += 1
            if r["exit_ip"] not in detected_ips:
                detected_ips.append(r["exit_ip"])

    cfg["last_tested"] = results
    cfg["last_status"] = "online" if online_count > 0 else "offline"
    cfg["detected_ips"] = detected_ips
    save_proxy_pool_config(cfg)

    return {
        "success": online_count > 0,
        "tested_count": len(results),
        "online_count": online_count,
        "detected_ips": detected_ips,
        "results": results,
        "message": (
            f"Diagnóstico concluído: {online_count}/{len(results)} proxies online. "
            f"IPs de saída detectados: {', '.join(detected_ips) if detected_ips else 'Nenhum'}"
        ),
    }

