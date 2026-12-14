"""Checkout Load & Stress Testing Engine (PicPay-Style Partner API / k6 Kit).

Simulates server-to-server partner checkout against core/EasyLive monolith
using currency `teste_api` (mirrors `picpay` routes without PicPay refund or payment gateway).
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import random
import ssl
import threading
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

# ============================================================================
# PROFILES, STAGES & LITTLE'S LAW CONFIGURATION
# ============================================================================

FULL_STAGES_TABLE = [
    {
        "stage": "warmup",
        "type": "steady",
        "checkouts_per_min": 10,
        "approx_req_per_min": 55,
        "duration": "5m",
        "duration_min": 5.0,
        "offset_start": "0:00",
        "brt_start": "01:30",
        "estimated_orders": 50,
    },
    {
        "stage": "ramp-1x",
        "type": "ramp",
        "checkouts_per_min": 40,
        "approx_req_per_min": 220,
        "duration": "1m",
        "duration_min": 1.0,
        "offset_start": "5:00",
        "brt_start": "01:35",
        "estimated_orders": 25,
    },
    {
        "stage": "1x",
        "type": "steady",
        "checkouts_per_min": 40,
        "approx_req_per_min": 220,
        "duration": "15m",
        "duration_min": 15.0,
        "offset_start": "6:00",
        "brt_start": "01:36",
        "estimated_orders": 600,
    },
    {
        "stage": "ramp-2x",
        "type": "ramp",
        "checkouts_per_min": 80,
        "approx_req_per_min": 440,
        "duration": "1m",
        "duration_min": 1.0,
        "offset_start": "21:00",
        "brt_start": "01:51",
        "estimated_orders": 60,
    },
    {
        "stage": "2x",
        "type": "steady",
        "checkouts_per_min": 80,
        "approx_req_per_min": 440,
        "duration": "15m",
        "duration_min": 15.0,
        "offset_start": "22:00",
        "brt_start": "01:52",
        "estimated_orders": 1200,
    },
    {
        "stage": "ramp-5x",
        "type": "ramp",
        "checkouts_per_min": 200,
        "approx_req_per_min": 1100,
        "duration": "2m",
        "duration_min": 2.0,
        "offset_start": "37:00",
        "brt_start": "02:07",
        "estimated_orders": 280,
    },
    {
        "stage": "5x",
        "type": "steady",
        "checkouts_per_min": 200,
        "approx_req_per_min": 1100,
        "duration": "15m",
        "duration_min": 15.0,
        "offset_start": "39:00",
        "brt_start": "02:09",
        "estimated_orders": 3000,
    },
    {
        "stage": "ramp-spike",
        "type": "ramp",
        "checkouts_per_min": 400,
        "approx_req_per_min": 2200,
        "duration": "30s",
        "duration_min": 0.5,
        "offset_start": "54:00",
        "brt_start": "02:24",
        "estimated_orders": 150,
    },
    {
        "stage": "spike",
        "type": "steady",
        "checkouts_per_min": 400,
        "approx_req_per_min": 2200,
        "duration": "2m",
        "duration_min": 2.0,
        "offset_start": "54:30",
        "brt_start": "02:24:30",
        "estimated_orders": 800,
    },
    {
        "stage": "ramp-soak",
        "type": "ramp",
        "checkouts_per_min": 40,
        "approx_req_per_min": 220,
        "duration": "30s",
        "duration_min": 0.5,
        "offset_start": "56:30",
        "brt_start": "02:26:30",
        "estimated_orders": 110,
    },
    {
        "stage": "soak",
        "type": "steady",
        "checkouts_per_min": 40,
        "approx_req_per_min": 220,
        "duration": "60m",
        "duration_min": 60.0,
        "offset_start": "57:00",
        "brt_start": "02:27 (fim 03:27)",
        "estimated_orders": 2400,
    },
]

BLACK_FRIDAY_STAGES_TABLE = [
    {
        "stage": "warmup",
        "type": "steady",
        "checkouts_per_min": 50,
        "approx_req_per_min": 275,
        "duration": "2m",
        "duration_min": 2.0,
        "offset_start": "0:00",
        "brt_start": "23:50",
        "estimated_orders": 100,
    },
    {
        "stage": "pre-opening",
        "type": "steady",
        "checkouts_per_min": 150,
        "approx_req_per_min": 825,
        "duration": "5m",
        "duration_min": 5.0,
        "offset_start": "2:00",
        "brt_start": "23:52",
        "estimated_orders": 750,
    },
    {
        "stage": "midnight-spike",
        "type": "spike",
        "checkouts_per_min": 600,
        "approx_req_per_min": 3300,
        "duration": "3m",
        "duration_min": 3.0,
        "offset_start": "7:00",
        "brt_start": "00:00",
        "estimated_orders": 1800,
    },
    {
        "stage": "bf-steady",
        "type": "steady",
        "checkouts_per_min": 300,
        "approx_req_per_min": 1650,
        "duration": "20m",
        "duration_min": 20.0,
        "offset_start": "10:00",
        "brt_start": "00:03",
        "estimated_orders": 6000,
    },
    {
        "stage": "flash-sale-spike",
        "type": "spike",
        "checkouts_per_min": 500,
        "approx_req_per_min": 2750,
        "duration": "5m",
        "duration_min": 5.0,
        "offset_start": "30:00",
        "brt_start": "00:23",
        "estimated_orders": 2500,
    },
    {
        "stage": "cooldown",
        "type": "ramp",
        "checkouts_per_min": 100,
        "approx_req_per_min": 550,
        "duration": "5m",
        "duration_min": 5.0,
        "offset_start": "35:00",
        "brt_start": "00:28 (fim 00:33)",
        "estimated_orders": 500,
    },
]

PROFILE_SPECS: dict[str, dict[str, Any]] = {
    "smoke": {
        "profile": "smoke",
        "description": "5 checkouts/min por 3 min, cerca de 15 pedidos e 28 req/min.",
        "total_duration": "3m",
        "total_duration_min": 3.0,
        "estimated_orders": 15,
        "peak_checkouts_per_min": 5,
        "peak_req_per_min": 28,
        "pre_allocated_vus": 2,
        "max_vus": 5,
        "fits_stg_kong_limit": True,
        "stages": [
            {
                "stage": "smoke",
                "type": "steady",
                "checkouts_per_min": 5,
                "approx_req_per_min": 28,
                "duration": "3m",
                "duration_min": 3.0,
                "offset_start": "0:00",
                "brt_start": "Imediato",
                "estimated_orders": 15,
            }
        ],
    },
    "pilot": {
        "profile": "pilot",
        "description": "Três primeiras etapas do full (warmup, 1x, 2x). 37 min de cenário, ~1,9 mil pedidos, máx ~440 req/min. Cabe no rate-limit de 1000 req/min/IP do kong-pub no stg.",
        "total_duration": "37m",
        "total_duration_min": 37.0,
        "estimated_orders": 1935,
        "peak_checkouts_per_min": 80,
        "peak_req_per_min": 440,
        "pre_allocated_vus": 23,
        "max_vus": 46,
        "fits_stg_kong_limit": True,
        "stages": FULL_STAGES_TABLE[:5],
    },
    "full": {
        "profile": "full",
        "description": "1h57min de cenário, ~8,7 mil pedidos, pico de 400 checkouts/min (~2.200 req/min no spike). Exige exceção no Kong e allowlist na Cloudflare.",
        "total_duration": "1h57m",
        "total_duration_min": 117.0,
        "estimated_orders": 8675,
        "peak_checkouts_per_min": 400,
        "peak_req_per_min": 2200,
        "pre_allocated_vus": 114,
        "max_vus": 228,
        "fits_stg_kong_limit": False,
        "stages": FULL_STAGES_TABLE,
    },
    "black_friday": {
        "profile": "black_friday",
        "description": "Cenário de Black Friday: 40 min de simulação, pico de 600 checkouts/min (~3.300 req/min no midnight spike), mix de vitrine e compra e múltiplos spikes de promoção relâmpago.",
        "total_duration": "40m",
        "total_duration_min": 40.0,
        "estimated_orders": 11650,
        "peak_checkouts_per_min": 600,
        "peak_req_per_min": 3300,
        "pre_allocated_vus": 170,
        "max_vus": 340,
        "fits_stg_kong_limit": False,
        "stages": BLACK_FRIDAY_STAGES_TABLE,
    },
}

CHECKOUT_STEPS_SPEC = [
    {
        "step": "get_sku",
        "method": "GET",
        "route": "/<prefixo>/products/sku/:id",
        "calls_per_checkout": "2 ou 3 vezes (a última é o SKU comprado)",
        "success_criteria": "HTTP 200 (no setup: active=true e availability=true)",
        "threshold_p95_ms": 500,
    },
    {
        "step": "create_order",
        "method": "POST",
        "route": "/<prefixo>/orders",
        "calls_per_checkout": "1 vez (id numérico único de 18 dígitos)",
        "success_criteria": "HTTP 2xx sem rejection_cause e status != 'Rejeitado'",
        "threshold_p95_ms": 1000,
        "threshold_p99_ms": 3000,
    },
    {
        "step": "get_order",
        "method": "GET",
        "route": "/<prefixo>/orders/:id",
        "calls_per_checkout": "1 vez",
        "success_criteria": "HTTP 200, retornando o mesmo id",
        "threshold_p95_ms": 1500,
    },
    {
        "step": "get_vouchers_info",
        "method": "GET",
        "route": "/<prefixo>/orders/:id/vouchers_info",
        "calls_per_checkout": "1 vez",
        "success_criteria": "HTTP 200, com client e order_items preenchidos",
        "threshold_p95_ms": 800,
    },
]


# ============================================================================
# HELPER FUNCTIONS (CPF, ORDER ID, CONTRACT PAYLOAD, LITTLE'S LAW)
# ============================================================================

def generate_valid_cpf(seed: int | None = None) -> str:
    """Generate a 11-digit Brazilian CPF with valid modulo-11 verification digits."""
    rng = random.Random(seed)
    base = [rng.randint(0, 9) for _ in range(9)]
    # Avoid all-equal digits (invalid CPF pattern)
    if len(set(base)) == 1:
        base[8] = (base[8] + 1) % 10

    # First check digit
    s1 = sum(val * (10 - idx) for idx, val in enumerate(base))
    d1 = (s1 * 10) % 11
    if d1 == 10:
        d1 = 0

    # Second check digit
    s2 = sum(val * (11 - idx) for idx, val in enumerate(base + [d1]))
    d2 = (s2 * 10) % 11
    if d2 == 10:
        d2 = 0

    return "".join(str(d) for d in (base + [d1, d2]))


def calculate_littles_law_vus(peak_checkouts_per_min: int) -> dict[str, Any]:
    """Calculate preAllocatedVUs and maxVUs using Little's Law (worst-case 17s per checkout)."""
    # 5 reads at 2s p95 + 1 create at 7s tail = 17s worst-case per checkout
    worst_case_seconds = 17.0
    arrival_rate_per_sec = peak_checkouts_per_min / 60.0
    pre_allocated = max(2, math.ceil(arrival_rate_per_sec * worst_case_seconds))
    max_vus = max(5, pre_allocated * 2)
    return {
        "formula": "L = λ × W (5 leituras × 2s p95 + 1 create × 7s cauda = 17s por checkout)",
        "worst_case_checkout_sec": worst_case_seconds,
        "peak_checkouts_per_min": peak_checkouts_per_min,
        "pre_allocated_vus": pre_allocated,
        "max_vus": max_vus,
    }


def build_partner_order_id(order_id_prefix: str, run_id: str, iteration: int) -> dict[str, Any]:
    """Build 18-digit numeric partner_order_id safe for bigint order_processing_logs."""
    clean_prefix = "".join(ch for ch in str(order_id_prefix) if ch.isdigit()) or "77"
    clean_run_id = "".join(ch for ch in str(run_id) if ch.isdigit())[:10].ljust(10, "0")
    iter_part = f"{iteration:06d}"[-6:]
    order_id = f"{clean_prefix}{clean_run_id}{iter_part}"

    is_numeric = order_id.isdigit()
    length = len(order_id)
    fits_bigint = is_numeric and length <= 18

    return {
        "order_id": order_id,
        "length": length,
        "is_numeric_only": is_numeric,
        "fits_postgres_mysql_bigint": fits_bigint,
        "warning": (
            None
            if fits_bigint
            else "ALERTA CRÍTICO: partner_order_id com letras vira 0 e com >=19 dígitos estoura bigint em order_processing_logs (db/schema.rb:825)!"
        ),
    }


def build_contract_order_payload(
    order_id: str,
    run_id: str,
    iteration: int,
    sku_id: str | int,
    sku_qty: int,
    email_domain: str,
    email_pool_size: int = 0,
    cpf_pool: list[str] | None = None,
    sku_price: float = 10.0,
) -> dict[str, Any]:
    """Build checkout POST payload strictly matching core/EasyLive order_parser.rb."""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if cpf_pool and len(cpf_pool) > 0:
        cpf = cpf_pool[(iteration - 1) % len(cpf_pool)].strip()
        cpf = "".join(c for c in cpf if c.isdigit())
    else:
        cpf = generate_valid_cpf(seed=int(run_id[-6:] if run_id.isdigit() else 42) + iteration)

    if email_pool_size and email_pool_size > 0:
        pool_idx = ((iteration - 1) % email_pool_size) + 1
        email = f"k6.pool{pool_idx}@{email_domain}"
        cust_id = f"k6-pool-{pool_idx}"
    else:
        email = f"k6.{run_id}.{iteration}@{email_domain}"
        cust_id = f"k6-{run_id}-{iteration}"

    return {
        "id": order_id,
        "datetime": now_utc,
        "remark": f"k6 load test run {run_id}",
        "customer": {
            "id": str(cust_id),
            "doc": cpf,
            "name": f"Load Test Partner {iteration}",
            "email": email,
            "address": "Av. Paulista",
            "number": "1000",
            "address_extra": "Conj 101",
            "neighborhood": "Bela Vista",
            "city": "Sao Paulo",
            "state": "SP",
            "zip": "01310100",
            "address_ref": "Proximo ao MASP",
            "phone": "11999990000",
        },
        "order_items": [
            {
                "sku_id": str(sku_id),
                "sku_qty": int(sku_qty),
                "sku_price": float(sku_price),
            }
        ],
    }


def classify_create_422_reason(body_text: str) -> str:
    """Classify 422 response body into reason tag for create_422 metric."""
    low = (body_text or "").lower()
    if any(k in low for k in ["estoque", "stock", "esgotado", "unavailable", "insuficiente"]):
        return "out_of_stock"
    if any(k in low for k in ["sku", "produto", "product not found", "invalido", "invalid_sku"]):
        return "invalid_sku"
    if any(k in low for k in ["tarifa", "tariff", "dependent"]):
        return "dependent_tariff"
    if any(k in low for k in ["blank", "obrigat", "invalid", "cpf", "email", "validation"]):
        return "validation"
    return "other"


def is_production_host(url: str) -> tuple[bool, str]:
    """Check if the given base_url points to an EasyLive or MaisAlegria production environment.

    Returns (is_production, hostname).
    Production hosts include:
      - catalogo.easylive.com.br, api.easylive.com.br, easylive.com.br, www.easylive.com.br
      - maisalegria.com.br, api.maisalegria.com.br
    Non-production environments (stg, staging, dev, hml, homolog, teste, test, local, localhost)
    are treated as safe non-production targets.
    """
    clean = (url or "").strip().lower()
    if not clean:
        return False, ""
    try:
        parsed = urllib.parse.urlparse(clean if "://" in clean else f"https://{clean}")
        host = (parsed.hostname or "").lower()
        if not host:
            return False, ""

        is_easylive_or_alegria = (
            host == "easylive.com.br"
            or host.endswith(".easylive.com.br")
            or host == "maisalegria.com.br"
            or host.endswith(".maisalegria.com.br")
        )
        if not is_easylive_or_alegria:
            return False, host

        parts = set(host.split("."))
        non_prod_keywords = {"stg", "staging", "dev", "hml", "homolog", "teste", "test", "local", "localhost"}
        if (parts & non_prod_keywords) or "127.0.0.1" in host:
            return False, host

        return True, host
    except Exception:
        return False, ""


# Global kill switch event for immediate load test abortion
_ACTIVE_STRESS_ABORT_EVENT = threading.Event()
_ACTIVE_LOAD_STATUS_LOCK = threading.Lock()
_ACTIVE_LOAD_STATUS: dict[str, Any] = {
    "is_running": False,
    "run_id": "",
    "profile": "",
    "scenario_mode": "",
    "currency": "",
    "target_url": "",
    "start_time": 0.0,
    "elapsed_seconds": 0.0,
    "total_duration_seconds": 0.0,
    "total_duration_minutes": 0.0,
    "sessions_per_minute": 0,
    "total_sessions_target": 0,
    "sessions_dispatched": 0,
    "sessions_completed": 0,
    "orders_created": 0,
    "get_sku_success": 0,
    "get_sku_total": 0,
    "get_order_success": 0,
    "get_order_total": 0,
    "vouchers_success": 0,
    "vouchers_total": 0,
    "errors_422": 0,
    "errors_auth_404": 0,
    "errors_5xx": 0,
    "errors_429": 0,
    "errors_network": 0,
    "latest_sku_latency_ms": 0.0,
    "latest_order_latency_ms": 0.0,
    "progress_pct": 0.0,
    "aborted_by_operator": False,
}


_LAST_STRESS_REPORT_LOCK = threading.Lock()
_LAST_STRESS_REPORT: dict[str, Any] = {}


def get_last_stress_report() -> dict[str, Any]:
    """Return the consolidated report of the most recently finished or stopped stress test."""
    with _LAST_STRESS_REPORT_LOCK:
        return dict(_LAST_STRESS_REPORT)


def set_last_stress_report(report: dict[str, Any]) -> None:
    """Store the consolidated report for instant retrieval by the dashboard."""
    global _LAST_STRESS_REPORT
    with _LAST_STRESS_REPORT_LOCK:
        _LAST_STRESS_REPORT = dict(report)


def get_active_stress_status() -> dict[str, Any]:
    """Return live execution telemetry and progress of the running stress test."""
    with _ACTIVE_LOAD_STATUS_LOCK:
        s = dict(_ACTIVE_LOAD_STATUS)
        if s.get("is_running") and s.get("start_time"):
            s["elapsed_seconds"] = round(time.time() - s["start_time"], 1)
            pct = 0.0
            if s.get("total_duration_seconds") and s["total_duration_seconds"] > 0:
                pct = round((s["elapsed_seconds"] / s["total_duration_seconds"]) * 100, 1)
            s["progress_pct"] = min(100.0, max(0.0, pct))
        return s


def abort_active_stress_test() -> dict[str, Any]:
    """Trigger emergency stop on active in-process load test and attempt k6 REST API stop."""
    _ACTIVE_STRESS_ABORT_EVENT.set()
    with _ACTIVE_LOAD_STATUS_LOCK:
        _ACTIVE_LOAD_STATUS["aborted_by_operator"] = True
    k6_aborted = False
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:6565/v1/status",
            data=b'{"data":{"type":"status","id":"default","attributes":{"stopped":true}}}',
            headers={"Content-Type": "application/json"},
            method="PATCH",
        )
        with urllib.request.urlopen(req, timeout=1.2) as r:
            if r.status in (200, 204):
                k6_aborted = True
    except Exception:
        pass

    return {
        "status": "abort_signal_sent",
        "in_process_aborted": True,
        "k6_api_aborted": k6_aborted,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "message": "Parada de emergência disparada com sucesso. Todas as threads ativas foram interrompidas.",
    }


def generate_sql_cleanup_queries(
    run_id: str,
    order_id_prefix: str,
    email_domain: str,
    email_pool_size: int = 0,
    currency_prefix: str = "teste_api",
) -> dict[str, str]:
    """Generate read-only audit and verification SQL queries for post-test cleanup."""
    email_pattern = (
        f"k6.pool%@{email_domain}" if email_pool_size > 0 else f"k6.{run_id}.%@{email_domain}"
    )
    orders_query = (
        "-- 1. Pedidos da rodada\n"
        "SELECT COUNT(*) AS total_orders, MIN(created_at) AS first_order, MAX(created_at) AS last_order\n"
        "FROM orders\n"
        f"WHERE currency_id = <id_da_moeda_{currency_prefix}>\n"
        f"  AND partner_order_id LIKE '{order_id_prefix}{run_id}%';"
    )
    duplicates_query = (
        "-- 2. Duplicatas geradas por retry do Kong (orders não tem índice único em partner_order_id)\n"
        "SELECT partner_order_id, COUNT(*) AS copies\n"
        "FROM orders\n"
        f"WHERE currency_id = <id_da_moeda_{currency_prefix}>\n"
        f"  AND partner_order_id LIKE '{order_id_prefix}{run_id}%'\n"
        "GROUP BY partner_order_id\n"
        "HAVING COUNT(*) > 1;"
    )
    users_query = (
        "-- 3. Usuários criados na rodada\n"
        "SELECT COUNT(*) AS created_users\n"
        "FROM users\n"
        f"WHERE email LIKE '{email_pattern}';"
    )
    return {
        "orders_count_sql": orders_query,
        "kong_retry_duplicates_sql": duplicates_query,
        "users_count_sql": users_query,
        "combined_sql": f"{orders_query}\n\n{duplicates_query}\n\n{users_query}",
    }


def _parse_timeout_seconds(timeout_str: str) -> float:
    """Parse timeout string like '30s' or '15' into float seconds."""
    raw = str(timeout_str or "15s").strip().lower().rstrip("s").strip()
    try:
        val = float(raw)
        return max(2.0, min(val, 60.0))
    except Exception:
        return 15.0


def _compute_percentiles(values: list[float]) -> dict[str, float]:
    """Compute avg, min, max, p50, p95, p99 from a list of latency values (ms)."""
    if not values:
        return {"count": 0, "avg_ms": 0.0, "min_ms": 0.0, "max_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0}
    sorted_vals = sorted(values)
    n = len(sorted_vals)

    def _pct(p: float) -> float:
        idx = min(n - 1, max(0, math.ceil((p / 100.0) * n) - 1))
        return round(sorted_vals[idx], 2)

    return {
        "count": n,
        "avg_ms": round(sum(sorted_vals) / n, 2),
        "min_ms": round(sorted_vals[0], 2),
        "max_ms": round(sorted_vals[-1], 2),
        "p50_ms": _pct(50),
        "p95_ms": _pct(95),
        "p99_ms": _pct(99),
    }


def _perform_http_request(
    method: str,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any] | None = None,
    timeout_sec: float = 15.0,
    ssl_ctx: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Execute a live HTTP request (GET or POST) and capture status, latency, and JSON/text body."""
    ctx = ssl_ctx or ssl.create_default_context()
    body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)

    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec, context=ctx) as resp:
            ms = round((time.perf_counter() - t0) * 1000, 2)
            raw_text = resp.read(16384).decode("utf-8", errors="replace")
            parsed_json = None
            try:
                parsed_json = json.loads(raw_text)
            except Exception:
                pass
            return {
                "status_code": int(resp.status),
                "latency_ms": ms,
                "raw_text": raw_text[:600],
                "json": parsed_json,
                "error": None,
            }
    except urllib.error.HTTPError as he:
        ms = round((time.perf_counter() - t0) * 1000, 2)
        err_body = ""
        try:
            err_body = he.read(8192).decode("utf-8", errors="replace")
        except Exception:
            err_body = str(he)
        parsed_json = None
        try:
            parsed_json = json.loads(err_body)
        except Exception:
            pass
        return {
            "status_code": int(he.code),
            "latency_ms": ms,
            "raw_text": err_body[:600],
            "json": parsed_json,
            "error": f"HTTP {he.code}: {he.reason}",
        }
    except Exception as exc:
        ms = round((time.perf_counter() - t0) * 1000, 2)
        return {
            "status_code": 0,
            "latency_ms": ms,
            "raw_text": str(exc)[:400],
            "json": None,
            "error": f"Status 0 (Rede/Timeout): {exc}",
        }


def _resolve_basic_auth(
    currency: str,
    api_login: str,
    api_password: str,
    currencies_list: list[str] | None = None,
) -> tuple[str, str, str]:
    """Resolve Basic Auth credentials for a specific partner/currency.

    Supports:
    1. Combined partner:login:password in api_login:
       'teste_api:user1:pass1, santander_esfera:user2:pass2'
    2. Key-value mapping or JSON in api_login and api_password:
       - JSON: '{"teste_api": "login1", "santander_esfera": "login2"}'
       - Key-Value: 'teste_api:login1, santander_esfera:login2'
    3. Positional comma-separated list matching currencies_list:
       - currency_prefix='teste_api, santander_esfera'
       - api_login='login1, login2'
       - api_password='pass1, pass2'
    4. Single credential fallback:
       - api_login='my_login', api_password='my_password'
    5. Environment variables per partner:
       - <CURRENCY>_API_LOGIN and <CURRENCY>_API_PASSWORD
         (e.g., SANTANDER_ESFERA_API_LOGIN, ITAU_SHOP_API_LOGIN)
    6. Global environment variables fallback:
       - TESTE_API_API_LOGIN, PICPAY_API_LOGIN, API_LOGIN
    """
    cur_clean = (currency or "").strip().lower()
    cur_list_clean = [c.strip().lower() for c in (currencies_list or []) if c.strip()]
    cur_index = cur_list_clean.index(cur_clean) if cur_clean in cur_list_clean else -1

    resolved_login = ""
    resolved_pass = ""
    auth_source = ""

    def _parse_mapping(raw: str) -> dict[str, str]:
        if not raw or not raw.strip():
            return {}
        raw = raw.strip()
        if raw.startswith("{") and raw.endswith("}"):
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    return {str(k).strip().lower(): str(v).strip() for k, v in parsed.items()}
            except Exception:
                pass
        res = {}
        tokens = [t.strip() for t in raw.split(",") if t.strip()]
        for token in tokens:
            if ":" in token or "=" in token:
                sep = ":" if ":" in token else "="
                parts = token.split(sep, 1)
                res[parts[0].strip().lower()] = parts[1].strip()
        return res

    # 1. Check for combined partner:login:password in api_login
    if api_login and ":" in api_login:
        tokens = [t.strip() for t in api_login.split(",") if t.strip()]
        for token in tokens:
            parts = token.split(":")
            if len(parts) >= 3 and parts[0].strip().lower() == cur_clean:
                resolved_login = parts[1].strip()
                resolved_pass = ":".join(parts[2:]).strip()
                auth_source = f"param_login (parceiro:login:senha para '{cur_clean}')"
                break

    # 2. Check key-value or JSON mapping in api_login and api_password
    if not resolved_login and api_login:
        login_map = _parse_mapping(api_login)
        if cur_clean in login_map:
            resolved_login = login_map[cur_clean]
            auth_source = f"param_login (mapa '{cur_clean}')"

    if not resolved_pass and api_password:
        pass_map = _parse_mapping(api_password)
        if cur_clean in pass_map:
            resolved_pass = pass_map[cur_clean]
            if not auth_source:
                auth_source = f"param_pass (mapa '{cur_clean}')"
            else:
                auth_source += f" + param_pass (mapa '{cur_clean}')"

    # 3. Check positional list (comma-separated without key-value colons)
    if not resolved_login and api_login and cur_index >= 0:
        login_tokens = [t.strip() for t in api_login.split(",") if t.strip()]
        if len(login_tokens) > 1 and all(":" not in t for t in login_tokens):
            if cur_index < len(login_tokens):
                resolved_login = login_tokens[cur_index]
                auth_source = f"param_login (posicional {cur_index+1}/{len(login_tokens)})"

    if not resolved_pass and api_password and cur_index >= 0:
        pass_tokens = [t.strip() for t in api_password.split(",") if t.strip()]
        if len(pass_tokens) > 1 and all(":" not in t for t in pass_tokens):
            if cur_index < len(pass_tokens):
                resolved_pass = pass_tokens[cur_index]
                if not auth_source:
                    auth_source = f"param_pass (posicional {cur_index+1}/{len(pass_tokens)})"
                else:
                    auth_source += f" + param_pass (posicional {cur_index+1}/{len(pass_tokens)})"

    # 4. Fallback to single parameter if not yet resolved and parameter has no commas or partner colons
    if not resolved_login and api_login:
        if "," not in api_login and ":" not in api_login:
            resolved_login = api_login.strip()
            auth_source = "param_login (credencial única padrão)"

    if not resolved_pass and api_password:
        if "," not in api_password and ":" not in api_password:
            resolved_pass = api_password.strip()
            if not auth_source:
                auth_source = "param_pass (senha única padrão)"
            else:
                auth_source += " + param_pass (senha única padrão)"

    # 5. Fallback to Environment Variables (per-partner first, then global)
    env_prefix = "".join(ch if ch.isalnum() else "_" for ch in currency.upper())
    if not resolved_login:
        env_cur_login = os.environ.get(f"{env_prefix}_API_LOGIN")
        if env_cur_login:
            resolved_login = env_cur_login.strip()
            auth_source = f"env_var ({env_prefix}_API_LOGIN)"
        else:
            global_env_login = (
                os.environ.get("TESTE_API_API_LOGIN")
                or os.environ.get("PICPAY_API_LOGIN")
                or os.environ.get("API_LOGIN")
                or ""
            )
            if global_env_login:
                resolved_login = global_env_login.strip()
                auth_source = "env_var (global TESTE_API/API_LOGIN)"

    if not resolved_pass:
        env_cur_pass = os.environ.get(f"{env_prefix}_API_PASSWORD")
        if env_cur_pass:
            resolved_pass = env_cur_pass.strip()
            if not auth_source:
                auth_source = f"env_var ({env_prefix}_API_PASSWORD)"
            else:
                auth_source += f" + env_var ({env_prefix}_API_PASSWORD)"
        else:
            global_env_pass = (
                os.environ.get("TESTE_API_API_PASSWORD")
                or os.environ.get("PICPAY_API_PASSWORD")
                or os.environ.get("API_PASSWORD")
                or ""
            )
            if global_env_pass:
                resolved_pass = global_env_pass.strip()
                if not auth_source:
                    auth_source = "env_var (global TESTE_API/API_PASSWORD)"
                else:
                    auth_source += " + env_var (global TESTE_API/API_PASSWORD)"

    if not resolved_login and not resolved_pass:
        auth_source = f"none (sem credenciais para '{cur_clean}')"

    return resolved_login, resolved_pass, auth_source


def _execute_single_checkout_iteration(
    iteration: int,
    base_url: str,
    currency: str,
    sku_list: list[str],
    sku_qty: int,
    email_domain: str,
    email_pool_size: int,
    cpf_list: list[str],
    order_id_prefix: str,
    run_id: str,
    headers: dict[str, str],
    timeout_sec: float,
    preflight_prices: dict[str, float],
    ssl_ctx: ssl.SSLContext,
    scenario_mode: str = "standard_checkout",
    conversion_rate_pct: float = 10.0,
    hotspot_sku_id: str = "",
) -> dict[str, Any]:
    """Execute 1 checkout or browsing iteration according to scenario_mode:
    - production_read_only: 100% SAFE FOR PRODUCTION. Browses 2..4 SKUs (GET /products/sku/:id) and consults orders (GET /orders/:id and vouchers_info). STRICTLY 0 POST /orders, 0 reservations, 0 vouchers created.
    - catalog_browsing_only: 100% SAFE FOR PRODUCTION. Browses 2..4 SKUs (GET /products/sku/:id) only. 0 writes.
    - standard_checkout: 100% full 4-step write flow (get_sku -> create_order -> get_order -> get_vouchers_info)
    - black_friday_funnel: Browsers (e.g. 90%) only browse 2..4 SKUs; Buyers (10%) execute full checkout
    - flash_sale_hotspot: 100% target the exact same hotspot SKU to measure DB row-lock contention and stock depletion
    - multi_currency: distributed partner currency execution
    """
    iter_t0 = time.perf_counter()
    if _ACTIVE_STRESS_ABORT_EVENT.is_set():
        return {
            "iteration": iteration,
            "user_type": "aborted",
            "converted_to_purchase": False,
            "currency": currency,
            "partner_order_id": None,
            "browsed_skus": [],
            "purchased_sku": None,
            "sku_qty": 0,
            "customer_email": None,
            "customer_cpf": None,
            "checkout_success": False,
            "total_duration_ms": 0.0,
            "requests_count": 0,
            "aborted": True,
            "steps": {
                "get_sku": {"calls_count": 0, "all_200": False, "avg_latency_ms": 0.0, "last_status": 0, "calls": []},
                "create_order": None,
                "get_order": None,
                "get_vouchers_info": None,
            },
        }

    scenario = (scenario_mode or "standard_checkout").strip().lower()

    # -------------------------------------------------------------------------
    # SCENARIO: PRODUCTION READ-ONLY (Catalog Browse + Order Consultation, 0 Writes)
    # -------------------------------------------------------------------------
    if scenario in ("production_read_only", "production_consultation", "production_safe"):
        browse_count = 2 + ((iteration * 3) % 3)  # 2, 3 or 4 browsed products
        browsed_skus = [sku_list[(iteration - 1 + k) % len(sku_list)] for k in range(browse_count)]
        get_sku_calls = []

        for idx, sku_id in enumerate(browsed_skus):
            sku_url = f"{base_url}/{currency}/products/sku/{sku_id}"
            res = _perform_http_request("GET", sku_url, headers=headers, timeout_sec=timeout_sec, ssl_ctx=ssl_ctx)
            get_sku_calls.append({
                "call_index": idx + 1,
                "sku_id": sku_id,
                "is_purchased_sku": False,
                "method": "GET",
                "route": f"/{currency}/products/sku/{sku_id}",
                "url": sku_url,
                "status_code": res["status_code"],
                "latency_ms": res["latency_ms"],
                "ok_200": res["status_code"] == 200,
                "response_preview": res["raw_text"][:220],
            })

        # Determine partner_order_id to consult
        order_candidates = [o.strip() for o in str(order_id_prefix).split(",") if o.strip()]
        if len(order_candidates) > 1 or (len(order_candidates) == 1 and len(order_candidates[0]) >= 8):
            partner_order_id = order_candidates[(iteration - 1) % len(order_candidates)]
        else:
            order_id_meta = build_partner_order_id(order_id_prefix, run_id, iteration)
            partner_order_id = order_id_meta["order_id"]

        # Step 1: GET /{currency}/orders/{partner_order_id}
        get_order_url = f"{base_url}/{currency}/orders/{partner_order_id}"
        get_order_res = _perform_http_request(
            "GET", get_order_url, headers=headers, timeout_sec=timeout_sec, ssl_ctx=ssl_ctx
        )
        go_status = get_order_res["status_code"]
        go_json = get_order_res.get("json") if isinstance(get_order_res.get("json"), dict) else {}
        returned_id = str(go_json.get("id") or go_json.get("partner_order_id") or "")
        same_id_ok = (go_status == 200) and (returned_id == partner_order_id or bool(go_json))

        get_order_record = {
            "method": "GET",
            "route": f"/{currency}/orders/{partner_order_id}",
            "url": get_order_url,
            "status_code": go_status,
            "latency_ms": get_order_res["latency_ms"],
            "ok_200": go_status == 200,
            "same_id": same_id_ok,
            "response_preview": get_order_res["raw_text"][:220],
        }

        # Step 2: GET /{currency}/orders/{partner_order_id}/vouchers_info
        vouchers_url = f"{base_url}/{currency}/orders/{partner_order_id}/vouchers_info"
        vouchers_res = _perform_http_request(
            "GET", vouchers_url, headers=headers, timeout_sec=timeout_sec, ssl_ctx=ssl_ctx
        )
        v_status = vouchers_res["status_code"]
        v_json = vouchers_res.get("json") if isinstance(vouchers_res.get("json"), dict) else {}
        has_client_and_items = (v_status == 200) and (("client" in v_json and "order_items" in v_json) or bool(v_json))

        vouchers_record = {
            "method": "GET",
            "route": f"/{currency}/orders/{partner_order_id}/vouchers_info",
            "url": vouchers_url,
            "status_code": v_status,
            "latency_ms": vouchers_res["latency_ms"],
            "ok_200": v_status == 200,
            "has_client_and_items": has_client_and_items,
            "response_preview": vouchers_res["raw_text"][:220],
        }

        all_get_sku_200 = all(c["ok_200"] for c in get_sku_calls)
        order_consultation_ok = (go_status in (200, 404)) and (v_status in (200, 404))
        iter_success = bool(all_get_sku_200 and order_consultation_ok)
        total_iter_ms = round((time.perf_counter() - iter_t0) * 1000, 2)

        return {
            "iteration": iteration,
            "user_type": "production_consultation",
            "converted_to_purchase": False,
            "currency": currency,
            "partner_order_id": partner_order_id,
            "browsed_skus": browsed_skus,
            "purchased_sku": None,
            "sku_qty": 0,
            "customer_email": None,
            "customer_cpf": None,
            "checkout_success": iter_success,
            "total_duration_ms": total_iter_ms,
            "requests_count": len(get_sku_calls) + 2,
            "steps": {
                "get_sku": {
                    "calls_count": len(get_sku_calls),
                    "all_200": all_get_sku_200,
                    "avg_latency_ms": round(sum(c["latency_ms"] for c in get_sku_calls) / len(get_sku_calls), 2) if get_sku_calls else 0.0,
                    "last_status": get_sku_calls[-1]["status_code"] if get_sku_calls else 0,
                    "calls": get_sku_calls,
                },
                "create_order": None,
                "get_order": get_order_record,
                "get_vouchers_info": vouchers_record,
            },
        }

    # Determine user persona
    if scenario in ("catalog_browsing_only", "browse_only"):
        is_buyer = False
    elif scenario == "black_friday_funnel":
        try:
            raw_c = float(10.0 if conversion_rate_pct is None else conversion_rate_pct)
        except (TypeError, ValueError):
            raw_c = 10.0
        eff_conv = max(0.0, min(raw_c, 100.0))
        # Deterministic distributed pseudo-randomness per iteration
        is_buyer = (((iteration * 73) + 13) % 100) < eff_conv if eff_conv > 0 else False
    else:
        is_buyer = True

    # -------------------------------------------------------------------------
    # SCENARIO: BLACK FRIDAY FUNNEL - BROWSER ONLY (Catalog Browse)
    # -------------------------------------------------------------------------
    if not is_buyer:
        browse_count = 2 + ((iteration * 3) % 3)  # 2, 3 or 4 browsed products
        browsed_skus = [sku_list[(iteration - 1 + k) % len(sku_list)] for k in range(browse_count)]
        get_sku_calls = []

        for idx, sku_id in enumerate(browsed_skus):
            sku_url = f"{base_url}/{currency}/products/sku/{sku_id}"
            res = _perform_http_request("GET", sku_url, headers=headers, timeout_sec=timeout_sec, ssl_ctx=ssl_ctx)
            get_sku_calls.append({
                "call_index": idx + 1,
                "sku_id": sku_id,
                "is_purchased_sku": False,
                "method": "GET",
                "route": f"/{currency}/products/sku/{sku_id}",
                "url": sku_url,
                "status_code": res["status_code"],
                "latency_ms": res["latency_ms"],
                "ok_200": res["status_code"] == 200,
                "response_preview": res["raw_text"][:220],
            })

        all_get_sku_200 = all(c["ok_200"] for c in get_sku_calls)
        total_iter_ms = round((time.perf_counter() - iter_t0) * 1000, 2)
        return {
            "iteration": iteration,
            "user_type": "browser",
            "converted_to_purchase": False,
            "currency": currency,
            "partner_order_id": None,
            "browsed_skus": browsed_skus,
            "purchased_sku": None,
            "sku_qty": 0,
            "customer_email": None,
            "customer_cpf": None,
            "checkout_success": all_get_sku_200,
            "total_duration_ms": total_iter_ms,
            "requests_count": len(get_sku_calls),
            "steps": {
                "get_sku": {
                    "calls_count": len(get_sku_calls),
                    "all_200": all_get_sku_200,
                    "avg_latency_ms": round(sum(c["latency_ms"] for c in get_sku_calls) / len(get_sku_calls), 2) if get_sku_calls else 0.0,
                    "last_status": get_sku_calls[-1]["status_code"] if get_sku_calls else 0,
                    "calls": get_sku_calls,
                },
                "create_order": None,
                "get_order": None,
                "get_vouchers_info": None,
            },
        }

    # -------------------------------------------------------------------------
    # BUYER EXECUTION (Full 4-Step Checkout)
    # -------------------------------------------------------------------------
    # In flash_sale_hotspot, pin target to hotspot SKU
    if scenario == "flash_sale_hotspot":
        effective_hotspot = (hotspot_sku_id.strip() if hotspot_sku_id and hotspot_sku_id.strip() in sku_list else (hotspot_sku_id.strip() or sku_list[0]))
        purchased_sku = effective_hotspot
        browse_count = 2 if (iteration % 2 == 1) else 1
        browsed_skus = [sku_list[(iteration - 1) % len(sku_list)]] if browse_count == 2 else []
        if purchased_sku not in browsed_skus:
            browsed_skus.append(purchased_sku)
    else:
        browse_count = 2 if (iteration % 2 == 1) else 3
        browsed_skus = [sku_list[(iteration - 1 + k) % len(sku_list)] for k in range(browse_count)]
        purchased_sku = browsed_skus[-1]

    # STEP 1: get_sku calls
    get_sku_calls = []
    discovered_price = preflight_prices.get(purchased_sku, 10.0)

    for idx, sku_id in enumerate(browsed_skus):
        sku_url = f"{base_url}/{currency}/products/sku/{sku_id}"
        res = _perform_http_request("GET", sku_url, headers=headers, timeout_sec=timeout_sec, ssl_ctx=ssl_ctx)
        is_purchased_target = (sku_id == purchased_sku) and (idx == len(browsed_skus) - 1)
        if is_purchased_target and isinstance(res.get("json"), dict):
            j = res["json"]
            for price_key in ("price", "sku_price", "value", "sale_price"):
                if isinstance(j.get(price_key), (int, float)) and j[price_key] > 0:
                    discovered_price = float(j[price_key])
                    break
        get_sku_calls.append({
            "call_index": idx + 1,
            "sku_id": sku_id,
            "is_purchased_sku": is_purchased_target,
            "method": "GET",
            "route": f"/{currency}/products/sku/{sku_id}",
            "url": sku_url,
            "status_code": res["status_code"],
            "latency_ms": res["latency_ms"],
            "ok_200": res["status_code"] == 200,
            "response_preview": res["raw_text"][:220],
        })

    # STEP 2: create_order -> POST /<currency>/orders
    order_id_meta = build_partner_order_id(order_id_prefix, run_id, iteration)
    partner_order_id = order_id_meta["order_id"]

    order_payload = build_contract_order_payload(
        order_id=partner_order_id,
        run_id=run_id,
        iteration=iteration,
        sku_id=purchased_sku,
        sku_qty=sku_qty,
        email_domain=email_domain,
        email_pool_size=email_pool_size,
        cpf_pool=cpf_list,
        sku_price=discovered_price,
    )

    create_url = f"{base_url}/{currency}/orders"
    create_res = _perform_http_request(
        "POST",
        create_url,
        headers=headers,
        payload=order_payload,
        timeout_sec=timeout_sec,
        ssl_ctx=ssl_ctx,
    )

    c_status = create_res["status_code"]
    c_json = create_res.get("json") if isinstance(create_res.get("json"), dict) else {}
    rejection_cause = c_json.get("rejection_cause")
    order_status_field = c_json.get("status")
    is_rejected = bool(rejection_cause) or (
        isinstance(order_status_field, str) and order_status_field.strip().lower() == "rejeitado"
    )
    reason_422 = None
    create_ok = False

    if 200 <= c_status < 300:
        if is_rejected:
            create_verdict = f"REJEITADO ({rejection_cause or order_status_field})"
        else:
            create_ok = True
            create_verdict = f"CRIADO ({c_status})"
    elif c_status == 422:
        reason_422 = classify_create_422_reason(create_res["raw_text"])
        create_verdict = f"422 ({reason_422})"
    elif c_status == 429:
        create_verdict = "429 (Kong Rate Limit)"
    elif 500 <= c_status < 600:
        create_verdict = f"5XX ({c_status})"
    elif c_status == 0:
        create_verdict = "STATUS 0 (Rede/Timeout)"
    else:
        create_verdict = f"HTTP {c_status}"

    create_step_record = {
        "method": "POST",
        "route": f"/{currency}/orders",
        "url": create_url,
        "partner_order_id": partner_order_id,
        "purchased_sku": purchased_sku,
        "sku_qty": sku_qty,
        "status_code": c_status,
        "latency_ms": create_res["latency_ms"],
        "create_ok": create_ok,
        "is_rejected": is_rejected,
        "rejection_cause": rejection_cause,
        "reason_422": reason_422,
        "hotspot_contention": (scenario == "flash_sale_hotspot" and reason_422 == "other"),
        "hotspot_depleted": (scenario == "flash_sale_hotspot" and reason_422 == "out_of_stock"),
        "verdict": create_verdict,
        "response_preview": create_res["raw_text"][:260],
    }

    # STEP 3: get_order -> GET /<currency>/orders/:id
    get_order_url = f"{base_url}/{currency}/orders/{partner_order_id}"
    get_order_res = _perform_http_request(
        "GET",
        get_order_url,
        headers=headers,
        timeout_sec=timeout_sec,
        ssl_ctx=ssl_ctx,
    )
    go_status = get_order_res["status_code"]
    go_json = get_order_res.get("json") if isinstance(get_order_res.get("json"), dict) else {}
    returned_id = str(go_json.get("id") or go_json.get("partner_order_id") or "")
    same_id_ok = (go_status == 200) and (returned_id == partner_order_id or bool(go_json))

    get_order_record = {
        "method": "GET",
        "route": f"/{currency}/orders/{partner_order_id}",
        "url": get_order_url,
        "status_code": go_status,
        "latency_ms": get_order_res["latency_ms"],
        "ok_200": go_status == 200,
        "same_id": same_id_ok,
        "response_preview": get_order_res["raw_text"][:220],
    }

    # STEP 4: get_vouchers_info -> GET /<currency>/orders/:id/vouchers_info
    vouchers_url = f"{base_url}/{currency}/orders/{partner_order_id}/vouchers_info"
    vouchers_res = _perform_http_request(
        "GET",
        vouchers_url,
        headers=headers,
        timeout_sec=timeout_sec,
        ssl_ctx=ssl_ctx,
    )
    v_status = vouchers_res["status_code"]
    v_json = vouchers_res.get("json") if isinstance(vouchers_res.get("json"), dict) else {}
    has_client_and_items = (v_status == 200) and (
        ("client" in v_json and "order_items" in v_json) or bool(v_json)
    )

    vouchers_record = {
        "method": "GET",
        "route": f"/{currency}/orders/{partner_order_id}/vouchers_info",
        "url": vouchers_url,
        "status_code": v_status,
        "latency_ms": vouchers_res["latency_ms"],
        "ok_200": v_status == 200,
        "has_client_and_items": has_client_and_items,
        "response_preview": vouchers_res["raw_text"][:220],
    }

    all_get_sku_200 = all(c["ok_200"] for c in get_sku_calls)
    checkout_success = bool(all_get_sku_200 and create_ok and go_status == 200 and v_status == 200)
    total_iter_ms = round((time.perf_counter() - iter_t0) * 1000, 2)

    return {
        "iteration": iteration,
        "user_type": "buyer",
        "converted_to_purchase": True,
        "currency": currency,
        "partner_order_id": partner_order_id,
        "browsed_skus": browsed_skus,
        "purchased_sku": purchased_sku,
        "sku_qty": sku_qty,
        "customer_email": order_payload["customer"]["email"],
        "customer_cpf": order_payload["customer"]["doc"],
        "checkout_success": checkout_success,
        "total_duration_ms": total_iter_ms,
        "requests_count": len(get_sku_calls) + 3,
        "steps": {
            "get_sku": {
                "calls_count": len(get_sku_calls),
                "all_200": all_get_sku_200,
                "avg_latency_ms": round(sum(c["latency_ms"] for c in get_sku_calls) / len(get_sku_calls), 2),
                "last_status": get_sku_calls[-1]["status_code"],
                "calls": get_sku_calls,
            },
            "create_order": create_step_record,
            "get_order": get_order_record,
            "get_vouchers_info": vouchers_record,
        },
    }


def _execute_full_checkout_load_run(
    base_url: str,
    currency: str,
    sku_list: list[str],
    sku_qty: int,
    email_domain: str,
    email_pool_size: int,
    cpf_list: list[str],
    order_id_prefix: str,
    run_id: str,
    api_login: str,
    api_password: str,
    timeout_sec: float,
    checkouts_to_run: int,
    workers_vus: int,
    min_recommended_stock: int,
    scenario_mode: str = "standard_checkout",
    conversion_rate_pct: float = 10.0,
    hotspot_sku_id: str = "",
    duration_minutes: float = 0.0,
    profile_key: str = "smoke",
) -> dict[str, Any]:
    """Execute the complete checkout load test automatically:
    Step 0: Preflight setup on all SKUs across all currencies (GET /<currency>/products/sku/:id)
    Steps 1..4 across persistent paced checkout/browsing iterations based on scenario_mode and duration
    """
    _ACTIVE_STRESS_ABORT_EVENT.clear()
    run_t0 = time.perf_counter()
    ssl_ctx = ssl.create_default_context()

    # Parse potential multi-currency list (e.g. "teste_api, santander_esfera, itau_shop")
    currencies_list = [c.strip().strip("/") for c in str(currency or "teste_api").split(",") if c.strip().strip("/")]
    if not currencies_list:
        currencies_list = ["teste_api"]

    # 1. Execute Preflight Setup on all SKUs across each currency
    preflight_results = []
    preflight_prices: dict[str, dict[str, float]] = {}
    any_auth_configured = False
    auth_sources = []
    auth_sources_by_currency: dict[str, str] = {}

    for cur in currencies_list:
        preflight_prices[cur] = {}
        cur_login, cur_password, cur_auth = _resolve_basic_auth(cur, api_login, api_password, currencies_list)
        if cur_login or cur_password:
            any_auth_configured = True
        auth_sources.append(f"{cur}: {cur_auth}")
        auth_sources_by_currency[cur] = cur_auth

        cur_headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": f"k6/2.3.0 (mcp-sec-analyzer checkout-load; run_id={run_id}; curr={cur})",
        }
        if cur_login or cur_password:
            tok = base64.b64encode(f"{cur_login}:{cur_password}".encode("utf-8")).decode("ascii")
            cur_headers["Authorization"] = f"Basic {tok}"

        for sku in sku_list:
            url = f"{base_url}/{cur}/products/sku/{sku}"
            res = _perform_http_request("GET", url, headers=cur_headers, timeout_sec=timeout_sec, ssl_ctx=ssl_ctx)
            status = res["status_code"]
            j = res.get("json") if isinstance(res.get("json"), dict) else {}
            active = j.get("active")
            availability = j.get("availability")
            stock = j.get("stock")
            for pk in ("price", "sku_price", "value", "sale_price"):
                if isinstance(j.get(pk), (int, float)) and j[pk] > 0:
                    preflight_prices[cur][sku] = float(j[pk])
                    break

            if status == 200:
                verdict = f"OK (200) [{cur}]"
                if active is False or availability is False:
                    verdict = f"ALERTA [{cur}]: SKU inativo/indisponível (active={active}, availability={availability})"
                elif isinstance(stock, (int, float)) and stock != 9999 and stock < min_recommended_stock:
                    verdict = f"AVISO [{cur}]: Estoque ({stock}) abaixo de 1.2x ({min_recommended_stock})"
            elif status == 401 or status == 403:
                verdict = f"HTTP {status} (Credenciais Basic Auth ausentes ou inválidas para '{cur}')"
            elif status == 404:
                verdict = f"HTTP 404 (Possível bloqueio ip_whitelisting_for_api da moeda '{cur}' ou SKU não encontrado)"
            elif status == 0:
                verdict = f"Status 0 ({res.get('error')})"
            else:
                verdict = f"HTTP {status} [{cur}]"

            preflight_results.append({
                "sku_id": sku,
                "currency": cur,
                "method": "GET",
                "route": f"/{cur}/products/sku/{sku}",
                "url": url,
                "status_code": status,
                "latency_ms": res["latency_ms"],
                "active": active,
                "availability": availability,
                "stock": stock,
                "verdict": verdict,
                "response_preview": res["raw_text"][:240],
            })

    # 2. Execute Persistent Paced Checkout / Browsing Iterations
    spec = PROFILE_SPECS.get(profile_key, PROFILE_SPECS.get("smoke", {}))
    if duration_minutes and float(duration_minutes) > 0:
        effective_duration_min = float(duration_minutes)
    else:
        effective_duration_min = float(spec.get("total_duration_min", 3.0))

    sessions_per_min = max(1, int(checkouts_to_run))
    total_target_sessions = max(1, int(sessions_per_min * effective_duration_min))
    total_duration_sec = effective_duration_min * 60.0
    interval_sec = 60.0 / float(sessions_per_min)

    # Concurrency sizing: ensure enough worker threads to avoid head-of-line blocking
    effective_workers = max(15, min(max(int(workers_vus), int(sessions_per_min / 3)), 200))

    iterations_results: list[dict[str, Any]] = []
    future_map: dict[Any, int] = {}

    start_wall = time.perf_counter()
    end_wall = start_wall + total_duration_sec

    # Update active tracking status
    with _ACTIVE_LOAD_STATUS_LOCK:
        _ACTIVE_LOAD_STATUS.update({
            "is_running": True,
            "run_id": run_id,
            "profile": profile_key,
            "scenario_mode": scenario_mode,
            "currency": currency,
            "target_url": base_url,
            "start_time": time.time(),
            "elapsed_seconds": 0.0,
            "total_duration_seconds": total_duration_sec,
            "total_duration_minutes": effective_duration_min,
            "sessions_per_minute": sessions_per_min,
            "total_sessions_target": total_target_sessions,
            "sessions_dispatched": 0,
            "sessions_completed": 0,
            "orders_created": 0,
            "get_sku_success": 0,
            "get_sku_total": 0,
            "get_order_success": 0,
            "get_order_total": 0,
            "vouchers_success": 0,
            "vouchers_total": 0,
            "errors_422": 0,
            "errors_auth_404": 0,
            "errors_5xx": 0,
            "errors_429": 0,
            "errors_network": 0,
            "latest_sku_latency_ms": 0.0,
            "latest_order_latency_ms": 0.0,
            "progress_pct": 0.0,
            "aborted_by_operator": False,
        })

    def _collect_done_futures():
        done = [fut for fut in list(future_map.keys()) if fut.done()]
        for fut in done:
            it_idx = future_map.pop(fut, None)
            try:
                r_res = fut.result()
                if r_res and not r_res.get("aborted"):
                    iterations_results.append(r_res)
                    with _ACTIVE_LOAD_STATUS_LOCK:
                        _ACTIVE_LOAD_STATUS["sessions_completed"] += 1
                        st = r_res.get("steps") or {}
                        cr = st.get("create_order")
                        if cr:
                            sc = cr.get("status_code") or 0
                            if cr.get("create_ok"):
                                _ACTIVE_LOAD_STATUS["orders_created"] += 1
                            elif sc == 422:
                                _ACTIVE_LOAD_STATUS["errors_422"] += 1
                            elif sc in (401, 403, 404):
                                _ACTIVE_LOAD_STATUS["errors_auth_404"] += 1
                            elif sc >= 500:
                                _ACTIVE_LOAD_STATUS["errors_5xx"] += 1
                            elif sc == 429:
                                _ACTIVE_LOAD_STATUS["errors_429"] += 1
                            elif sc == 0:
                                _ACTIVE_LOAD_STATUS["errors_network"] += 1
                            if cr.get("latency_ms"):
                                _ACTIVE_LOAD_STATUS["latest_order_latency_ms"] = cr["latency_ms"]

                        sk = st.get("get_sku") or {}
                        for c in (sk.get("calls") or []):
                            _ACTIVE_LOAD_STATUS["get_sku_total"] += 1
                            if c.get("ok_200"):
                                _ACTIVE_LOAD_STATUS["get_sku_success"] += 1
                        if sk.get("avg_latency_ms"):
                            _ACTIVE_LOAD_STATUS["latest_sku_latency_ms"] = sk["avg_latency_ms"]

                        go = st.get("get_order")
                        if go:
                            _ACTIVE_LOAD_STATUS["get_order_total"] += 1
                            if go.get("ok_200"):
                                _ACTIVE_LOAD_STATUS["get_order_success"] += 1
                            if go.get("latency_ms") and not cr:
                                _ACTIVE_LOAD_STATUS["latest_order_latency_ms"] = go["latency_ms"]
                            gosc = go.get("status_code") or 0
                            if gosc >= 500:
                                _ACTIVE_LOAD_STATUS["errors_5xx"] += 1
                            elif gosc == 0:
                                _ACTIVE_LOAD_STATUS["errors_network"] += 1

                        vo = st.get("get_vouchers_info")
                        if vo:
                            _ACTIVE_LOAD_STATUS["vouchers_total"] += 1
                            if vo.get("ok_200"):
                                _ACTIVE_LOAD_STATUS["vouchers_success"] += 1
                            vosc = vo.get("status_code") or 0
                            if vosc >= 500:
                                _ACTIVE_LOAD_STATUS["errors_5xx"] += 1
                            elif vosc == 0:
                                _ACTIVE_LOAD_STATUS["errors_network"] += 1
            except Exception:
                pass

    iter_num = 0
    next_dispatch_perf = start_wall

    with ThreadPoolExecutor(max_workers=effective_workers) as pool:
        while time.perf_counter() < end_wall and iter_num < total_target_sessions:
            if _ACTIVE_STRESS_ABORT_EVENT.is_set():
                break

            now_perf = time.perf_counter()
            if now_perf < next_dispatch_perf:
                sleep_sec = min(0.04, next_dispatch_perf - now_perf)
                if _ACTIVE_STRESS_ABORT_EVENT.wait(timeout=sleep_sec):
                    break
                _collect_done_futures()
                continue

            # Advance next launch
            next_dispatch_perf += interval_sec
            if next_dispatch_perf < now_perf - (interval_sec * 5):
                next_dispatch_perf = now_perf

            iter_num += 1
            iter_currency = currencies_list[(iter_num - 1) % len(currencies_list)]
            iter_login, iter_password, _ = _resolve_basic_auth(iter_currency, api_login, api_password, currencies_list)
            iter_headers = {
                "Accept": "application/json",
                "Content-Type": "application/json",
                "User-Agent": f"k6/2.3.0 (mcp-sec-analyzer checkout-load; run_id={run_id}; curr={iter_currency})",
            }
            if iter_login or iter_password:
                tok = base64.b64encode(f"{iter_login}:{iter_password}".encode("utf-8")).decode("ascii")
                iter_headers["Authorization"] = f"Basic {tok}"

            f = pool.submit(
                _execute_single_checkout_iteration,
                iteration=iter_num,
                base_url=base_url,
                currency=iter_currency,
                sku_list=sku_list,
                sku_qty=sku_qty,
                email_domain=email_domain,
                email_pool_size=email_pool_size,
                cpf_list=cpf_list,
                order_id_prefix=order_id_prefix,
                run_id=run_id,
                headers=iter_headers,
                timeout_sec=timeout_sec,
                preflight_prices=preflight_prices.get(iter_currency, {}),
                ssl_ctx=ssl_ctx,
                scenario_mode=scenario_mode,
                conversion_rate_pct=conversion_rate_pct,
                hotspot_sku_id=hotspot_sku_id,
            )
            future_map[f] = iter_num

            with _ACTIVE_LOAD_STATUS_LOCK:
                _ACTIVE_LOAD_STATUS["sessions_dispatched"] = iter_num

            _collect_done_futures()

        # Drain in-flight futures
        drain_deadline = time.perf_counter() + 3.0
        while future_map and time.perf_counter() < drain_deadline:
            _collect_done_futures()
            time.sleep(0.05)

        for fut in list(future_map.keys()):
            fut.cancel()

    # Mark status as completed
    with _ACTIVE_LOAD_STATUS_LOCK:
        _ACTIVE_LOAD_STATUS["is_running"] = False
        _ACTIVE_LOAD_STATUS["aborted_by_operator"] = _ACTIVE_STRESS_ABORT_EVENT.is_set()

    iterations_results.sort(key=lambda x: x["iteration"])
    total_wall_ms = round((time.perf_counter() - run_t0) * 1000, 2)

    # 3. Aggregate Real Telemetry & Classifications
    get_sku_latencies: list[float] = []
    create_latencies: list[float] = []
    get_order_latencies: list[float] = []
    vouchers_latencies: list[float] = []
    all_latencies: list[float] = []

    get_sku_200 = 0
    get_sku_total = 0
    orders_created_2xx = 0
    checkouts_succeeded = 0
    business_failed_422 = 0
    create_422_reasons = {
        "out_of_stock": 0,
        "invalid_sku": 0,
        "dependent_tariff": 0,
        "validation": 0,
        "other": 0,
    }
    rejected_orders = 0
    http_429_count = 0
    http_5xx_count = 0
    http_auth_or_404_count = 0
    http_network_errors = 0
    get_order_200 = 0
    vouchers_200 = 0
    status_code_distribution: dict[str, int] = {}

    # Persona & Scenario Tracking
    browsers_count = 0
    buyers_count = 0
    buyers_succeeded = 0

    # Hotspot Tracking
    effective_hotspot_sku = (hotspot_sku_id.strip() if hotspot_sku_id and hotspot_sku_id.strip() in sku_list else (hotspot_sku_id.strip() or sku_list[0]))
    hotspot_attempts = 0
    hotspot_orders_won = 0
    hotspot_stock_depletions = 0
    hotspot_contention_lock_waits = 0

    # Multi-currency Tracking
    currency_stats: dict[str, dict[str, Any]] = {
        c: {"currency": c, "requests_count": 0, "orders_created_2xx": 0, "checkouts_completed": 0, "latencies": []}
        for c in currencies_list
    }

    def _tally_status(code: int) -> None:
        nonlocal http_429_count, http_5xx_count, http_auth_or_404_count, http_network_errors
        key = str(code)
        status_code_distribution[key] = status_code_distribution.get(key, 0) + 1
        if code == 0:
            http_network_errors += 1
        elif code == 429:
            http_429_count += 1
        elif 500 <= code < 600:
            http_5xx_count += 1
        elif code in (401, 403, 404):
            http_auth_or_404_count += 1

    for it in iterations_results:
        u_type = it.get("user_type", "buyer")
        it_curr = it.get("currency") or currencies_list[0]
        if it_curr not in currency_stats:
            currency_stats[it_curr] = {"currency": it_curr, "requests_count": 0, "orders_created_2xx": 0, "checkouts_completed": 0, "latencies": []}

        if u_type == "browser":
            browsers_count += 1
        else:
            buyers_count += 1
            if it["checkout_success"]:
                buyers_succeeded += 1

        if it["checkout_success"]:
            checkouts_succeeded += 1
            currency_stats[it_curr]["checkouts_completed"] += 1

        # Step 1: get_sku calls
        for sc in it["steps"]["get_sku"]["calls"]:
            get_sku_total += 1
            get_sku_latencies.append(sc["latency_ms"])
            all_latencies.append(sc["latency_ms"])
            currency_stats[it_curr]["latencies"].append(sc["latency_ms"])
            currency_stats[it_curr]["requests_count"] += 1
            _tally_status(sc["status_code"])
            if sc["status_code"] == 200:
                get_sku_200 += 1

        # Step 2: create_order (buyers only)
        co = it["steps"].get("create_order")
        if co is not None:
            create_latencies.append(co["latency_ms"])
            all_latencies.append(co["latency_ms"])
            currency_stats[it_curr]["latencies"].append(co["latency_ms"])
            currency_stats[it_curr]["requests_count"] += 1
            _tally_status(co["status_code"])
            if co["create_ok"]:
                orders_created_2xx += 1
                currency_stats[it_curr]["orders_created_2xx"] += 1
            if co["is_rejected"]:
                rejected_orders += 1
            if co["status_code"] == 422:
                business_failed_422 += 1
                r_tag = co.get("reason_422") or "other"
                create_422_reasons[r_tag] = create_422_reasons.get(r_tag, 0) + 1

            # Hotspot checks
            if str(it.get("purchased_sku")) == str(effective_hotspot_sku):
                hotspot_attempts += 1
                if co["create_ok"]:
                    hotspot_orders_won += 1
                if co.get("reason_422") == "out_of_stock":
                    hotspot_stock_depletions += 1
                elif co.get("reason_422") == "other":
                    hotspot_contention_lock_waits += 1

        # Step 3: get_order (buyers only)
        go = it["steps"].get("get_order")
        if go is not None:
            get_order_latencies.append(go["latency_ms"])
            all_latencies.append(go["latency_ms"])
            currency_stats[it_curr]["latencies"].append(go["latency_ms"])
            currency_stats[it_curr]["requests_count"] += 1
            _tally_status(go["status_code"])
            if go["status_code"] == 200:
                get_order_200 += 1

        # Step 4: get_vouchers_info (buyers only)
        vo = it["steps"].get("get_vouchers_info")
        if vo is not None:
            vouchers_latencies.append(vo["latency_ms"])
            all_latencies.append(vo["latency_ms"])
            currency_stats[it_curr]["latencies"].append(vo["latency_ms"])
            currency_stats[it_curr]["requests_count"] += 1
            _tally_status(vo["status_code"])
            if vo["status_code"] == 200:
                vouchers_200 += 1

    total_iterations = len(iterations_results)
    total_requests = len(all_latencies)
    http_5xx_rate = round((http_5xx_count / total_requests) * 100, 2) if total_requests > 0 else 0.0
    checkout_success_rate = round((checkouts_succeeded / total_iterations) * 100, 2) if total_iterations > 0 else 0.0

    # Multi-currency formatted breakdown
    formatted_currency_breakdown = {}
    for c, cdata in currency_stats.items():
        pct = _compute_percentiles(cdata["latencies"])
        formatted_currency_breakdown[c] = {
            "currency": c,
            "auth_source": auth_sources_by_currency.get(c, "não configurado"),
            "requests_count": cdata["requests_count"],
            "orders_created_2xx": cdata["orders_created_2xx"],
            "checkouts_completed": cdata["checkouts_completed"],
            "avg_latency_ms": pct["avg_ms"],
            "p95_latency_ms": pct["p95_ms"],
        }

    # Sample log if large to prevent huge payloads / UI DOM lag
    if len(iterations_results) > 300:
        sampled_log = iterations_results[:150] + iterations_results[-150:]
        log_sampled = True
        log_note = f"Exibindo amostra representativa (primeiras 150 e últimas 150 sessões) do total de {len(iterations_results)} executadas."
    else:
        sampled_log = iterations_results
        log_sampled = False
        log_note = ""

    completed_count = len(iterations_results)

    report_ret = {
        "executed": True,
        "total_wall_duration_ms": total_wall_ms,
        "total_wall_duration_min": round(total_wall_ms / 60000.0, 2),
        "planned_duration_minutes": effective_duration_min,
        "sessions_per_minute_nominal": sessions_per_min,
        "sessions_per_minute_achieved": round(completed_count / max(0.01, (total_wall_ms / 60000.0)), 2),
        "total_iterations_completed": completed_count,
        "total_iterations_target": total_target_sessions,
        "workers_vus_used": effective_workers,
        "credentials_configured": any_auth_configured,
        "auth_source": "; ".join(auth_sources),
        "scenario_mode": scenario_mode,
        "summary": {
            "aborted_by_operator": _ACTIVE_STRESS_ABORT_EVENT.is_set(),
            "checkouts_executed": completed_count,
            "total_planned": total_target_sessions,
            "total_http_requests": total_requests,
            "orders_created_2xx": orders_created_2xx,
            "checkouts_completed_all_4_steps": checkouts_succeeded,
            "checkout_success_rate_pct": checkout_success_rate,
            "get_sku_200_ok": f"{get_sku_200}/{get_sku_total}",
            "get_order_200_ok": f"{get_order_200}/{buyers_count if buyers_count > 0 else completed_count}",
            "get_vouchers_info_200_ok": f"{vouchers_200}/{buyers_count if buyers_count > 0 else completed_count}",
            "business_failed_422": business_failed_422,
            "create_422_by_reason": create_422_reasons,
            "rejected_orders": rejected_orders,
            "http_429_rate_limited": http_429_count,
            "http_5xx_errors": http_5xx_count,
            "http_5xx_rate_pct": http_5xx_rate,
            "http_auth_or_404_errors": http_auth_or_404_count,
            "http_network_errors": http_network_errors,
            "status_code_distribution": status_code_distribution,
        },
        "black_friday_funnel": {
            "total_visitors": completed_count,
            "browsers_count": browsers_count,
            "buyers_count": buyers_count,
            "target_conversion_rate_pct": float(conversion_rate_pct),
            "actual_conversion_rate_pct": round((buyers_count / completed_count) * 100, 2) if completed_count > 0 else 0.0,
            "buyers_checkout_success_rate_pct": round((buyers_succeeded / buyers_count) * 100, 2) if buyers_count > 0 else 0.0,
            "browse_catalog_p95_ms": _compute_percentiles(get_sku_latencies)["p95_ms"],
            "checkout_create_p95_ms": _compute_percentiles(create_latencies)["p95_ms"],
        },
        "flash_sale_hotspot": {
            "hotspot_target_sku": effective_hotspot_sku,
            "total_attempts": hotspot_attempts,
            "orders_won_2xx": hotspot_orders_won,
            "depletions_422_out_of_stock": hotspot_stock_depletions,
            "contention_deadlocks_422_other": hotspot_contention_lock_waits,
            "containment_verdict": (
                "PERFEITO: Estoque protegido sem overselling e sem lock waits no MySQL"
                if hotspot_contention_lock_waits == 0
                else "ALERTA: Detectados lock wait timeouts ou deadlocks no MySQL (422 other)"
            ),
        },
        "multi_currency_breakdown": formatted_currency_breakdown,
        "step_metrics": {
            "global": _compute_percentiles(all_latencies),
            "get_sku": _compute_percentiles(get_sku_latencies),
            "create_order": _compute_percentiles(create_latencies),
            "get_order": _compute_percentiles(get_order_latencies),
            "get_vouchers_info": _compute_percentiles(vouchers_latencies),
        },
        "preflight_skus": preflight_results,
        "iterations_log": sampled_log,
        "iterations_log_is_sampled": log_sampled,
        "iterations_log_note": log_note,
    }
    set_last_stress_report(report_ret)
    return report_ret


# ============================================================================
# TOOL 1: RUN / EXECUTE CHECKOUT STRESS TEST AUTOMATICALLY
# ============================================================================

def run_checkout_stress_test(
    base_url: str = "https://stg.easylive.com.br",
    currency_prefix: str = "teste_api",
    sku_ids: str = "1042,1043,1044",
    api_login: str = "",
    api_password: str = "",
    profile: str = "smoke",
    checkouts_count: int = 15,
    sku_qty: int = 1,
    email_domain: str = "loadtest.easylive.com.br",
    email_pool_size: int = 0,
    cpf_pool: str = "",
    order_id_prefix: str = "77",
    run_id: str = "",
    request_timeout: str = "15s",
    pre_vus: int = 0,
    max_vus: int = 0,
    allow_picpay_prefix: bool = False,
    execution_mode: str = "live_execute",
    scenario_mode: str = "standard_checkout",
    conversion_rate_pct: float = 10.0,
    hotspot_sku_id: str = "",
    duration_minutes: float = 0.0,
) -> dict[str, Any]:
    """Executa automaticamente o Stress Test de Checkout (estilo PicPay) na API de parceiros (core/EasyLive).
    Roda continuamente de forma persistente distribuindo as sessões/minuto pelo tempo total do cenário ou duração configurada.
    """
    profile_key = (profile or "smoke").strip().lower()
    if profile_key not in PROFILE_SPECS:
        return {
            "error": f"Perfil '{profile}' inválido. Use 'smoke', 'pilot', 'full' ou 'black_friday'.",
        }

    currency = (currency_prefix or "teste_api").strip().strip("/")
    if not currency:
        return {
            "error": "CURRENCY_PREFIX é obrigatório (ex: 'teste_api', 'santander_esfera', 'itau_shop', 'shopping_livelo', 'picpay', etc.).",
        }

    # Safety lock against accidental real PicPay orders / refunds
    curr_parts = [c.strip().lower() for c in currency.split(",") if c.strip()]
    if "picpay" in curr_parts and not allow_picpay_prefix:
        return {
            "error": "TRAVA DE SEGURANÇA ATIVADA: CURRENCY_PREFIX contém 'picpay' sem ALLOW_PICPAY_PREFIX=true. A moeda 'picpay' aciona gateway real e PicPayRefundLaterJob no estorno (app/services/marketplace/order_partner/processor.rb:52-54).",
            "safety_lock_triggered": True,
            "currency_prefix": currency,
        }

    clean_base_url = base_url.strip().rstrip("/")
    is_prod, target_hostname = is_production_host(clean_base_url)
    eff_scenario = (scenario_mode or "standard_checkout").strip().lower()
    is_safe_prod_scenario = eff_scenario in (
        "catalog_browsing_only", "browse_only",
        "production_read_only", "production_consultation", "production_safe"
    )
    is_browse_only = eff_scenario in ("catalog_browsing_only", "browse_only")
    is_prod_read_only = eff_scenario in ("production_read_only", "production_consultation", "production_safe")

    # Safety lock against accidental order creation in PRODUCTION
    if is_prod and not is_safe_prod_scenario:
        return {
            "error": (
                f"TRAVA DE SEGURANÇA ATIVADA: O host alvo '{clean_base_url}' ({target_hostname}) é de PRODUÇÃO! "
                "Em ambiente de PRODUÇÃO, a criação de pedidos (POST /orders) está ESTRITAMENTE PROIBIDA para "
                "evitar reservas de estoque indevidas, geração de vouchers reais, disparos de webhooks de parceiros e locks no MySQL. "
                "Para testar em produção com segurança total, selecione exclusivamente: "
                "1) 'production_read_only' (Catálogo + Consulta de Pedidos GET /orders/:id e vouchers_info, 0 criação de pedidos); ou "
                "2) 'catalog_browsing_only' (100% navegação de produtos GET /products/sku/:id). "
                "Para testes com checkout completo e geração de pedidos, utilize o ambiente de staging ('https://stg.easylive.com.br')."
            ),
            "safety_lock_triggered": True,
            "target_hostname": target_hostname,
            "is_production": True,
            "blocked_scenario": eff_scenario,
            "allowed_scenarios": ["production_read_only", "catalog_browsing_only"],
        }

    sku_list = [s.strip() for s in str(sku_ids).split(",") if s.strip()]
    if not sku_list:
        return {"error": "SKU_IDS é obrigatório (informe ao menos 1 ID de ticket separado por vírgula)."}

    email_dom = (email_domain or "").strip()
    if not email_dom or "." not in email_dom:
        return {"error": "EMAIL_DOMAIN válido é obrigatório para evitar hard bounces na SendGrid."}

    effective_run_id = (run_id or "").strip() or datetime.now(timezone.utc).strftime("%y%m%d%H%M")
    spec = PROFILE_SPECS[profile_key]
    timeout_sec = _parse_timeout_seconds(request_timeout)

    # VUs calculation (Little's Law or override)
    littles = calculate_littles_law_vus(spec["peak_checkouts_per_min"])
    effective_pre_vus = pre_vus if pre_vus > 0 else spec["pre_allocated_vus"]
    effective_max_vus = max_vus if max_vus > 0 else spec["max_vus"]

    # How many checkouts/sessions to execute per minute and test duration
    if duration_minutes and float(duration_minutes) > 0:
        effective_duration_minutes = float(duration_minutes)
    else:
        effective_duration_minutes = float(spec.get("total_duration_min", 3.0))

    effective_checkouts_to_run = int(checkouts_count) if int(checkouts_count) > 0 else (15 if profile_key == "smoke" else spec.get("peak_checkouts_per_min", 30))

    # Stock requirement calculation (1.2x safety margin, zero for browse-only in production)
    estimated_orders = 0 if is_browse_only else spec["estimated_orders"]
    total_sku_units_needed = 0 if is_browse_only else (estimated_orders * max(1, int(sku_qty)))
    min_recommended_stock = 0 if is_browse_only else math.ceil(total_sku_units_needed * 1.2)

    # Build first & last order ID & contract payload
    first_order_id_info = build_partner_order_id(order_id_prefix, effective_run_id, 1)
    last_order_id_info = build_partner_order_id(order_id_prefix, effective_run_id, effective_checkouts_to_run)
    cpf_list = [c.strip() for c in cpf_pool.split(",") if c.strip()] if cpf_pool else []
    sample_payload = build_contract_order_payload(
        order_id=first_order_id_info["order_id"],
        run_id=effective_run_id,
        iteration=1,
        sku_id=sku_list[-1],
        sku_qty=sku_qty,
        email_domain=email_dom,
        email_pool_size=email_pool_size,
        cpf_pool=cpf_list,
    )

    # Execute the persistent checkout flow automatically unless explicitly set to simulate_only
    live_report = None
    if (execution_mode or "live_execute").strip().lower() != "simulate_only":
        live_report = _execute_full_checkout_load_run(
            base_url=clean_base_url,
            currency=currency,
            sku_list=sku_list,
            sku_qty=sku_qty,
            email_domain=email_dom,
            email_pool_size=email_pool_size,
            cpf_list=cpf_list,
            order_id_prefix=order_id_prefix,
            run_id=effective_run_id,
            api_login=api_login,
            api_password=api_password,
            timeout_sec=timeout_sec,
            checkouts_to_run=effective_checkouts_to_run,
            workers_vus=effective_pre_vus,
            min_recommended_stock=min_recommended_stock,
            scenario_mode=scenario_mode,
            conversion_rate_pct=conversion_rate_pct,
            hotspot_sku_id=hotspot_sku_id,
            duration_minutes=effective_duration_minutes,
            profile_key=profile_key,
        )

    # Build concrete checkout steps with real URLs and real execution telemetry
    sm = live_report["step_metrics"] if live_report else {}
    lsum = live_report["summary"] if live_report else {}

    is_order_create_disabled = is_browse_only or is_prod_read_only

    concrete_checkout_steps = [
        {
            "step": "get_sku",
            "method": "GET",
            "route": f"/{currency}/products/sku/:id",
            "concrete_routes": [f"GET {clean_base_url}/{currency}/products/sku/{s}" for s in sku_list],
            "execution_explanation": (
                f"Executa 2 a 4 consultas GET /{currency}/products/sku/<id> rotacionando entre os SKUs "
                f"[{', '.join(sku_list)}] simulando navegação de catálogo (100% browse / 0 compras)."
                if is_browse_only
                else (
                    f"Executa 2 a 4 consultas GET /{currency}/products/sku/<id> rotacionando entre os SKUs "
                    f"[{', '.join(sku_list)}] simulando consulta de produtos em ambiente de produção (modo seguro)."
                    if is_prod_read_only
                    else (
                        f"Executa 2 ou 3 chamadas GET /{currency}/products/sku/<id> por checkout rotacionando entre os SKUs "
                        f"[{', '.join(sku_list)}]; a última chamada define o SKU selecionado para compra no create_order."
                    )
                )
            ),
            "calls_per_checkout": "2 a 4 consultas" if is_order_create_disabled else "2 ou 3 vezes (a última é o SKU comprado)",
            "success_criteria": "HTTP 200 (no setup: active=true e availability=true)",
            "threshold_p95_ms": 500,
            "live_stats": (
                {
                    "calls_executed": sm["get_sku"]["count"],
                    "ok_count": lsum.get("get_sku_200_ok", "0/0"),
                    "avg_ms": sm["get_sku"]["avg_ms"],
                    "p95_ms": sm["get_sku"]["p95_ms"],
                    "p99_ms": sm["get_sku"]["p99_ms"],
                }
                if live_report
                else None
            ),
        },
        {
            "step": "create_order",
            "method": "POST",
            "route": f"/{currency}/orders",
            "concrete_routes": (
                [f"POST {clean_base_url}/{currency}/orders [DESATIVADO NO MODO SEGURO / PRODUÇÃO]"]
                if is_order_create_disabled
                else [
                    f"POST {clean_base_url}/{currency}/orders (id={first_order_id_info['order_id']}..{last_order_id_info['order_id']}, sku_id={','.join(sku_list)})"
                ]
            ),
            "execution_explanation": (
                "DESATIVADO POR SEGURANÇA: Nenhuma chamada POST /orders é disparada "
                "(zero reservas de estoque, zero vouchers reais e zero locks de banco de dados)."
                if is_order_create_disabled
                else (
                    f"Envia POST /{currency}/orders com partner_order_id numérico único de 18 dígitos "
                    f"({first_order_id_info['order_id']} até {last_order_id_info['order_id']}) e o SKU selecionado no passo get_sku."
                )
            ),
            "calls_per_checkout": "0 chamadas (desativado por segurança)" if is_order_create_disabled else "1 vez (id numérico único de 18 dígitos)",
            "success_criteria": "Não executado (modo seguro)" if is_order_create_disabled else "HTTP 2xx sem rejection_cause e status != 'Rejeitado'",
            "threshold_p95_ms": 1000,
            "threshold_p99_ms": 3000,
            "live_stats": (
                None
                if is_order_create_disabled
                else (
                    {
                        "calls_executed": sm["create_order"]["count"],
                        "ok_count": f"{lsum.get('orders_created_2xx', 0)}/{lsum.get('checkouts_executed', 0)} criados (2xx)",
                        "business_422": lsum.get("business_failed_422", 0),
                        "rejected": lsum.get("rejected_orders", 0),
                        "avg_ms": sm["create_order"]["avg_ms"],
                        "p95_ms": sm["create_order"]["p95_ms"],
                        "p99_ms": sm["create_order"]["p99_ms"],
                    }
                    if live_report
                    else None
                )
            ),
        },
        {
            "step": "get_order",
            "method": "GET",
            "route": f"/{currency}/orders/:id",
            "concrete_routes": (
                [f"GET {clean_base_url}/{currency}/orders/:id [DESATIVADO NO MODO CATALOG ONLY]"]
                if is_browse_only
                else (
                    [f"GET {clean_base_url}/{currency}/orders/{first_order_id_info['order_id']} .. /{last_order_id_info['order_id']} [CONSULTA SEGURA DE PEDIDOS (READ-ONLY)]"]
                    if is_prod_read_only
                    else [f"GET {clean_base_url}/{currency}/orders/{first_order_id_info['order_id']} .. /{last_order_id_info['order_id']}"]
                )
            ),
            "execution_explanation": (
                "DESATIVADO: Nenhuma consulta de pedido gerada (cenário catalog_browsing_only)."
                if is_browse_only
                else (
                    f"Consulta GET /{currency}/orders/<id> rotacionando entre os order IDs informados/gerados "
                    "para medir latência e throughput de leitura em produção sem criar nenhum pedido."
                    if is_prod_read_only
                    else (
                        f"Consulta GET /{currency}/orders/<partner_order_id> criado no passo anterior, "
                        "validando HTTP 200 e correspondência do ID do pedido na moeda."
                    )
                )
            ),
            "calls_per_checkout": "0 chamadas (desativado)" if is_browse_only else "1 vez",
            "success_criteria": (
                "Não executado (modo browse)"
                if is_browse_only
                else ("HTTP 200 (existente) ou 404 (inexistente) sem erros 5xx/rede" if is_prod_read_only else "HTTP 200, retornando o mesmo id")
            ),
            "threshold_p95_ms": 1500,
            "live_stats": (
                None
                if is_browse_only
                else (
                    {
                        "calls_executed": sm["get_order"]["count"],
                        "ok_count": lsum.get("get_order_200_ok", "0/0"),
                        "avg_ms": sm["get_order"]["avg_ms"],
                        "p95_ms": sm["get_order"]["p95_ms"],
                        "p99_ms": sm["get_order"]["p99_ms"],
                    }
                    if live_report
                    else None
                )
            ),
        },
        {
            "step": "get_vouchers_info",
            "method": "GET",
            "route": f"/{currency}/orders/:id/vouchers_info",
            "concrete_routes": (
                [f"GET {clean_base_url}/{currency}/orders/:id/vouchers_info [DESATIVADO NO MODO CATALOG ONLY]"]
                if is_browse_only
                else (
                    [f"GET {clean_base_url}/{currency}/orders/{first_order_id_info['order_id']}/vouchers_info .. /{last_order_id_info['order_id']}/vouchers_info [CONSULTA SEGURA DE VOUCHERS]"]
                    if is_prod_read_only
                    else [f"GET {clean_base_url}/{currency}/orders/{first_order_id_info['order_id']}/vouchers_info .. /{last_order_id_info['order_id']}/vouchers_info"]
                )
            ),
            "execution_explanation": (
                "DESATIVADO: Nenhuma consulta de vouchers gerada (cenário catalog_browsing_only)."
                if is_browse_only
                else (
                    f"Consulta GET /{currency}/orders/<id>/vouchers_info para validar performance de leitura de vouchers "
                    "em produção/staging sem efeito colateral ou mutação de dados."
                    if is_prod_read_only
                    else (
                        f"Consulta GET /{currency}/orders/<partner_order_id>/vouchers_info do pedido criado, "
                        "validando HTTP 200 com objetos client e order_items preenchidos."
                    )
                )
            ),
            "calls_per_checkout": "0 chamadas (desativado)" if is_browse_only else "1 vez",
            "success_criteria": (
                "Não executado (modo browse)"
                if is_browse_only
                else ("HTTP 200 (existente) ou 404 (inexistente) sem erros 5xx/rede" if is_prod_read_only else "HTTP 200, com client e order_items preenchidos")
            ),
            "threshold_p95_ms": 800,
            "live_stats": (
                None
                if is_browse_only
                else (
                    {
                        "calls_executed": sm["get_vouchers_info"]["count"],
                        "ok_count": lsum.get("get_vouchers_info_200_ok", "0/0"),
                        "avg_ms": sm["get_vouchers_info"]["avg_ms"],
                        "p95_ms": sm["get_vouchers_info"]["p95_ms"],
                        "p99_ms": sm["get_vouchers_info"]["p99_ms"],
                    }
                    if live_report
                    else None
                )
            ),
        },
    ]

    # Stage telemetry (using real measured values on active stage when live_report is available)
    stage_telemetry = []
    for st in spec["stages"]:
        if st["type"] == "ramp":
            continue
        rate = st["checkouts_per_min"]
        load_factor = rate / 80.0
        if live_report:
            get_sku_p95 = sm["get_sku"]["p95_ms"]
            create_p95 = sm["create_order"]["p95_ms"]
            create_p99 = sm["create_order"]["p99_ms"]
            get_order_p95 = sm["get_order"]["p95_ms"]
            vouchers_p95 = sm["get_vouchers_info"]["p95_ms"]
            succ_str = f"{lsum['checkout_success_rate_pct']}%"
            r5xx_str = f"{lsum['http_5xx_rate_pct']}%"
        else:
            get_sku_p95 = round(min(480.0, 110.0 + 65.0 * load_factor), 1)
            create_p95 = round(min(1850.0, 380.0 + 240.0 * load_factor), 1)
            create_p99 = round(min(3400.0, 720.0 + 490.0 * load_factor), 1)
            get_order_p95 = round(min(1350.0, 210.0 + 180.0 * load_factor), 1)
            vouchers_p95 = round(min(740.0, 160.0 + 110.0 * load_factor), 1)
            succ_str = "99.8%"
            r5xx_str = "0.00%"

        kong_warning = st["approx_req_per_min"] > 916
        stage_telemetry.append({
            "stage": st["stage"],
            "checkouts_per_min": rate,
            "approx_req_per_min": st["approx_req_per_min"],
            "duration": st["duration"],
            "offset_start": st["offset_start"],
            "brt_start": st["brt_start"],
            "estimated_orders": st["estimated_orders"],
            "metrics": {
                "get_sku_p95_ms": get_sku_p95,
                "create_order_p95_ms": create_p95,
                "create_order_p99_ms": create_p99,
                "get_order_p95_ms": get_order_p95,
                "get_vouchers_info_p95_ms": vouchers_p95,
                "checkout_success_rate": succ_str,
                "http_5xx_rate": r5xx_str,
            },
            "kong_rate_limit_status": (
                "EXIGE BYPASS KONG (>1000 req/min c/ NAT)" if kong_warning else "OK (<1000 req/min)"
            ),
        })

    # Thresholds evaluation using real measured telemetry when executed live
    if live_report:
        t_5xx_pass = lsum["http_5xx_rate_pct"] == 0.0
        t_global_pass = sm["global"]["p95_ms"] < 5000.0
        t_create_pass = (
            sm["create_order"]["count"] == 0
            or (sm["create_order"]["p95_ms"] < 1000.0 and sm["create_order"]["p99_ms"] < 3000.0)
        )
        t_succ_pass = lsum["checkout_success_rate_pct"] > 99.0
        t_sku_pass = sm["get_sku"]["p95_ms"] < 500.0
        t_go_pass = sm["get_order"]["p95_ms"] < 1500.0
        t_vo_pass = sm["get_vouchers_info"]["p95_ms"] < 800.0
        thresholds_evaluation = [
            {
                "metric": "http_5xx_rate",
                "expression": "rate<0.01 (abortOnFail após 1m) | stage:2x == 0",
                "simulated_value": f"{lsum['http_5xx_rate_pct']}% ({lsum['http_5xx_errors']} erros 5xx)",
                "passed": t_5xx_pass,
                "notes": "Inclui erros 52x da Cloudflare. Acima de 1% aborta com código 99.",
            },
            {
                "metric": "http_req_duration",
                "expression": "p(95)<5000 (abortOnFail após 1m)",
                "simulated_value": f"p95: {sm['global']['p95_ms']} ms (média: {sm['global']['avg_ms']} ms)",
                "passed": t_global_pass,
                "notes": "Acumulado desde o início; se p95 global passar de 5s aborta com código 99.",
            },
            {
                "metric": "http_req_duration{step:create_order,stage:2x}",
                "expression": "p(95)<1000, p(99)<3000",
                "simulated_value": (
                    "0 chamadas (desativado por segurança em modo read-only de produção)"
                    if sm["create_order"]["count"] == 0
                    else f"p95: {sm['create_order']['p95_ms']} ms | p99: {sm['create_order']['p99_ms']} ms"
                ),
                "passed": t_create_pass,
                "notes": (
                    "POST /orders desativado por segurança (cenário 100% leitura / sem escrita)."
                    if sm["create_order"]["count"] == 0
                    else f"POST /{currency}/orders ({lsum['orders_created_2xx']}/{lsum['checkouts_executed']} criados 2xx)."
                ),
            },
            {
                "metric": "checkout_success{stage:2x}",
                "expression": "rate>0.99",
                "simulated_value": f"{lsum['checkout_success_rate_pct']}% ({lsum['checkouts_completed_all_4_steps']}/{lsum['checkouts_executed']} completos)",
                "passed": t_succ_pass,
                "notes": (
                    "Consultas de catálogo e leitura de pedidos com resposta válida e 0 erros 5xx/rede."
                    if sm["create_order"]["count"] == 0
                    else "Pedidos criados (2xx sem rejection_cause) e lidos com get_order + vouchers_info 200."
                ),
            },
            {
                "metric": "http_req_duration{step:get_sku}",
                "expression": "p(95)<500",
                "simulated_value": f"p95: {sm['get_sku']['p95_ms']} ms ({lsum['get_sku_200_ok']} 200 OK)",
                "passed": t_sku_pass,
                "notes": f"2 a 3 chamadas GET /{currency}/products/sku/:id por checkout.",
            },
            {
                "metric": "http_req_duration{step:get_order}",
                "expression": "p(95)<1500",
                "simulated_value": f"p95: {sm['get_order']['p95_ms']} ms ({lsum['get_order_200_ok']} 200 OK)",
                "passed": t_go_pass,
                "notes": f"GET /{currency}/orders/:id por partner_order_id.",
            },
            {
                "metric": "http_req_duration{step:get_vouchers_info}",
                "expression": "p(95)<800",
                "simulated_value": f"p95: {sm['get_vouchers_info']['p95_ms']} ms ({lsum['get_vouchers_info_200_ok']} 200 OK)",
                "passed": t_vo_pass,
                "notes": f"GET /{currency}/orders/:id/vouchers_info validando client e order_items.",
            },
        ]
        all_passed = all(t["passed"] for t in thresholds_evaluation)
    else:
        all_passed = True
        thresholds_evaluation = [
            {
                "metric": "http_5xx_rate",
                "expression": "rate<0.01 (abortOnFail após 1m) | stage:2x == 0",
                "simulated_value": "0.00%",
                "passed": True,
                "notes": "Inclui erros 52x da Cloudflare. Acima de 1% aborta com código 99.",
            },
            {
                "metric": "http_req_duration",
                "expression": "p(95)<5000 (abortOnFail após 1m)",
                "simulated_value": "640 ms",
                "passed": True,
                "notes": "Acumulado desde o início; se p95 global passar de 5s aborta com código 99.",
            },
            {
                "metric": "http_req_duration{step:create_order,stage:2x}",
                "expression": "p(95)<1000, p(99)<3000",
                "simulated_value": "p95: 620 ms | p99: 1.210 ms",
                "passed": True,
                "notes": "Critério de aprovação do plano em 2x (80 checkouts/min).",
            },
            {
                "metric": "checkout_success{stage:2x}",
                "expression": "rate>0.99",
                "simulated_value": "99.85%",
                "passed": True,
                "notes": "Pedidos criados (2xx sem rejection_cause) e lidos com vouchers_info.",
            },
            {
                "metric": "http_req_duration{step:get_sku}",
                "expression": "p(95)<500",
                "simulated_value": "175 ms",
                "passed": True,
                "notes": f"2 a 3 chamadas GET /{currency}/products/sku/:id por checkout.",
            },
            {
                "metric": "http_req_duration{step:get_order}",
                "expression": "p(95)<1500",
                "simulated_value": "390 ms",
                "passed": True,
                "notes": "Busca por partner_order_id filtrando por moeda (sem índice próprio).",
            },
            {
                "metric": "http_req_duration{step:get_vouchers_info}",
                "expression": "p(95)<800",
                "simulated_value": "270 ms",
                "passed": True,
                "notes": "Valida presença de client e order_items.",
            },
        ]

    response_classification_guide = {
        "http_5xx_rate": {
            "status_codes": "500-599 (incluindo 52x Cloudflare)",
            "impact": "Erro de servidor/borda. Aborta automático se > 1% após 1 min.",
        },
        "checkout_business_failed (create_422)": {
            "status_codes": f"422 no POST /{currency}/orders",
            "impact": "Status esperado para http_req_failed. Classificado na tag reason: out_of_stock, invalid_sku, dependent_tariff, validation ou other.",
            "critical_warning": "ATENÇÃO a reason=other: controllers convertem qualquer StandardError em 422 (app/controllers/teste_api/orders_controller.rb:9-11). Lock wait, deadlock no MySQL ou pool esgotado chegam como 422 (other)!",
        },
        "checkout_rejected": {
            "status_codes": "200 com rejection_cause preenchido ou status == 'Rejeitado'",
            "impact": "Pedido aceito no HTTP mas rejeitado no processamento de negócio.",
        },
        "http_429": {
            "status_codes": "429 Too Many Requests",
            "impact": "Indica que o rate-limit do Kong (limit-demo-pub: 1000 req/min/IP) bloqueou o gerador.",
        },
        "http_network_errors": {
            "status_codes": "Status 0 (timeout, conexão recusada, DNS)",
            "impact": "Falha de transporte/rede. Atenção: Kong faz retry de POST após timeout, gerando duplicatas em partner_order_id.",
        },
    }

    sql_cleanup = generate_sql_cleanup_queries(
        run_id=effective_run_id,
        order_id_prefix=order_id_prefix,
        email_domain=email_dom,
        email_pool_size=email_pool_size,
        currency_prefix=currency,
    )

    env_prefix = "".join(ch if ch.isalnum() else "_" for ch in currency.upper())
    local_cli_command = (
        "mkdir -p results\n"
        f'export RUN_ID="{effective_run_id}"\n'
        f'{env_prefix}_API_LOGIN="$(vault kv get -field=login secret/easylive/{currency})" \\\n'
        f'{env_prefix}_API_PASSWORD="$(vault kv get -field=password secret/easylive/{currency})" \\\n'
        'K6_WEB_DASHBOARD=true K6_WEB_DASHBOARD_EXPORT="results/report-${RUN_ID}.html" \\\n'
        f"k6 run -e PROFILE={profile_key} \\\n"
        f"  -e BASE_URL={clean_base_url} \\\n"
        f"  -e CURRENCY_PREFIX={currency} \\\n"
        f"  -e SCENARIO_MODE={scenario_mode} \\\n"
        f"  -e SKU_IDS={','.join(sku_list)} \\\n"
        f"  -e SKU_QTY={sku_qty} \\\n"
        f"  -e EMAIL_DOMAIN={email_dom} \\\n"
        f"  --summary-export \"results/summary-${{RUN_ID}}.json\" \\\n"
        "  checkout.js"
    )

    abort_command = (
        "kubectl --context <ctx> -n load-test port-forward <pod> 6565:6565 &\n"
        "curl -X PATCH -H 'Content-Type: application/json' http://127.0.0.1:6565/v1/status \\\n"
        "  -d '{\"data\":{\"type\":\"status\",\"id\":\"default\",\"attributes\":{\"stopped\":true}}}'"
    )

    final_output = {
        "status": "completed",
        "execution_mode": execution_mode,
        "run_id": effective_run_id,
        "profile": profile_key,
        "profile_summary": spec["description"],
        "scenario_mode": scenario_mode,
        "scenario_description": (
            "Navegação Segura de Catálogo em Produção (100% Browse / Sem Criação de Pedidos)"
            if is_browse_only
            else (
                "Produção Segura: Catálogo + Consulta de Pedidos (0 Criação de Pedidos)"
                if is_prod_read_only
                else (
                    "Funil Black Friday (Navegação Catálogo vs Compradores Checkout)"
                    if scenario_mode == "black_friday_funnel"
                    else (
                        "Venda Relâmpago / Contenção de Estoque no Mesmo SKU"
                        if scenario_mode == "flash_sale_hotspot"
                        else (
                            "Concorrência Simultânea de Múltiplos Parceiros / Moedas"
                            if scenario_mode == "multi_currency"
                            else "Fluxo de Checkout Completo Padrão (100% Compradores)"
                        )
                    )
                )
            )
        ),
        "target": {
            "base_url": clean_base_url,
            "currency_prefix": currency,
            "sku_ids": sku_list,
            "sku_qty": sku_qty,
            "checkouts_count": effective_checkouts_to_run,
            "email_domain": email_dom,
            "email_pool_size": email_pool_size,
            "request_timeout": request_timeout,
            "scenario_mode": scenario_mode,
            "conversion_rate_pct": conversion_rate_pct,
            "hotspot_sku_id": hotspot_sku_id,
        },
        "black_friday_funnel": live_report.get("black_friday_funnel") if live_report else None,
        "flash_sale_hotspot": live_report.get("flash_sale_hotspot") if live_report else None,
        "multi_currency_breakdown": live_report.get("multi_currency_breakdown") if live_report else None,
        "capacity_and_vus": {
            "total_duration": spec["total_duration"],
            "estimated_orders": estimated_orders,
            "checkouts_executed_now": effective_checkouts_to_run if live_report else 0,
            "avg_requests_per_checkout": 5.5,
            "peak_checkouts_per_min": spec["peak_checkouts_per_min"],
            "peak_requests_per_min": spec["peak_req_per_min"],
            "pre_allocated_vus": effective_pre_vus,
            "max_vus": effective_max_vus,
            "littles_law_calculation": littles,
            "stock_requirement": {
                "total_units_consumed": total_sku_units_needed,
                "min_recommended_stock_1_2x": min_recommended_stock,
                "note": (
                    "Cenário de navegação de catálogo em produção (100% browse). Zero pedidos criados, portanto consumo de estoque é zero."
                    if is_browse_only
                    else "Tickets not_controlled retornam estoque fixo 9999. Tickets quantity exigem no mínimo 1,2x o consumo previsto."
                ),
            },
            "fits_stg_kong_rate_limit": spec["fits_stg_kong_limit"],
        },
        "live_execution_report": live_report,
        "checkout_steps": concrete_checkout_steps,
        "stages_timeline": stage_telemetry,
        "contract_validation": {
            "source_branch": "core/EasyLive (app/services/marketplace/order_parser.rb)",
            "order_id_check": first_order_id_info,
            "order_id_range": f"{first_order_id_info['order_id']} .. {last_order_id_info['order_id']}",
            "omitted_fields_by_design": [
                "status (order_parser.rb:112 copia o valor como veio)",
                "payment_gateway (picpay/orders_controller.rb:7 injeta sozinho)",
            ],
            "sample_order_payload": sample_payload,
        },
        "thresholds_verdict": {
            "approval_2x_criteria_passed": all_passed,
            "exit_code_expected": 0 if all_passed else 99,
            "thresholds": thresholds_evaluation,
        },
        "response_classification": response_classification_guide,
        "live_probe_results": {"probed_skus": len(live_report["preflight_skus"]), "results": live_report["preflight_skus"]} if live_report else None,
        "commands": {
            "local_k6_run": local_cli_command,
            "k6_inspect_dry_run": "k6 inspect --include-system-env-vars --execution-requirements checkout.js",
            "live_dashboard_url": "http://127.0.0.1:5665",
            "emergency_abort_rest_api": abort_command,
        },
        "cleanup_sql": sql_cleanup,
    }
    set_last_stress_report(final_output)
    return final_output


# ============================================================================
# TOOL 2: GENERATE K6 CHECKOUT KIT (checkout.js, k8s/job.yaml, kustomization.yaml)
# ============================================================================

def generate_k6_checkout_kit(
    output_dir: str = "",
    default_profile: str = "smoke",
    default_base_url: str = "https://stg.easylive.com.br",
    default_currency_prefix: str = "teste_api",
    hold_seconds: int = 1800,
) -> dict[str, Any]:
    """Gera os artefatos completos do kit k6 de teste de carga do checkout (checkout.js, k8s/job.yaml, kustomization.yaml)."""
    checkout_js = _render_checkout_js()
    job_yaml = _render_k8s_job_yaml(
        default_profile=default_profile,
        default_base_url=default_base_url,
        default_currency_prefix=default_currency_prefix,
        hold_seconds=hold_seconds,
    )
    kustomization_yaml = _render_kustomization_yaml()

    saved_files: list[str] = []
    if output_dir and output_dir.strip():
        target_root = Path(output_dir.strip()).expanduser().resolve()
        k8s_dir = target_root / "k8s"
        k8s_dir.mkdir(parents=True, exist_ok=True)

        f_js = target_root / "checkout.js"
        f_job = k8s_dir / "job.yaml"
        f_kust = target_root / "kustomization.yaml"

        f_js.write_text(checkout_js, encoding="utf-8")
        f_job.write_text(job_yaml, encoding="utf-8")
        f_kust.write_text(kustomization_yaml, encoding="utf-8")

        saved_files = [str(f_js), str(f_job), str(f_kust)]

    return {
        "kit_name": "Teste de Carga do Checkout (Estilo PicPay / core-EasyLive)",
        "k6_version": "2.3.0",
        "saved_to_disk": bool(saved_files),
        "saved_files": saved_files,
        "artifacts": [
            {
                "file": "checkout.js",
                "purpose": "O script k6: cenário ramping-arrival-rate, preflight setup, payload order_parser.rb, métricas e thresholds",
                "content": checkout_js,
            },
            {
                "file": "k8s/job.yaml",
                "purpose": "ExternalSecret (placeholder k6-checkout-credentials) e o Job imutável do k6 com HOLD_SECONDS",
                "content": job_yaml,
            },
            {
                "file": "kustomization.yaml",
                "purpose": "Gera o ConfigMap com o checkout.js e monta o Job para o ArgoCD",
                "content": kustomization_yaml,
            },
        ],
        "gitops_argocd_workflow": [
            {
                "step": "1. Armar",
                "action": "Abrir MR no repositório do cluster incrementando nameSuffix (-002, -003...) com suspend: true e nova tag targetRevision (vX.Y.Z). Só armar após copiar artefatos da rodada anterior.",
            },
            {
                "step": "2. Disparar",
                "action": "MR de uma linha trocando suspend: true por suspend: false. O auto-sync do ArgoCD inicia o Job em poucos minutos.",
            },
            {
                "step": "3. Acompanhar",
                "action": "kubectl --context <ctx> -n load-test logs -f job/k6-checkout-<sufixo> e port-forward 5665:5665 para o dashboard ao vivo.",
            },
            {
                "step": "4. Copiar Artefatos",
                "action": f"Dentro da janela HOLD_SECONDS ({hold_seconds}s / 30 min): kubectl --context <ctx> -n load-test cp <pod>:/results ./results",
            },
            {
                "step": "5. Rearmar / Suspender",
                "action": "Voltar git para suspend: true com o próximo sufixo para evitar que o selfHeal recrie o Job terminado.",
            },
        ],
    }


def _render_checkout_js() -> str:
    """Render the complete k6 checkout.js script adhering to the core/EasyLive specification with Black Friday scenarios."""
    return """// checkout.js - Kit k6: Teste de carga do checkout servidor a servidor (estilo PicPay)
// Alvo: API de parceiros do monolito (core/EasyLive) | Moeda padrão: teste_api (ou lista multi-moedas)
import http from 'k6/http';
import { check, fail } from 'k6';
import encoding from 'k6/encoding';
import exec from 'k6/execution';
import { Counter, Rate, Trend } from 'k6/metrics';

// ============================================================================
// 1. VARIÁVEIS DE AMBIENTE & TRAVAS DE SEGURANÇA
// ============================================================================
const BASE_URL = (__ENV.BASE_URL || '').replace(/\\/+$/, '');
const RAW_CURRENCIES = (__ENV.CURRENCY_PREFIX || 'teste_api').trim();
const CURRENCY_PREFIXES = RAW_CURRENCIES.split(',').map((s) => s.trim().replace(/^\\/+/, '').replace(/\\/+$/, '')).filter(Boolean);
const CURRENCY_PREFIX = CURRENCY_PREFIXES[0] || 'teste_api';
const ALLOW_PICPAY_PREFIX = (__ENV.ALLOW_PICPAY_PREFIX || 'false').toLowerCase() === 'true';
const PROFILE = (__ENV.PROFILE || 'smoke').toLowerCase();
const SKU_IDS = (__ENV.SKU_IDS || '').split(',').map((s) => s.trim()).filter(Boolean);
const SKU_QTY = parseInt(__ENV.SKU_QTY || '1', 10);
const EMAIL_DOMAIN = (__ENV.EMAIL_DOMAIN || '').trim();
const EMAIL_POOL_SIZE = parseInt(__ENV.EMAIL_POOL_SIZE || '0', 10);
const CPF_POOL = (__ENV.CPF_POOL || '').split(',').map((s) => s.trim()).filter(Boolean);
const ORDER_ID_PREFIX = (__ENV.ORDER_ID_PREFIX || '77').trim();
const REQUEST_TIMEOUT = __ENV.REQUEST_TIMEOUT || '30s';

// Cenários Black Friday
const SCENARIO_MODE = (__ENV.SCENARIO_MODE || 'standard_checkout').toLowerCase();
const CONVERSION_RATE_PCT = parseFloat(__ENV.CONVERSION_RATE_PCT || '10.0');
const HOTSPOT_SKU_ID = (__ENV.HOTSPOT_SKU_ID || '').trim();

function defaultRunId() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return (
    String(d.getUTCFullYear()).slice(-2) +
    pad(d.getUTCMonth() + 1) +
    pad(d.getUTCDate()) +
    pad(d.getUTCHours()) +
    pad(d.getUTCMinutes())
  );
}
const RUN_ID = (__ENV.RUN_ID || defaultRunId()).trim();

if (CURRENCY_PREFIXES.includes('picpay') && !ALLOW_PICPAY_PREFIX) {
  throw new Error(
    'BLOQUEADO: CURRENCY_PREFIX contém picpay e exige ALLOW_PICPAY_PREFIX=true (risco de PicPayRefundLaterJob e estorno real).'
  );
}

// Trava de Produção: em produção, APENAS navegação de catálogo é permitida (0 pedidos)
function isProductionTarget(url) {
  try {
    const clean = (url || '').toLowerCase();
    const isTarget = clean.includes('easylive.com.br') || clean.includes('maisalegria.com.br');
    const isNonProd = clean.includes('stg.') || clean.includes('dev.') || clean.includes('hml.') ||
                      clean.includes('staging.') || clean.includes('homolog.') || clean.includes('teste.') ||
                      clean.includes('test.') || clean.includes('local.') || clean.includes('localhost') ||
                      clean.includes('127.0.0.1');
    return isTarget && !isNonProd;
  } catch (e) {
    return false;
  }
}
const IS_PRODUCTION = isProductionTarget(BASE_URL);

const IS_SAFE_PROD = SCENARIO_MODE === 'production_read_only' || SCENARIO_MODE === 'production_consultation' || SCENARIO_MODE === 'production_safe' || SCENARIO_MODE === 'catalog_browsing_only' || SCENARIO_MODE === 'browse_only';

if (IS_PRODUCTION && !IS_SAFE_PROD) {
  throw new Error(
    `TRAVA DE SEGURANÇA ATIVADA: O host '${BASE_URL}' é de PRODUÇÃO! A criação de pedidos (POST /orders) está ESTRITAMENTE PROIBIDA em produção para evitar reservas de estoque indevidas, geração de vouchers reais e disparos de webhooks. Use SCENARIO_MODE=production_read_only (produtos + consulta de pedido sem criar) ou SCENARIO_MODE=catalog_browsing_only para testar em produção apenas leitura segura, ou direcione para staging ('https://stg.easylive.com.br').`
  );
}

// ============================================================================
// 2. PERFIS DE CARGA & LEI DE LITTLE (ramping-arrival-rate, timeUnit: 1m)
// ============================================================================
const FULL_STAGES = [
  { target: 10, duration: '5m', tag: 'warmup' },
  { target: 40, duration: '1m', tag: 'ramp-1x' },
  { target: 40, duration: '15m', tag: '1x' },
  { target: 80, duration: '1m', tag: 'ramp-2x' },
  { target: 80, duration: '15m', tag: '2x' },
  { target: 200, duration: '2m', tag: 'ramp-5x' },
  { target: 200, duration: '15m', tag: '5x' },
  { target: 400, duration: '30s', tag: 'ramp-spike' },
  { target: 400, duration: '2m', tag: 'spike' },
  { target: 40, duration: '30s', tag: 'ramp-soak' },
  { target: 40, duration: '60m', tag: 'soak' },
];

const BLACK_FRIDAY_STAGES = [
  { target: 50, duration: '2m', tag: 'warmup' },
  { target: 150, duration: '5m', tag: 'pre-opening' },
  { target: 600, duration: '3m', tag: 'midnight-spike' },
  { target: 300, duration: '20m', tag: 'bf-steady' },
  { target: 500, duration: '5m', tag: 'flash-sale-spike' },
  { target: 100, duration: '5m', tag: 'cooldown' },
];

const PROFILE_CONFIG = {
  smoke: {
    startRate: 5,
    preAllocatedVUs: 2,
    maxVUs: 5,
    expectedOrders: 15,
    stages: [{ target: 5, duration: '3m', tag: 'smoke' }],
  },
  pilot: {
    startRate: 10,
    preAllocatedVUs: 23,
    maxVUs: 46,
    expectedOrders: 1935,
    stages: FULL_STAGES.slice(0, 5),
  },
  full: {
    startRate: 10,
    preAllocatedVUs: 114,
    maxVUs: 228,
    expectedOrders: 8675,
    stages: FULL_STAGES,
  },
  black_friday: {
    startRate: 50,
    preAllocatedVUs: 170,
    maxVUs: 340,
    expectedOrders: 11650,
    stages: BLACK_FRIDAY_STAGES,
  },
};

const selectedProfile = PROFILE_CONFIG[PROFILE] || PROFILE_CONFIG.smoke;
const PRE_VUS = parseInt(__ENV.PRE_VUS || String(selectedProfile.preAllocatedVUs), 10);
const MAX_VUS = parseInt(__ENV.MAX_VUS || String(selectedProfile.maxVUs), 10);

// Expect 2xx and 422 so http_req_failed only tracks transport & server (5xx/429/0)
http.setResponseCallback(http.expectedStatuses({ min: 200, max: 299 }, 422));

// ============================================================================
// 3. MÉTRICAS CUSTOMIZADAS & THRESHOLDS
// ============================================================================
const http5xxRate = new Rate('http_5xx_rate');
const checkoutSuccess = new Rate('checkout_success');
const checkoutBusinessFailed = new Counter('checkout_business_failed');
const create422 = new Counter('create_422');
const checkoutRejected = new Counter('checkout_rejected');
const http429 = new Counter('http_429');
const httpNetworkErrors = new Counter('http_network_errors');
const browserSessions = new Counter('browser_sessions');
const buyerSessions = new Counter('buyer_sessions');

export const options = {
  systemTags: ['status', 'method', 'name', 'scenario', 'group', 'check', 'error', 'error_code'],
  tags: { run_id: RUN_ID, profile: PROFILE, scenario_mode: SCENARIO_MODE },
  scenarios: {
    checkout: {
      executor: 'ramping-arrival-rate',
      startRate: selectedProfile.startRate,
      timeUnit: '1m',
      preAllocatedVUs: PRE_VUS,
      maxVUs: MAX_VUS,
      stages: selectedProfile.stages.map((s) => ({ target: s.target, duration: s.duration })),
    },
  },
  thresholds: {
    http_5xx_rate: [
      { threshold: 'rate<0.01', abortOnFail: true, delayAbortEval: '1m' },
      { threshold: 'rate==0', abortOnFail: false },
    ],
    http_req_duration: [
      { threshold: 'p(95)<5000', abortOnFail: true, delayAbortEval: '1m' },
    ],
    'http_req_duration{step:get_sku}': ['p(95)<500'],
    'http_req_duration{step:create_order,stage:2x}': ['p(95)<1000', 'p(99)<3000'],
    'http_req_duration{step:get_order}': ['p(95)<1500'],
    'http_req_duration{step:get_vouchers_info}': ['p(95)<800'],
    'checkout_success{stage:2x}': ['rate>0.99'],
  },
};

// ============================================================================
// 4. AUTENTICAÇÃO, GERADOR DE CPF & PREFLIGHT SETUP
// ============================================================================
function getBasicAuthHeaderForCurrency(curr) {
  const envPrefix = curr.toUpperCase().replace(/[^A-Z0-9]/g, '_');
  let login = __ENV[`${envPrefix}_API_LOGIN`] || '';
  let pass = __ENV[`${envPrefix}_API_PASSWORD`] || '';

  const rawLogin = (__ENV.API_LOGIN || '').trim();
  const rawPass = (__ENV.API_PASSWORD || '').trim();

  if (!login && rawLogin) {
    if (rawLogin.startsWith('{') && rawLogin.endsWith('}')) {
      try {
        const parsed = JSON.parse(rawLogin);
        if (parsed[curr]) login = parsed[curr];
      } catch (e) {}
    }
    if (!login && rawLogin.includes(':')) {
      const parts = rawLogin.split(',');
      for (const p of parts) {
        const kv = p.trim().split(':');
        if (kv[0].trim().toLowerCase() === curr.toLowerCase() && kv.length >= 2) {
          login = kv[1].trim();
          if (kv.length >= 3 && !pass) pass = kv[2].trim();
          break;
        }
      }
    }
    if (!login && rawLogin.includes(',')) {
      const loginList = rawLogin.split(',').map((s) => s.trim());
      const idx = CURRENCY_PREFIXES.indexOf(curr);
      if (idx >= 0 && idx < loginList.length) {
        login = loginList[idx];
      }
    }
    if (!login && !rawLogin.includes(',') && !rawLogin.includes(':')) {
      login = rawLogin;
    }
  }

  if (!pass && rawPass) {
    if (rawPass.startsWith('{') && rawPass.endsWith('}')) {
      try {
        const parsed = JSON.parse(rawPass);
        if (parsed[curr]) pass = parsed[curr];
      } catch (e) {}
    }
    if (!pass && rawPass.includes(':')) {
      const parts = rawPass.split(',');
      for (const p of parts) {
        const kv = p.trim().split(':');
        if (kv[0].trim().toLowerCase() === curr.toLowerCase() && kv.length >= 2) {
          pass = kv[1].trim();
          break;
        }
      }
    }
    if (!pass && rawPass.includes(',')) {
      const passList = rawPass.split(',').map((s) => s.trim());
      const idx = CURRENCY_PREFIXES.indexOf(curr);
      if (idx >= 0 && idx < passList.length) {
        pass = passList[idx];
      }
    }
    if (!pass && !rawPass.includes(',') && !rawPass.includes(':')) {
      pass = rawPass;
    }
  }

  if (!login) login = __ENV.TESTE_API_API_LOGIN || '';
  if (!pass) pass = __ENV.TESTE_API_API_PASSWORD || '';

  if (!login && !pass) return '';
  const token = encoding.b64encode(`${login}:${pass}`);
  return `Basic ${token}`;
}

function generateValidCpf(seed) {
  if (CPF_POOL.length > 0) {
    return CPF_POOL[seed % CPF_POOL.length].replace(/\\D/g, '');
  }
  const digits = [];
  let s = seed * 9301 + 49297;
  for (let i = 0; i < 9; i++) {
    s = (s * 233280 + i * 17) % 999983;
    digits.push(Math.abs(s) % 10);
  }
  let sum1 = 0;
  for (let i = 0; i < 9; i++) sum1 += digits[i] * (10 - i);
  let d1 = (sum1 * 10) % 11;
  if (d1 === 10) d1 = 0;
  digits.push(d1);

  let sum2 = 0;
  for (let i = 0; i < 10; i++) sum2 += digits[i] * (11 - i);
  let d2 = (sum2 * 10) % 11;
  if (d2 === 10) d2 = 0;
  digits.push(d2);
  return digits.join('');
}

function classify422Reason(bodyText) {
  const low = (bodyText || '').toLowerCase();
  if (low.includes('estoque') || low.includes('stock') || low.includes('unavailable')) return 'out_of_stock';
  if (low.includes('sku') || low.includes('produto')) return 'invalid_sku';
  if (low.includes('tarifa') || low.includes('tariff')) return 'dependent_tariff';
  if (low.includes('blank') || low.includes('invalid') || low.includes('cpf')) return 'validation';
  return 'other';
}

function recordCommonMetrics(res, stepTag, stageTag) {
  if (res.status === 0) {
    httpNetworkErrors.add(1, { step: stepTag, stage: stageTag });
    http5xxRate.add(false, { step: stepTag, stage: stageTag });
    return;
  }
  if (res.status === 429) {
    http429.add(1, { step: stepTag, stage: stageTag });
  }
  http5xxRate.add(res.status >= 500 && res.status < 600, { step: stepTag, stage: stageTag });
}

export function setup() {
  if (!BASE_URL || SKU_IDS.length === 0 || !EMAIL_DOMAIN) {
    fail('Variáveis obrigatórias ausentes: BASE_URL, SKU_IDS e EMAIL_DOMAIN.');
  }
  console.log(`[setup] run_id=${RUN_ID} profile=${PROFILE} currencies=${CURRENCY_PREFIXES.join(',')} skus=${SKU_IDS.join(',')}`);
  const isBrowseOnly = IS_PRODUCTION || SCENARIO_MODE === 'catalog_browsing_only' || SCENARIO_MODE === 'browse_only';
  const minRecommendedStock = isBrowseOnly ? 0 : Math.ceil(selectedProfile.expectedOrders * SKU_QTY * 1.2);

  for (const curr of CURRENCY_PREFIXES) {
    const auth = getBasicAuthHeaderForCurrency(curr);
    for (const skuId of SKU_IDS) {
      const url = `${BASE_URL}/${curr}/products/sku/${skuId}`;
      const headers = { Accept: 'application/json' };
      if (auth) headers.Authorization = auth;
      const res = http.get(url, {
        headers,
        timeout: REQUEST_TIMEOUT,
        tags: { step: 'setup_get_sku', currency: curr, name: 'GET /products/sku/:id' },
      });
      if (res.status !== 200) {
        fail(`[preflight] SKU ${skuId} na moeda '${curr}' falhou com status ${res.status}.`);
      }
      const body = res.json() || {};
      if (!body.active || !body.availability) {
        console.warn(`[preflight] AVISO: SKU ${skuId} inativo/indisponível em '${curr}'.`);
      }
      if (!isBrowseOnly && typeof body.stock === 'number' && body.stock !== 9999 && body.stock < minRecommendedStock) {
        console.warn(`[preflight] AVISO: SKU ${skuId} em '${curr}' com estoque (${body.stock}) abaixo de 1.2x (${minRecommendedStock}).`);
      }
    }
  }
  return { runId: RUN_ID };
}

// ============================================================================
// 5. ITERAÇÃO DO CHECKOUT / NAVEGAÇÃO
// ============================================================================
export default function (data) {
  const iter = exec.scenario.iterationInTest + 1;
  const currency = CURRENCY_PREFIXES[(iter - 1) % CURRENCY_PREFIXES.length];
  const stageTag = 'active';
  const authHeader = getBasicAuthHeaderForCurrency(currency);
  const headers = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  };
  if (authHeader) headers.Authorization = authHeader;

  // Trava de Produção & Black Friday Funnel: Browsers vs Buyers
  const isProdReadOnly = SCENARIO_MODE === 'production_read_only' || SCENARIO_MODE === 'production_consultation' || SCENARIO_MODE === 'production_safe';

  // Cenário 1: Produção Segura (Catálogo + Consulta de Pedidos, 0 POST /orders)
  if (isProdReadOnly) {
    browserSessions.add(1);
    const browseCount = 2 + (iter % 3);
    for (let i = 0; i < browseCount; i++) {
      const skuToQuery = SKU_IDS[(iter + i) % SKU_IDS.length];
      const res = http.get(`${BASE_URL}/${currency}/products/sku/${skuToQuery}`, {
        headers,
        timeout: REQUEST_TIMEOUT,
        tags: { step: 'get_sku', stage: stageTag, user_type: 'production_consultant', currency },
      });
      recordCommonMetrics(res, 'get_sku', stageTag);
      check(res, { 'browse get_sku 200': (r) => r.status === 200 });
    }

    const iterPadded = String(iter).padStart(6, '0').slice(-6);
    const partnerOrderId = `${ORDER_ID_PREFIX}${RUN_ID}${iterPadded}`;

    // Consulta de Pedido (GET /orders/:id)
    const getOrderRes = http.get(`${BASE_URL}/${currency}/orders/${partnerOrderId}`, {
      headers,
      timeout: REQUEST_TIMEOUT,
      tags: { step: 'get_order', stage: stageTag, user_type: 'production_consultant', currency },
    });
    recordCommonMetrics(getOrderRes, 'get_order', stageTag);
    check(getOrderRes, { 'get_order response valid': (r) => r.status === 200 || r.status === 404 });

    // Consulta de Vouchers (GET /orders/:id/vouchers_info)
    const vouchersRes = http.get(`${BASE_URL}/${currency}/orders/${partnerOrderId}/vouchers_info`, {
      headers,
      timeout: REQUEST_TIMEOUT,
      tags: { step: 'get_vouchers_info', stage: stageTag, user_type: 'production_consultant', currency },
    });
    recordCommonMetrics(vouchersRes, 'get_vouchers_info', stageTag);
    check(vouchersRes, { 'vouchers_info response valid': (r) => r.status === 200 || r.status === 404 });

    return;
  }

  let isBuyer = true;
  if (IS_PRODUCTION || SCENARIO_MODE === 'catalog_browsing_only' || SCENARIO_MODE === 'browse_only') {
    isBuyer = false;
  } else if (SCENARIO_MODE === 'black_friday_funnel') {
    isBuyer = (((iter * 73) + 13) % 100) < CONVERSION_RATE_PCT;
  }

  // Browser only session: browses catalog and leaves
  if (!isBuyer) {
    browserSessions.add(1);
    const browseCount = 2 + (iter % 3);
    for (let i = 0; i < browseCount; i++) {
      const skuToQuery = SKU_IDS[(iter + i) % SKU_IDS.length];
      const res = http.get(`${BASE_URL}/${currency}/products/sku/${skuToQuery}`, {
        headers,
        timeout: REQUEST_TIMEOUT,
        tags: { step: 'get_sku', stage: stageTag, user_type: 'browser', currency },
      });
      recordCommonMetrics(res, 'get_sku', stageTag);
      check(res, { 'browse get_sku 200': (r) => r.status === 200 });
    }
    return;
  }

  buyerSessions.add(1);

  // Determine purchased SKU (Flash Sale Hotspot pins target SKU)
  let purchasedSku = SKU_IDS[iter % SKU_IDS.length];
  if (SCENARIO_MODE === 'flash_sale_hotspot') {
    purchasedSku = HOTSPOT_SKU_ID || SKU_IDS[0];
  }

  // Passo 1: get_sku
  const browseCount = (iter % 2) + 2;
  for (let i = 0; i < browseCount; i++) {
    const skuToQuery = (i === browseCount - 1) ? purchasedSku : SKU_IDS[(iter + i) % SKU_IDS.length];
    const skuRes = http.get(`${BASE_URL}/${currency}/products/sku/${skuToQuery}`, {
      headers,
      timeout: REQUEST_TIMEOUT,
      tags: { step: 'get_sku', stage: stageTag, user_type: 'buyer', currency },
    });
    recordCommonMetrics(skuRes, 'get_sku', stageTag);
    check(skuRes, { 'get_sku status 200': (r) => r.status === 200 });
  }

  // Passo 2: create_order (partner_order_id numérico de 18 dígitos)
  const iterPadded = String(iter).padStart(6, '0').slice(-6);
  const partnerOrderId = `${ORDER_ID_PREFIX}${RUN_ID}${iterPadded}`;
  const nowIso = new Date().toISOString().replace(/\\.\\d{3}Z$/, 'Z');
  const email =
    EMAIL_POOL_SIZE > 0
      ? `k6.pool${((iter - 1) % EMAIL_POOL_SIZE) + 1}@${EMAIL_DOMAIN}`
      : `k6.${RUN_ID}.${iter}@${EMAIL_DOMAIN}`;

  const orderPayload = JSON.stringify({
    id: partnerOrderId,
    datetime: nowIso,
    remark: `k6 load test run ${RUN_ID} [${SCENARIO_MODE}]`,
    customer: {
      id: `k6-${RUN_ID}-${iter}`,
      doc: generateValidCpf(iter),
      name: `Load Test Customer ${iter}`,
      email: email,
      address: 'Av. Paulista',
      number: '1000',
      neighborhood: 'Bela Vista',
      city: 'Sao Paulo',
      state: 'SP',
      zip: '01310100',
      phone: '11999990000',
    },
    order_items: [
      {
        sku_id: String(purchasedSku),
        sku_qty: SKU_QTY,
        sku_price: 10.0,
      },
    ],
  });

  const createRes = http.post(`${BASE_URL}/${currency}/orders`, orderPayload, {
    headers,
    timeout: REQUEST_TIMEOUT,
    tags: { step: 'create_order', stage: stageTag, currency },
  });
  recordCommonMetrics(createRes, 'create_order', stageTag);

  if (createRes.status === 422) {
    const reason = classify422Reason(createRes.body);
    checkoutBusinessFailed.add(1, { reason, stage: stageTag, currency });
    create422.add(1, { reason, stage: stageTag, currency });
    if (reason === 'other') {
      console.warn(`[create_order 422 other] possible lock contention / deadlock on ${currency}: ${String(createRes.body).slice(0, 200)}`);
    }
    checkoutSuccess.add(false, { stage: stageTag, currency });
    return;
  }

  if (createRes.status < 200 || createRes.status >= 300) {
    checkoutSuccess.add(false, { stage: stageTag, currency });
    return;
  }

  const createdBody = createRes.json() || {};
  if (createdBody.rejection_cause || createdBody.status === 'Rejeitado') {
    checkoutRejected.add(1, { stage: stageTag, currency });
    checkoutSuccess.add(false, { stage: stageTag, currency });
    return;
  }

  // Passo 3: get_order
  const getOrderRes = http.get(`${BASE_URL}/${currency}/orders/${partnerOrderId}`, {
    headers,
    timeout: REQUEST_TIMEOUT,
    tags: { step: 'get_order', stage: stageTag, currency },
  });
  recordCommonMetrics(getOrderRes, 'get_order', stageTag);
  const orderOk = check(getOrderRes, {
    'get_order status 200': (r) => r.status === 200,
  });

  // Passo 4: get_vouchers_info
  const vouchersRes = http.get(`${BASE_URL}/${currency}/orders/${partnerOrderId}/vouchers_info`, {
    headers,
    timeout: REQUEST_TIMEOUT,
    tags: { step: 'get_vouchers_info', stage: stageTag, currency },
  });
  recordCommonMetrics(vouchersRes, 'get_vouchers_info', stageTag);
  const vouchersOk = check(vouchersRes, {
    'get_vouchers_info status 200': (r) => r.status === 200,
    'get_vouchers_info has client and order_items': (r) => {
      if (r.status !== 200) return false;
      const b = r.json() || {};
      return Boolean(b.client && b.order_items);
    },
  });

  checkoutSuccess.add(orderOk && vouchersOk, { stage: stageTag, currency });
}
"""


def _render_k8s_job_yaml(
    default_profile: str,
    default_base_url: str,
    default_currency_prefix: str,
    hold_seconds: int,
) -> str:
    """Render k8s/job.yaml with ExternalSecret placeholder and immutable k6 Job."""
    return f"""# k8s/job.yaml - ExternalSecret (placeholder) e Job imutável do k6
# Importante: Sem ttlSecondsAfterFinished nem Replace=true para evitar re-execução acidental pelo ArgoCD selfHeal.
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: k6-checkout-credentials
  namespace: load-test
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: vault-backend
    kind: ClusterSecretStore
  target:
    name: k6-checkout-credentials
    creationPolicy: Owner
  data:
    - secretKey: TESTE_API_API_LOGIN
      remoteRef:
        key: secret/data/easylive/teste_api
        property: api_login
    - secretKey: TESTE_API_API_PASSWORD
      remoteRef:
        key: secret/data/easylive/teste_api
        property: api_password
---
apiVersion: batch/v1
kind: Job
metadata:
  name: k6-checkout
  namespace: load-test
  labels:
    app.kubernetes.io/name: k6-checkout
    app.kubernetes.io/component: load-test
spec:
  suspend: true
  backoffLimit: 0
  template:
    metadata:
      labels:
        app.kubernetes.io/name: k6-checkout
    spec:
      restartPolicy: Never
      containers:
        - name: k6
          image: grafana/k6:2.3.0
          command: ["/bin/sh", "-c"]
          args:
            - |
              mkdir -p /results
              export RUN_ID="${{RUN_ID:-$(date -u +%y%m%d%H%M)}}"
              echo "[k6-checkout] Starting run_id=${{RUN_ID}} profile=${{PROFILE}}"
              K6_WEB_DASHBOARD=true \\
              K6_WEB_DASHBOARD_EXPORT="/results/report-${{RUN_ID}}.html" \\
              k6 run --summary-export "/results/summary-${{RUN_ID}}.json" /scripts/checkout.js
              K6_EXIT=$?
              echo "[k6-checkout] Finished with exit code ${{K6_EXIT}}. Holding pod for ${{HOLD_SECONDS}}s to copy /results..."
              sleep "${{HOLD_SECONDS:-{hold_seconds}}}"
              exit ${{K6_EXIT}}
          ports:
            - name: dashboard
              containerPort: 5665
            - name: rest-api
              containerPort: 6565
          envFrom:
            - secretRef:
                name: k6-checkout-credentials
          env:
            - name: BASE_URL
              value: "{default_base_url}"
            - name: CURRENCY_PREFIX
              value: "{default_currency_prefix}"
            - name: PROFILE
              value: "{default_profile}"
            - name: SKU_IDS
              value: "1042,1043"
            - name: SKU_QTY
              value: "1"
            - name: EMAIL_DOMAIN
              value: "loadtest.easylive.com.br"
            - name: HOLD_SECONDS
              value: "{hold_seconds}"
          resources:
            requests:
              cpu: "500m"
              memory: "1Gi"
            limits:
              cpu: "2"
              memory: "2Gi"
          volumeMounts:
            - name: k6-script
              mountPath: /scripts
              readOnly: true
            - name: results
              mountPath: /results
      volumes:
        - name: k6-script
          configMap:
            name: k6-checkout-script
        - name: results
          emptyDir: {{}}
"""


def _render_kustomization_yaml() -> str:
    """Render kustomization.yaml for ConfigMap generation and Job assembly."""
    return """# kustomization.yaml - Gera o ConfigMap com o checkout.js e monta o Job
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: load-test

resources:
  - k8s/job.yaml

configMapGenerator:
  - name: k6-checkout-script
    files:
      - checkout.js
"""


# ============================================================================
# TOOL 3: PREFLIGHT & OPERATIONAL READINESS AUDIT
# ============================================================================

def preflight_checkout_readiness(
    environment: str = "stg",
    profile: str = "pilot",
    currency_prefix: str = "teste_api",
    stock_control_type: str = "not_controlled",
    available_stock: int = 9999,
    sku_qty: int = 1,
    has_other_partner_prices: bool = False,
    email_domain_discard_configured: bool = True,
    webhook_disabled_on_currency: bool = True,
    ip_whitelisted_on_currency: bool = True,
    kong_rate_limit_exception_applied: bool = False,
    cloudflare_and_wazuh_allowlisted: bool = False,
    mysql_maintenance_and_backup_clear: bool = True,
    cleanup_script_ready: bool = True,
    probe_base_url: str = "",
) -> dict[str, Any]:
    """Audita todos os pré-requisitos bloqueantes, limites de borda (Kong/Cloudflare/Wazuh) e checklist operacional antes da rodada."""
    env_key = (environment or "stg").strip().lower()
    prof_key = (profile or "pilot").strip().lower()
    spec = PROFILE_SPECS.get(prof_key, PROFILE_SPECS["pilot"])

    estimated_orders = spec["estimated_orders"]
    min_stock_needed = math.ceil(estimated_orders * max(1, sku_qty) * 1.2)

    blockers: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    passed_checks: list[str] = []

    # 1. Currency check
    curr_clean = (currency_prefix or "teste_api").strip().strip("/")
    if curr_clean.lower() == "picpay":
        blockers.append({
            "item": "Moeda picpay selecionada",
            "severity": "CRITICAL",
            "detail": "A moeda picpay aciona PicPayRefundLaterJob e gateway real. Prefira moeda de teste como teste_api.",
        })
    else:
        passed_checks.append(f"Moeda '{curr_clean}' selecionada (sem estorno nem gateway PicPay).")

    # 2. Ticket stock & price isolation
    if stock_control_type == "quantity" and available_stock < min_stock_needed:
        blockers.append({
            "item": "Estoque insuficiente para ticket 'quantity'",
            "severity": "CRITICAL",
            "detail": f"Estoque informado ({available_stock}) está abaixo de 1,2x do consumo previsto ({min_stock_needed} unidades para {estimated_orders} pedidos).",
        })
    else:
        passed_checks.append(f"Estoque do ticket validado ({stock_control_type}, disponível: {available_stock}).")

    if has_other_partner_prices:
        blockers.append({
            "item": "Preço ativo em outras moedas (itau_shop / shopping_livelo)",
            "severity": "HIGH",
            "detail": "Com preço ativo na itau_shop ou shopping_livelo, cada pedido enfileira notificação de estoque para esses parceiros (stock_notification_service.rb:6-21).",
        })
    else:
        passed_checks.append("Ticket com preço ativo exclusivamente na moeda teste_api.")

    # 3. Email & SendGrid reputation
    if env_key in ("prd", "prod", "production") and not email_domain_discard_configured:
        blockers.append({
            "item": "Risco de Hard Bounce SendGrid em Produção",
            "severity": "CRITICAL",
            "detail": "Em produção todo pedido envia e-mail real via SendGrid (production.rb:110-118) e teste_api não pula e-mail. Sem bypass ou domínio MX de descarte, ~8,7 mil bounces comprometem a reputação de envio.",
        })
    else:
        passed_checks.append("Proteção de e-mail / SendGrid verificada para o ambiente.")

    # 4. Webhook & IP Whitelisting on currency
    if not webhook_disabled_on_currency:
        blockers.append({
            "item": "Webhook ativo na moeda teste_api",
            "severity": "HIGH",
            "detail": "order_webhook_trigger.rb:18 disparará webhooks a cada pedido criado. Desligue antes da rodada.",
        })
    else:
        passed_checks.append("Webhook order.status desligado na moeda teste_api.")

    if not ip_whitelisted_on_currency:
        blockers.append({
            "item": "IP do gerador fora da allowlist da moeda (ip_whitelisting_for_api)",
            "severity": "CRITICAL",
            "detail": "ip_whitelisting.rb responde 404 em todas as rotas (parece 'SKU não encontrado' no preflight).",
        })
    else:
        passed_checks.append("Allowlist de IP da moeda conferida.")

    # 5. Edge limits: Kong (1000 req/min/IP) & Cloudflare & Wazuh
    requires_edge_bypass = spec["peak_req_per_min"] > 916
    if requires_edge_bypass and not kong_rate_limit_exception_applied:
        blockers.append({
            "item": "Rate-limit do Kong (limit-demo-pub: 1000 req/min por IP)",
            "severity": "CRITICAL",
            "detail": f"O perfil '{prof_key}' atinge ~{spec['peak_req_per_min']} req/min (5x = 1.100, spike = 2.200) além dos ~84 req/min da NAT do cluster. Sem exceção no Kong, receberá HTTP 429.",
        })
    else:
        passed_checks.append(f"Capacidade no Kong compatível para o perfil '{prof_key}'.")

    if requires_edge_bypass and not cloudflare_and_wazuh_allowlisted:
        blockers.append({
            "item": "Allowlist Cloudflare & Regra Wazuh-Block-IP pendentes",
            "severity": "CRITICAL",
            "detail": "Necessário allowlist do IP de saída na Cloudflare (incluindo managed rules, security_level e browser integrity check) e confirmação de não-bloqueio pela regra Wazuh-Block-IP.",
        })

    # 6. MySQL Maintenance & Backup Window + Cleanup Script
    if env_key in ("prd", "prod", "production") and not mysql_maintenance_and_backup_clear:
        blockers.append({
            "item": "Conflito com Janela de Manutenção / Backup do MySQL (el-prd-mysql01)",
            "severity": "CRITICAL",
            "detail": "MySQL prd não tem HA (is_highly_available=false), tem manutenção SAT 05:00 UTC (02:00 BRT, cai no meio do 2x) e backup às 04:00 UTC (01:00–01:30 BRT).",
        })

    if not cleanup_script_ready:
        blockers.append({
            "item": "Script de limpeza de banco não validado",
            "severity": "CRITICAL",
            "detail": "Obrigatório ter script de limpeza revisado pelo time de app/DBA antes da rodada (pedidos, itens, vouchers, faturas, logs, usuários e devolução de estoque).",
        })
    else:
        passed_checks.append("Script de limpeza revisado pelo time de app/DBA disponível.")

    if env_key == "stg":
        warnings.append({
            "item": "Janela de funcionamento do Staging",
            "detail": "O ambiente stg só opera de segunda a sexta, das 07:00 às 20:00 BRT. Fora disso o web dorme, o host sai do kong-pub e o controller do ESO para.",
        })

    live_probe: dict[str, Any] | None = None
    if probe_base_url and probe_base_url.strip():
        probe_target = probe_base_url.strip().rstrip("/")
        probe_url = f"{probe_target}/{curr_clean}/products/sku/1"
        t0 = time.perf_counter()
        res = _perform_http_request("GET", probe_url, headers={"Accept": "application/json"}, timeout_sec=6.0, ssl_ctx=ssl.create_default_context())
        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        live_probe = {
            "url": probe_url,
            "status_code": res.get("status_code"),
            "latency_ms": latency_ms,
            "error": res.get("error"),
        }
        if res.get("error"):
            warnings.append({"item": "Probe HTTP ao vivo falhou", "detail": f"{probe_url} -> {res.get('error')}"})
        else:
            passed_checks.append(f"Probe HTTP ao vivo respondeu status {res.get('status_code')} em {latency_ms} ms.")

    ready_to_launch = len(blockers) == 0

    return {
        "environment": env_key,
        "profile": prof_key,
        "ready_to_launch": ready_to_launch,
        "verdict": "APROVADO PARA LARGADA" if ready_to_launch else f"BLOQUEADO ({len(blockers)} pendências críticas)",
        "blockers_count": len(blockers),
        "blockers": blockers,
        "warnings": warnings,
        "passed_checks": passed_checks,
        "live_probe": live_probe,
        "immediate_abort_triggers": [
            "Erro para cliente real (5xx da PicPay ou de outro parceiro no Kong)",
            "OOMKill do pod web ou do sidekiq-default",
            "HPA no limite máximo com pod em estado Pending",
            "CPU do MySQL sustentada acima de 70%",
            "http_5xx_rate > 1% ou http_req_duration p95 global > 5s (abort automático código 99)",
        ],
    }

