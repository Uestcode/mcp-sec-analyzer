---
name: checkout-stress-test
description:Executa e audita o Teste de Carga do Checkout (estilo PicPay / core-EasyLive) com kit k6 (ramping-arrival-rate, perfis smoke/pilot/full, Lei de Little, contrato order_parser.rb, preflight Kong/Cloudflare/SendGrid/MySQL e geração de artefatos GitOps ArgoCD).
---

# Teste de Carga do Checkout (Estilo PicPay / core-EasyLive)

Esta skill executa, simula e audita o teste de carga servidor a servidor da API de parceiros do monolito (`core/EasyLive`), utilizando por padrão a moeda `teste_api` (que espelha as rotas da `picpay` sem estorno `PicPayRefundLaterJob` nem gateway de pagamento da PicPay).

## Fluxo do Checkout (4 Passos / ~5,5 req por iteração)

1. **`get_sku`**: `GET /<prefixo>/products/sku/:id` (2 ou 3 vezes; a última é o SKU comprado) -> Sucesso: `200`, `p95 < 500ms`.
2. **`create_order`**: `POST /<prefixo>/orders` com `id` numérico único de 18 dígitos (`ORDER_ID_PREFIX` + `RUN_ID` + 6 dígitos, compatível com `bigint` em `order_processing_logs.partner_order_id`) -> Sucesso: `2xx` sem `rejection_cause`, em `2x`: `p95 < 1000ms` e `p99 < 3000ms`.
3. **`get_order`**: `GET /<prefixo>/orders/:id` -> Sucesso: `200` com mesmo `id`, `p95 < 1500ms`.
4. **`get_vouchers_info`**: `GET /<prefixo>/orders/:id/vouchers_info` -> Sucesso: `200` com `client` e `order_items`, `p95 < 800ms`.

## Perfis (`PROFILE`) e Lei de Little (17s pior caso)

- **`smoke`**: 5 checkouts/min por 3 min (~15 pedidos, ~28 req/min, VUs: `2 / 5`).
- **`pilot`**: `warmup` + `1x` + `2x` (37 min, ~1,9 mil pedidos, pico ~440 req/min, VUs: `23 / 46`). Cabe no rate-limit de 1000 req/min/IP do `kong-pub` em staging.
- **`full`**: `warmup` -> `1x` -> `2x` -> `5x` -> `spike` (400/min = 2.200 req/min) -> `soak` (1h57min, ~8,7 mil pedidos, VUs: `114 / 228`).

## Ferramentas MCP Disponíveis

- `run_checkout_stress_test`: Executa a simulação analítica ou probe HTTP real (`live_http_probe`) do teste de carga do checkout, validando VUs pela Lei de Little, contrato `order_parser.rb`, thresholds de aprovação em `2x`, abort automático (código 99) e queries SQL de conferência/limpeza.
- `generate_k6_checkout_kit`: Gera os 3 artefatos do kit k6 v2.3.0 (`checkout.js`, `k8s/job.yaml`, `kustomization.yaml`) e o roteiro GitOps ArgoCD em 5 passos (`suspend: true` -> `suspend: false`).
- `preflight_checkout_readiness`: Audita os pré-requisitos bloqueantes antes da rodada (estoque 1,2x, isolamento de preço contra `itau_shop`/`shopping_livelo`, SendGrid hard bounce, webhook e IP allowlist da moeda, Kong 1000 req/min/IP, Cloudflare/Wazuh allowlist e janela do MySQL `el-prd-mysql01`).

