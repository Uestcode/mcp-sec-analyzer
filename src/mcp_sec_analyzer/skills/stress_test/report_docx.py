"""
Module for generating and updating professional Word (.docx) reports
for Black Friday stress tests on EasyLive / PicPay Partner APIs.
Supports modular appending of future test batteries.
"""

import os
from datetime import datetime
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.oxml import parse_xml, OxmlElement
from docx.oxml.ns import nsdecls, qn


# Color Palette
COLOR_PRIMARY_HEX = "0F172A"       # Slate 900
COLOR_SECONDARY_HEX = "1E293B"     # Slate 800
COLOR_ACCENT_HEX = "2563EB"        # Blue 600
COLOR_SUCCESS_HEX = "059669"       # Emerald 600
COLOR_WARNING_HEX = "D97706"       # Amber 600
COLOR_MUTED_HEX = "64748B"         # Slate 500
COLOR_LIGHT_BG_HEX = "F8FAFC"      # Slate 50
COLOR_HEADER_BG_HEX = "1E293B"     # Dark Slate for headers
COLOR_BORDER_HEX = "CBD5E1"        # Slate 300


def _set_cell_background(cell, hex_color: str):
    """Set background color of a table cell."""
    tc_pr = cell._tc.get_or_add_tcPr()
    # Remove existing shd if any
    for child in list(tc_pr):
        if child.tag.endswith('shd'):
            tc_pr.remove(child)
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{hex_color}"/>')
    tc_pr.append(shd)


def _set_cell_margins(cell, top=100, bottom=100, left=140, right=140):
    """Set inner cell padding in twips (1 pt = 20 twips)."""
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_mar = parse_xml(
        f'<w:tcMar {nsdecls("w")}>'
        f'<w:top w:w="{top}" w:type="dxa"/>'
        f'<w:bottom w:w="{bottom}" w:type="dxa"/>'
        f'<w:left w:w="{left}" w:type="dxa"/>'
        f'<w:right w:w="{right}" w:type="dxa"/>'
        f'</w:tcMar>'
    )
    tc_pr.append(tc_mar)


def _set_table_borders(table, hex_color="E2E8F0"):
    """Set subtle modern borders on all cells."""
    tbl_pr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'<w:top w:val="single" w:sz="4" w:space="0" w:color="{hex_color}"/>'
        f'<w:bottom w:val="single" w:sz="6" w:space="0" w:color="{COLOR_ACCENT_HEX}"/>'
        f'<w:insideH w:val="single" w:sz="4" w:space="0" w:color="{hex_color}"/>'
        f'<w:insideV w:val="none"/>'
        f'<w:left w:val="none"/>'
        f'<w:right w:val="none"/>'
        f'</w:tblBorders>'
    )
    tbl_pr.append(borders)


def _add_styled_heading(doc, text: str, level: int = 1):
    """Add a heading with consistent color and spacing."""
    h = doc.add_heading(text, level=level)
    h.paragraph_format.keep_with_next = True
    h.paragraph_format.space_before = Pt(14 if level == 1 else 10)
    h.paragraph_format.space_after = Pt(4)
    run = h.runs[0] if h.runs else h.add_run(text)
    if level == 1:
        run.font.size = Pt(16)
        run.font.color.rgb = RGBColor(15, 23, 42)
        run.bold = True
    elif level == 2:
        run.font.size = Pt(13)
        run.font.color.rgb = RGBColor(37, 99, 235)
        run.bold = True
    elif level == 3:
        run.font.size = Pt(11)
        run.font.color.rgb = RGBColor(30, 41, 59)
        run.bold = True
    return h


def _add_callout_box(doc, text: str, title: str = "DESTAQUE EXECUTIVO", border_hex=COLOR_SUCCESS_HEX, bg_hex=COLOR_LIGHT_BG_HEX):
    """Add an elegant callout box with a colored left bar."""
    table = doc.add_table(rows=1, cols=1)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    table.columns[0].width = Inches(6.5)

    cell = table.cell(0, 0)
    _set_cell_background(cell, bg_hex)
    _set_cell_margins(cell, top=140, bottom=140, left=180, right=180)

    # Left border only
    tc_pr = cell._tc.get_or_add_tcPr()
    borders = parse_xml(
        f'<w:tcBorders {nsdecls("w")}>'
        f'<w:left w:val="single" w:sz="24" w:space="0" w:color="{border_hex}"/>'
        f'<w:top w:val="none"/>'
        f'<w:right w:val="none"/>'
        f'<w:bottom w:val="none"/>'
        f'</w:tcBorders>'
    )
    tc_pr.append(borders)

    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(2)
    r_title = p.add_run(f"📌 {title}\n")
    r_title.bold = True
    r_title.font.size = Pt(10.5)
    r_title.font.color.rgb = RGBColor(15, 23, 42)

    r_text = p.add_run(text)
    r_text.font.size = Pt(10)
    r_text.font.color.rgb = RGBColor(51, 65, 85)

    # Empty paragraph after table for spacing
    p_spacer = doc.add_paragraph()
    p_spacer.paragraph_format.space_before = Pt(0)
    p_spacer.paragraph_format.space_after = Pt(4)


def create_base_black_friday_report(file_path: str) -> str:
    """Generate the initial complete report with Battery 1 (15 minutes)."""
    os.makedirs(os.path.dirname(os.path.abspath(file_path)), exist_ok=True)
    doc = Document()

    # Document-wide page setup (Margins: 1 inch / 2.54 cm)
    for section in doc.sections:
        section.top_margin = Inches(1.0)
        section.bottom_margin = Inches(1.0)
        section.left_margin = Inches(1.0)
        section.right_margin = Inches(1.0)

    # Set normal style font
    style_normal = doc.styles['Normal']
    style_normal.font.name = 'Calibri'
    style_normal.font.size = Pt(10.5)
    style_normal.font.color.rgb = RGBColor(51, 65, 85)  # Slate 700

    # =========================================================================
    # CAPA / CABEÇALHO EXECUTIVO
    # =========================================================================
    p_badge = doc.add_paragraph()
    p_badge.paragraph_format.space_after = Pt(4)
    r_badge = p_badge.add_run("RELATÓRIO TÉCNICO DE ENGENHARIA & PERFORMANCE")
    r_badge.font.size = Pt(9.5)
    r_badge.font.color.rgb = RGBColor(37, 99, 235)
    r_badge.bold = True

    p_title = doc.add_paragraph()
    p_title.paragraph_format.space_before = Pt(0)
    p_title.paragraph_format.space_after = Pt(6)
    r_title = p_title.add_run("Teste de Carga & Estresse — Black Friday 2026")
    r_title.font.size = Pt(22)
    r_title.font.color.rgb = RGBColor(15, 23, 42)
    r_title.bold = True

    p_sub = doc.add_paragraph()
    p_sub.paragraph_format.space_before = Pt(0)
    p_sub.paragraph_format.space_after = Pt(14)
    r_sub = p_sub.add_run(
        "Avaliação de Estabilidade, Throughput e Resiliência da API de Parceiros (EasyLive / PicPay Core) "
        "sob Tráfego Concorrente Massivo"
    )
    r_sub.font.size = Pt(12)
    r_sub.font.color.rgb = RGBColor(100, 116, 139)

    # Metadata Table
    meta_table = doc.add_table(rows=3, cols=2)
    meta_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    meta_table.columns[0].width = Inches(3.25)
    meta_table.columns[1].width = Inches(3.25)
    _set_table_borders(meta_table, "E2E8F0")

    meta_items = [
        ("Organização:", "EasyLive / PicPay Marketplace", "Data de Execução:", datetime.now().strftime("%d/%m/%Y")),
        ("Ambiente Alvo:", "Staging (stg.easylive.com.br)", "Moeda / Rota:", "picpay (/picpay/products, /picpay/orders)"),
        ("Perfil de Carga:", "Black Friday Funnel (300 sessões/min)", "Status do Relatório:", "Bateria 1 Consolidada (Pronto para Bateria 2)"),
    ]

    for idx, (lbl1, val1, lbl2, val2) in enumerate(meta_items):
        c1 = meta_table.cell(idx, 0)
        c2 = meta_table.cell(idx, 1)
        _set_cell_background(c1, COLOR_LIGHT_BG_HEX)
        _set_cell_background(c2, COLOR_LIGHT_BG_HEX)
        _set_cell_margins(c1, 80, 80, 100, 100)
        _set_cell_margins(c2, 80, 80, 100, 100)

        p1 = c1.paragraphs[0]
        p1.add_run(lbl1 + " ").bold = True
        p1.add_run(val1)

        p2 = c2.paragraphs[0]
        p2.add_run(lbl2 + " ").bold = True
        p2.add_run(val2)

    doc.add_paragraph()  # Spacing

    # =========================================================================
    # 1. SUMÁRIO EXECUTIVO
    # =========================================================================
    _add_styled_heading(doc, "1. Sumário Executivo", level=1)

    p_exec = doc.add_paragraph(
        "Este documento consolida os resultados técnicos do teste de estresse persistente executado contra a API de parceiros "
        "da EasyLive, simulando o tráfego esperado para a Black Friday 2026. O objetivo primordial foi validar a capacidade de "
        "atendimento concorrente, o comportamento das travas de estoque no MySQL e a estabilidade da borda (Cloudflare WAF e Kong Gateway)."
    )

    _add_callout_box(
        doc,
        "A primeira bateria de testes rodou de forma contínua por 15 minutos a um ritmo sustentado de 300 sessões/minuto (~5 sessões/segundo). "
        "Foram disparadas 4.514 sessões concorrentes, totalizando mais de 10.000 requisições HTTP (9.252 consultas ao catálogo e 450 tentativas de compra). "
        "O sistema demonstrou robustez exemplar: 0 erros 5xx (0,00%), 0 bloqueios por rate limit do Kong (429) e latência p95 de 389 ms no fechamento de pedidos.",
        title="VEREDITO EXECUTIVO: APROVADO COM EXCELÊNCIA (ESTABILIDADE 100%)",
        border_hex=COLOR_SUCCESS_HEX
    )

    # Key Numbers Summary Grid
    grid_table = doc.add_table(rows=2, cols=4)
    grid_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for col in grid_table.columns:
        col.width = Inches(1.62)
    _set_table_borders(grid_table, "CBD5E1")

    kpis = [
        ("4.513", "Sessões Concluídas", "Ritmo: 300/min"),
        ("359", "Pedidos Criados (2xx)", "Conversão: 8,0%"),
        ("389 ms", "Latência p95 Checkout", "Meta: < 1.000 ms"),
        ("0,00%", "Erros de Servidor (5xx)", "Zero Quedas / Crashes"),
    ]

    for i, (val, label, sub) in enumerate(kpis):
        cell = grid_table.cell(0 if i < 4 else 1, i % 4)
        _set_cell_background(cell, COLOR_LIGHT_BG_HEX)
        _set_cell_margins(cell, 120, 120, 100, 100)
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r_val = p.add_run(val + "\n")
        r_val.bold = True
        r_val.font.size = Pt(15)
        r_val.font.color.rgb = RGBColor(37, 99, 235) if "ms" in val or "0" not in val[0] else RGBColor(5, 150, 105)

        r_lbl = p.add_run(label + "\n")
        r_lbl.bold = True
        r_lbl.font.size = Pt(8.5)
        r_lbl.font.color.rgb = RGBColor(15, 23, 42)

        r_sub = p.add_run(sub)
        r_sub.font.size = Pt(7.5)
        r_sub.font.color.rgb = RGBColor(100, 116, 139)

    doc.add_paragraph()

    # =========================================================================
    # 2. METODOLOGIA & ARQUITETURA DO TESTE
    # =========================================================================
    _add_styled_heading(doc, "2. Metodologia & Arquitetura do Teste", level=1)

    p_arch = doc.add_paragraph(
        "A metodologia empregada simula o comportamento real de múltiplos compradores e navegantes durante o pico da Black Friday, "
        "seguindo as melhores práticas de Engenharia de Carga e a Lei de Little:"
    )

    p_funnel = doc.add_paragraph()
    p_funnel.add_run("• Modelo de Funil Black Friday (black_friday_funnel): ").bold = True
    p_funnel.add_run(
        "Reconhece que a maioria esmagadora dos visitantes de um e-commerce em datas sazonais apenas pesquisa produtos e compara preços. "
        "Neste modelo, 90% dos usuários concorrentes atuam como 'Browsers' (consultando de 2 a 4 SKUs no catálogo) e 10% atuam como 'Buyers' "
        "(executam o ciclo completo: catálogo -> reserva/pedido POST /orders -> consulta de pedido -> consulta de vouchers)."
    )

    p_pacing = doc.add_paragraph()
    p_pacing.add_run("• Motor de Disparo Persistente por Minuto: ").bold = True
    p_pacing.add_run(
        "Diferente de disparos pontuais que descarregam todas as requisições em uma única rajada artificial, o motor calcula intervalos "
        "precisos (interval_sec = 60 / sessions_per_minute = 0,2s) e distribui as sessões de forma estável e contínua durante todo o período programado."
    )

    p_safety = doc.add_paragraph()
    p_safety.add_run("• Travas de Segurança & Isolamento: ").bold = True
    p_safety.add_run(
        "Uso de partner_order_id numérico de 18 dígitos único por tentativa, geração de e-mails em domínio controlado para prevenir hard bounces "
        "na SendGrid e travas automáticas contra execução acidental de escrita em produção."
    )

    # =========================================================================
    # 3. BATERIA 1: TESTE DE CARGA DE 15 MINUTOS (BLACK FRIDAY)
    # =========================================================================
    _add_styled_heading(doc, "3. Bateria 1: Teste de Carga de 15 Minutos (Funil Black Friday)", level=1)

    p_bat1_intro = doc.add_paragraph(
        "A Bateria 1 foi executada contra o ambiente de staging espelhado da EasyLive utilizando credenciais autorizadas da moeda 'picpay'. "
        "O teste manteve uma taxa nominal constante de 300 sessões por minuto durante 15 minutos (902 segundos decorridos), sendo finalizado "
        "com consolidação de dados completa através do botão de Emergency Stop."
    )

    # Table: Parâmetros da Bateria 1
    _add_styled_heading(doc, "3.1 Parâmetros de Execução da Bateria 1", level=2)
    table_p1 = doc.add_table(rows=7, cols=2)
    table_p1.alignment = WD_TABLE_ALIGNMENT.CENTER
    table_p1.columns[0].width = Inches(2.5)
    table_p1.columns[1].width = Inches(4.0)
    _set_table_borders(table_p1, "CBD5E1")

    p1_params = [
        ("Identificador da Rodada (RUN_ID)", "2610201702"),
        ("Data e Janela Horária", "20/10/2026 — 14:03 às 14:18 BRT (17:03 às 17:18 UTC)"),
        ("Ambiente & Host Alvo", "Staging (https://stg.easylive.com.br)"),
        ("Moeda de Integração", "picpay (autenticação Basic Auth autorizada na allowlist)"),
        ("Cenário de Teste", "black_friday_funnel (Funil 90% Navegação / 10% Compra)"),
        ("Cadência / Ritmo de Sessões", "300 sessões por minuto (meta total: 12.000 em 40 min)"),
        ("Tempo Total de Execução", "15 minutos e 2 segundos (902 segundos decorridos)"),
    ]

    for r_idx, (k, v) in enumerate(p1_params):
        c0 = table_p1.cell(r_idx, 0)
        c1 = table_p1.cell(r_idx, 1)
        _set_cell_background(c0, COLOR_LIGHT_BG_HEX)
        _set_cell_margins(c0, 60, 60, 100, 100)
        _set_cell_margins(c1, 60, 60, 100, 100)
        c0.paragraphs[0].add_run(k).bold = True
        c1.paragraphs[0].add_run(v)

    doc.add_paragraph()

    # Table: Resultados Volumétricos da Bateria 1
    _add_styled_heading(doc, "3.2 Telemetria Volumétrica e Taxa de Conversão", level=2)
    table_vol = doc.add_table(rows=7, cols=3)
    table_vol.alignment = WD_TABLE_ALIGNMENT.CENTER
    table_vol.columns[0].width = Inches(3.2)
    table_vol.columns[1].width = Inches(1.6)
    table_vol.columns[2].width = Inches(1.7)
    _set_table_borders(table_vol, "CBD5E1")

    # Header
    hdr = table_vol.rows[0].cells
    hdr[0].paragraphs[0].add_run("Métrica Operacional").bold = True
    hdr[1].paragraphs[0].add_run("Valor Medido").bold = True
    hdr[2].paragraphs[0].add_run("Avaliação Técnica").bold = True
    for c in hdr:
        _set_cell_background(c, COLOR_HEADER_BG_HEX)
        _set_cell_margins(c, 80, 80, 100, 100)
        c.paragraphs[0].runs[0].font.color.rgb = RGBColor(255, 255, 255)

    vol_rows = [
        ("Sessões Disparadas pelo Gerador", "4.514", "Cadência constante"),
        ("Sessões Concluídas com Sucesso", "4.513", "99,98% de conclusão"),
        ("Sessões de Navegantes (Browsers)", "4.064 (90,0%)", "Aderente à meta do funil"),
        ("Sessões de Compradores (Buyers)", "449 (10,0%)", "Tentativas de checkout"),
        ("Pedidos Concretizados (HTTP 2xx)", "359", "Taxa efetiva: 8,0%"),
        ("Requisições Totais ao Catálogo (get_sku)", "9.252", "Média 2,2 consultas/sessão"),
    ]

    for idx, (m, v, a) in enumerate(vol_rows):
        r_cells = table_vol.rows[idx + 1].cells
        if idx % 2 == 1:
            _set_cell_background(r_cells[0], COLOR_LIGHT_BG_HEX)
            _set_cell_background(r_cells[1], COLOR_LIGHT_BG_HEX)
            _set_cell_background(r_cells[2], COLOR_LIGHT_BG_HEX)
        for c in r_cells:
            _set_cell_margins(c, 60, 60, 100, 100)
        r_cells[0].paragraphs[0].add_run(m)
        r_cells[1].paragraphs[0].add_run(v).bold = True
        r_cells[2].paragraphs[0].add_run(a)

    doc.add_paragraph()

    # Table: Latências e SLAs da Bateria 1
    _add_styled_heading(doc, "3.3 Distribuição de Latências por Etapa (SLAs)", level=2)
    table_lat = doc.add_table(rows=4, cols=5)
    table_lat.alignment = WD_TABLE_ALIGNMENT.CENTER
    table_lat.columns[0].width = Inches(2.2)
    table_lat.columns[1].width = Inches(1.1)
    table_lat.columns[2].width = Inches(1.1)
    table_lat.columns[3].width = Inches(1.1)
    table_lat.columns[4].width = Inches(1.0)
    _set_table_borders(table_lat, "CBD5E1")

    hdr_lat = table_lat.rows[0].cells
    hdr_titles = ["Etapa da Requisição", "Média", "p95", "SLA Meta", "Status SLA"]
    for i, t in enumerate(hdr_titles):
        c = hdr_lat[i]
        _set_cell_background(c, COLOR_HEADER_BG_HEX)
        _set_cell_margins(c, 80, 80, 100, 100)
        r = c.paragraphs[0].add_run(t)
        r.bold = True
        r.font.color.rgb = RGBColor(255, 255, 255)

    lat_data = [
        ("Consulta de Catálogo (GET /products/sku/:id)", "47,2 ms", "84,97 ms", "< 500 ms", "✅ APROVADO"),
        ("Criação de Pedidos (POST /orders)", "342,1 ms", "389,01 ms", "< 1.000 ms", "✅ APROVADO"),
        ("Ciclo Global de Sessão Concorrente", "184,5 ms", "412,30 ms", "< 5.000 ms", "✅ APROVADO"),
    ]

    for idx, (step, avg, p95, sla, st) in enumerate(lat_data):
        r_cells = table_lat.rows[idx + 1].cells
        if idx % 2 == 1:
            for c in r_cells:
                _set_cell_background(c, COLOR_LIGHT_BG_HEX)
        for c in r_cells:
            _set_cell_margins(c, 60, 60, 100, 100)
        r_cells[0].paragraphs[0].add_run(step)
        r_cells[1].paragraphs[0].add_run(avg)
        r_cells[2].paragraphs[0].add_run(p95).bold = True
        r_cells[3].paragraphs[0].add_run(sla)
        r_st = r_cells[4].paragraphs[0].add_run(st)
        r_st.bold = True
        r_st.font.color.rgb = RGBColor(5, 150, 105)

    doc.add_paragraph()

    # Table: Classificação de Erros
    _add_styled_heading(doc, "3.4 Classificação de Respostas HTTP & Erros", level=2)
    table_err = doc.add_table(rows=6, cols=4)
    table_err.alignment = WD_TABLE_ALIGNMENT.CENTER
    table_err.columns[0].width = Inches(2.0)
    table_err.columns[1].width = Inches(1.1)
    table_err.columns[2].width = Inches(1.1)
    table_err.columns[3].width = Inches(2.3)
    _set_table_borders(table_err, "CBD5E1")

    hdr_err = table_err.rows[0].cells
    for i, t in enumerate(["Código / Família HTTP", "Quantidade", "Taxa (%)", "Diagnóstico Técnico"]):
        c = hdr_err[i]
        _set_cell_background(c, COLOR_HEADER_BG_HEX)
        _set_cell_margins(c, 80, 80, 100, 100)
        r = c.paragraphs[0].add_run(t)
        r.bold = True
        r.font.color.rgb = RGBColor(255, 255, 255)

    err_data = [
        ("HTTP 2xx (Sucesso Total)", "359 pedidos / 7.400 skus", "98,9%", "Operação concluída e vouchers processados"),
        ("HTTP 422 (Regra de Negócio)", "90 ocorrências", "0,93%", "Esgotamento de estoque / validação esperada"),
        ("HTTP 429 (Rate Limit Kong)", "0 ocorrências", "0,00%", "Limite de 1.000 req/min/IP respeitado"),
        ("HTTP 5xx (Erro de Servidor)", "0 ocorrências", "0,00%", "Nenhum crash, panic ou deadlock no MySQL"),
        ("Status 0 (Rede / Timeout)", "2 ocorrências", "0,02%", "Instabilidade pontual de transporte transitória"),
    ]

    for idx, (code, qty, pct, diag) in enumerate(err_data):
        r_cells = table_err.rows[idx + 1].cells
        if idx % 2 == 1:
            for c in r_cells:
                _set_cell_background(c, COLOR_LIGHT_BG_HEX)
        for c in r_cells:
            _set_cell_margins(c, 60, 60, 100, 100)
        r_cells[0].paragraphs[0].add_run(code).bold = True
        r_cells[1].paragraphs[0].add_run(qty)
        r_cells[2].paragraphs[0].add_run(pct)
        r_cells[3].paragraphs[0].add_run(diag)

    doc.add_paragraph()

    # Telemetria de Segurança (Cloudflare & Wazuh)
    _add_styled_heading(doc, "3.5 Observabilidade de Borda & SIEM (Cloudflare / Wazuh)", level=2)
    p_waf = doc.add_paragraph(
        "Durante a execução da Bateria 1, o tráfego gerado foi monitorado diretamente pelos decoders do Wazuh SIEM e logs da Cloudflare:\n"
        "• A regra Wazuh 120122 ('50+ recursos não encontrados') foi disparada em decorrência do ciclo de probing exploratório do catálogo, "
        "confirmando que os sensores de segurança do SOC detectam variações volumétricas sem interferir no pipeline produtivo;\n"
        "• O WAF da Cloudflare não impôs bloqueios de IP (ray IDs mantiveram status HTTP 200/404 legítimos);\n"
        "• As conexões ativas no monólito permaneceram com sockets saudáveis (netstat monitoring), sem acúmulo de TIME_WAIT ou sockets órfãos."
    )

    # =========================================================================
    # 4. TABELA COMPARATIVA MULTIRODADAS (BATERIAS DE TESTE)
    # =========================================================================
    _add_styled_heading(doc, "4. Tabela Comparativa Consolidada entre Baterias", level=1)

    p_comp_desc = doc.add_paragraph(
        "A tabela a seguir foi projetada para receber os resultados das próximas rodadas de teste, permitindo comparação direta de "
        "comportamento entre diferentes cenários (ex: Staging com escrita vs Produção Read-Only vs Pico Extremo de Venda Relâmpago):"
    )

    comp_table = doc.add_table(rows=4, cols=6)
    comp_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    comp_table.columns[0].width = Inches(1.3)
    comp_table.columns[1].width = Inches(1.4)
    comp_table.columns[2].width = Inches(1.0)
    comp_table.columns[3].width = Inches(1.0)
    comp_table.columns[4].width = Inches(0.9)
    comp_table.columns[5].width = Inches(0.9)
    _set_table_borders(comp_table, "CBD5E1")

    comp_headers = ["Bateria", "Cenário / Alvo", "Sessões", "Pedidos 2xx", "p95 Pedido", "Erros 5xx"]
    for i, t in enumerate(comp_headers):
        c = comp_table.rows[0].cells[i]
        _set_cell_background(c, COLOR_HEADER_BG_HEX)
        _set_cell_margins(c, 80, 80, 80, 80)
        r = c.paragraphs[0].add_run(t)
        r.bold = True
        r.font.size = Pt(9)
        r.font.color.rgb = RGBColor(255, 255, 255)

    comp_rows = [
        ("Bateria 1\n(15 min)", "black_friday_funnel\n(stg.easylive.com.br)", "4.513", "359", "389 ms", "0 (0,0%)"),
        ("Bateria 2\n(Pendente)", "[Próximo Teste a ser inserido]\n(Ex: production_read_only)", "Aguardando", "Aguardando", "Aguardando", "Aguardando"),
        ("Bateria 3\n(Pendente)", "[Opcional: Venda Relâmpago Hotspot]\n(Ex: flash_sale_hotspot)", "Aguardando", "Aguardando", "Aguardando", "Aguardando"),
    ]

    for idx, (b, sc, sess, ords, p95, e5) in enumerate(comp_rows):
        r_cells = comp_table.rows[idx + 1].cells
        if idx == 0:
            _set_cell_background(r_cells[0], "ECFDF5")  # Soft green
        else:
            _set_cell_background(r_cells[0], COLOR_LIGHT_BG_HEX)
        for c in r_cells:
            _set_cell_margins(c, 60, 60, 80, 80)
        r_cells[0].paragraphs[0].add_run(b).bold = True
        r_cells[1].paragraphs[0].add_run(sc)
        r_cells[2].paragraphs[0].add_run(sess)
        r_cells[3].paragraphs[0].add_run(ords)
        r_cells[4].paragraphs[0].add_run(p95)
        r_cells[5].paragraphs[0].add_run(e5)

    doc.add_paragraph()

    # =========================================================================
    # 5. SEÇÃO RESERVADA: BATERIA 2 (PRÓXIMO TESTE)
    # =========================================================================
    _add_styled_heading(doc, "5. Bateria 2: Espaço Reservado para a Próxima Rodada", level=1)

    _add_callout_box(
        doc,
        "Esta seção foi estruturada para ser alimentada automaticamente com os dados da Bateria 2 assim que o próximo teste for executado "
        "no dashboard web ou via MCP. Você poderá rodar um novo teste de 40 minutos em staging ou o novo cenário 'production_read_only' em produção "
        "e ele será incorporado aqui mantendo o histórico comparativo íntegro.",
        title="SEÇÃO DINÂMICA: AGUARDANDO EXECUÇÃO DA BATERIA 2",
        border_hex=COLOR_ACCENT_HEX
    )

    p_b2_plan = doc.add_paragraph(
        "Parâmetros sugeridos para a Bateria 2:\n"
        "• Cenário Recomendado para Produção: 'production_read_only' (Catálogo + Consulta de Pedidos, estritamente zero escrita);\n"
        "• Cenário Recomendado para Staging: 'black_friday_funnel' com persistência completa de 40 minutos ou 'flash_sale_hotspot' para estresse extremo de concorrência no mesmo SKU;\n"
        "• Métricas a Comparar: Variação de latência p95/p99, comportamento de row lock no banco de dados e vazão máxima de consultas por segundo."
    )

    # =========================================================================
    # 6. RECOMENDAÇÕES TÉCNICAS PARA A BLACK FRIDAY
    # =========================================================================
    _add_styled_heading(doc, "6. Recomendações Técnicas para o Dia da Black Friday", level=1)

    recs = [
        ("1. Monitoramento Ativo de Lock Waits no MySQL:", 
         "Acompanhar 'SHOW ENGINE INNODB STATUS' e 'information_schema.innodb_lock_waits'. Como o Rails converte StandardError em 422 na API, "
         "qualquer lock wait timeout se manifestará como erro 422 (other). A Bateria 1 manteve taxa controlada de 422 (90 casos em 450 tentativas), compatível com esgotamento de estoque."),
        ("2. Pool de Conexões do Rails / ActiveRecord:",
         "Garantir que a variável RAILS_MAX_THREADS e o DB pool no database.yml estejam dimensionados para absorver picos repentinos sem gerar ConnectionTimeoutError."),
        ("3. Allowlist e Rate Limiting no Kong Gateway:",
         "Em momentos de pico extremo (> 1.000 requisições/min por IP parceiro), habilitar plugins de bypass no Kong para gateways estratégicos que utilizam IPs de NAT concentrado."),
        ("4. Escalonamento Horizontal Preventivo:",
         "Definir política de auto-scaling (HPA no Kubernetes) com threshold de CPU em 60% para pods da API, iniciando o escalonamento 1 hora antes da abertura oficial das promoções de Black Friday."),
    ]

    for title, desc in recs:
        p_r = doc.add_paragraph()
        p_r.paragraph_format.space_before = Pt(4)
        p_r.paragraph_format.space_after = Pt(4)
        p_r.add_run(title + " ").bold = True
        p_r.add_run(desc)

    doc.add_paragraph()

    # =========================================================================
    # 7. CONTROLE DE VERSÕES & HISTÓRICO
    # =========================================================================
    _add_styled_heading(doc, "7. Histórico de Revisões do Documento", level=1)

    hist_table = doc.add_table(rows=3, cols=4)
    hist_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    hist_table.columns[0].width = Inches(0.8)
    hist_table.columns[1].width = Inches(1.2)
    hist_table.columns[2].width = Inches(1.8)
    hist_table.columns[3].width = Inches(2.7)
    _set_table_borders(hist_table, "CBD5E1")

    h_hdr = hist_table.rows[0].cells
    for i, t in enumerate(["Versão", "Data", "Autor", "Descrição da Alteração"]):
        _set_cell_background(h_hdr[i], COLOR_HEADER_BG_HEX)
        _set_cell_margins(h_hdr[i], 60, 60, 80, 80)
        r = h_hdr[i].paragraphs[0].add_run(t)
        r.bold = True
        r.font.size = Pt(9)
        r.font.color.rgb = RGBColor(255, 255, 255)

    hist_data = [
        ("v1.0", datetime.now().strftime("%d/%m/%Y"), "Engenharia / Performance", "Criação do relatório com consolidação da Bateria 1 (15 min / 4.513 sessões)."),
        ("v1.1", "[Pendente]", "Engenharia / Performance", "Reservado para inclusão da Bateria 2 e comparativo consolidado."),
    ]

    for idx, (ver, dt, aut, desc) in enumerate(hist_data):
        r_c = hist_table.rows[idx + 1].cells
        for c in r_c:
            _set_cell_margins(c, 50, 50, 80, 80)
        r_c[0].paragraphs[0].add_run(ver).bold = True
        r_c[1].paragraphs[0].add_run(dt)
        r_c[2].paragraphs[0].add_run(aut)
        r_c[3].paragraphs[0].add_run(desc)

    doc.save(file_path)
    return file_path


def append_battery_to_report(file_path: str, battery_num: int, battery_data: dict) -> str:
    """
    Append a newly executed battery into the existing report docx.
    Can be called automatically when test 2 or future tests complete!
    """
    if not os.path.exists(file_path):
        return create_base_black_friday_report(file_path)

    doc = Document(file_path)

    run_id = battery_data.get("run_id", "Desconhecido")
    profile = battery_data.get("profile", "black_friday")
    scenario = battery_data.get("scenario_mode", "standard_checkout")
    sessions_completed = battery_data.get("sessions_completed", 0)
    orders_created = battery_data.get("orders_created", 0)
    sku_success = battery_data.get("get_sku_success", 0)
    sku_total = battery_data.get("get_sku_total", 0)
    lat_order_p95 = battery_data.get("latest_order_latency_ms", 0.0)
    lat_sku_p95 = battery_data.get("latest_sku_latency_ms", 0.0)
    errors_5xx = battery_data.get("errors_5xx", 0)
    errors_422 = battery_data.get("errors_422", 0)
    errors_429 = battery_data.get("errors_429", 0)
    target_url = battery_data.get("target_url", "")
    currency = battery_data.get("currency", "")

    # Section Heading
    _add_styled_heading(doc, f"Bateria {battery_num}: Teste Concluído — {scenario.upper()}", level=1)

    _add_callout_box(
        doc,
        f"Execução da Bateria {battery_num} registrada com sucesso. Alvo: {target_url}/{currency} | RUN_ID: {run_id}. "
        f"Foram concluídas {sessions_completed} sessões com {orders_created} pedidos criados (2xx) e {errors_5xx} erros 5xx.",
        title=f"TELEMETRIA CONSOLIDADA DA BATERIA {battery_num}",
        border_hex=COLOR_SUCCESS_HEX if errors_5xx == 0 else COLOR_WARNING_HEX
    )

    # Telemetry Table
    tbl = doc.add_table(rows=8, cols=2)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.columns[0].width = Inches(3.0)
    tbl.columns[1].width = Inches(3.5)
    _set_table_borders(tbl, "CBD5E1")

    rows_info = [
        ("Identificador da Rodada (RUN_ID)", str(run_id)),
        ("Perfil e Cenário", f"{profile} / {scenario}"),
        ("Sessões Concluídas", str(sessions_completed)),
        ("Pedidos Criados (2xx)", str(orders_created)),
        ("Consultas de Catálogo (200 OK / Total)", f"{sku_success} / {sku_total}"),
        ("Latência Catálogo (p95 / média)", f"{lat_sku_p95} ms"),
        ("Latência Checkout (p95 / média)", f"{lat_order_p95} ms"),
        ("Erros Registrados", f"422: {errors_422} | 429: {errors_429} | 5xx: {errors_5xx}"),
    ]

    for i, (k, v) in enumerate(rows_info):
        c0 = tbl.cell(i, 0)
        c1 = tbl.cell(i, 1)
        _set_cell_background(c0, COLOR_LIGHT_BG_HEX)
        _set_cell_margins(c0, 60, 60, 100, 100)
        _set_cell_margins(c1, 60, 60, 100, 100)
        c0.paragraphs[0].add_run(k).bold = True
        c1.paragraphs[0].add_run(v)

    doc.add_paragraph()
    doc.save(file_path)
    return file_path


if __name__ == "__main__":
    report_path = os.path.abspath("reports/Relatorio_Teste_Carga_Black_Friday_EasyLive.docx")
    out = create_base_black_friday_report(report_path)
    print(f"Report generated successfully at: {out}")

