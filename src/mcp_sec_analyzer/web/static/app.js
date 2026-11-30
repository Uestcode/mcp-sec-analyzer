/**
 * CYBERSHIELD MCP HUB - INTERACTIVE SOC WORKBENCH CLIENT
 * Vanilla JavaScript Controller for Tool Execution, Dynamic Forms, and OSINT Visualizer
 */

(function () {
  'use strict';

  // State Management
  const state = {
    skills: [],
    tools: [],
    filteredTools: [],
    activeSkillFilter: 'all',
    activeTool: null,
    searchQuery: '',
    currentOutputTab: 'visual',
    currentView: 'workbench',
    lastExecutionResult: null,
    stealthConfig: null,
    proxyPoolConfig: null,
  };

  // DOM Elements
  const elements = {
    serverStatusText: document.getElementById('server-status-text'),
    serverStatusPill: document.getElementById('server-status-pill'),
    toolsListContainer: document.getElementById('tools-list-container'),
    skillFiltersContainer: document.getElementById('skill-filters-container'),
    toolSearchInput: document.getElementById('tool-search-input'),
    activeToolHeader: document.getElementById('active-tool-header'),
    activeToolName: document.getElementById('active-tool-name'),
    activeToolSkillBadge: document.getElementById('active-tool-skill-badge'),
    activeToolDescription: document.getElementById('active-tool-description'),
    dynamicToolForm: document.getElementById('dynamic-tool-form'),
    formFieldsGrid: document.getElementById('form-fields-grid'),
    toolPresetsBanner: document.getElementById('tool-presets-banner'),
    presetChipsContainer: document.getElementById('preset-chips-container'),
    presetExampleSelect: document.getElementById('preset-example-select'),
    btnExecuteTool: document.getElementById('btn-execute-tool'),
    btnExecText: document.getElementById('btn-exec-text'),
    btnExecIcon: document.getElementById('btn-exec-icon'),
    btnStopExecution: document.getElementById('btn-stop-execution'),
    btnStopText: document.getElementById('btn-stop-text'),
    btnPrefillExample: document.getElementById('btn-prefill-example'),
    btnClearForm: document.getElementById('btn-clear-form'),
    btnExportStressKit: document.getElementById('btn-export-stress-kit'),
    resultStatusPill: document.getElementById('result-status-pill'),
    resultStatusText: document.getElementById('result-status-text'),
    resultDurationBadge: document.getElementById('result-duration-badge'),
    resultDurationMs: document.getElementById('result-duration-ms'),
    btnCopyResult: document.getElementById('btn-copy-result'),
    outputViewVisual: document.getElementById('output-view-visual'),
    outputViewJson: document.getElementById('output-view-json'),
    outputViewRaw: document.getElementById('output-view-raw'),
    outputEmptyState: document.getElementById('output-empty-state'),
    visualResultsFeed: document.getElementById('visual-results-feed'),
    jsonViewerContent: document.getElementById('json-viewer-content'),
    rawViewerContent: document.getElementById('raw-viewer-content'),
    toastContainer: document.getElementById('toast-container'),
    // Views
    viewWorkbench: document.getElementById('view-workbench'),
    viewTimeline: document.getElementById('view-timeline'),
    viewDossier: document.getElementById('view-dossier'),
    viewRea: document.getElementById('view-rea'),
    viewArtex: document.getElementById('view-artex'),
    tabBtnWorkbench: document.getElementById('tab-btn-workbench'),
    tabBtnTimeline: document.getElementById('tab-btn-timeline'),
    tabBtnDossier: document.getElementById('tab-btn-dossier'),
    tabBtnRea: document.getElementById('tab-btn-rea'),
    tabBtnArtex: document.getElementById('tab-btn-artex'),
    // ARTEX-CC Pentest Controls
    artexVersionBadge: document.getElementById('artex-version-badge'),
    artexPgPill: document.getElementById('artex-pg-pill'),
    artexWebPill: document.getElementById('artex-web-pill'),
    artexProxyPill: document.getElementById('artex-proxy-pill'),
    artexMcpPill: document.getElementById('artex-mcp-pill'),
    btnArtexStart: document.getElementById('btn-artex-start'),
    btnArtexStop: document.getElementById('btn-artex-stop'),
    btnArtexCopyMcp: document.getElementById('btn-artex-copy-mcp'),
    btnArtexRefresh: document.getElementById('btn-artex-refresh'),
    artexKpiGoal: document.getElementById('artex-kpi-goal'),
    artexKpiStatus: document.getElementById('artex-kpi-status'),
    artexKpiFacts: document.getElementById('artex-kpi-facts'),
    artexKpiFindings: document.getElementById('artex-kpi-findings'),
    artexKpiIntents: document.getElementById('artex-kpi-intents'),
    artexKpiGaps: document.getElementById('artex-kpi-gaps'),
    artexOverviewJson: document.getElementById('artex-overview-json'),
    artexEngagementForm: document.getElementById('artex-engagement-form'),
    artexEngGoal: document.getElementById('artex-eng-goal'),
    artexEngTarget: document.getElementById('artex-eng-target'),
    btnArtexUpdateEng: document.getElementById('btn-artex-update-eng'),
    artexMcpSnippetBox: document.getElementById('artex-mcp-snippet-box'),
    artexMcpSnippetPre: document.getElementById('artex-mcp-snippet-pre'),
    artexToolSearch: document.getElementById('artex-tool-search'),
    artexCatPills: document.getElementById('artex-cat-pills'),
    artexToolsList: document.getElementById('artex-tools-list'),
    artexSelectedCat: document.getElementById('artex-selected-cat'),
    artexSelectedName: document.getElementById('artex-selected-name'),
    artexSelectedDesc: document.getElementById('artex-selected-desc'),
    btnArtexRunTool: document.getElementById('btn-artex-run-tool'),
    artexToolArgsJson: document.getElementById('artex-tool-args-json'),
    artexSchemaHint: document.getElementById('artex-schema-hint'),
    artexExecMeta: document.getElementById('artex-exec-meta'),
    artexToolOutput: document.getElementById('artex-tool-output'),
    artexAgyPill: document.getElementById('artex-agy-pill'),
    artexAgyConvBadge: document.getElementById('artex-agy-conv-badge'),
    artexAgyModelSelect: document.getElementById('artex-agy-model-select'),
    artexAgyPromptInput: document.getElementById('artex-agy-prompt-input'),
    btnArtexAgyRun: document.getElementById('btn-artex-agy-run'),
    btnArtexAgyIde: document.getElementById('btn-artex-agy-ide'),
    btnArtexAgyReset: document.getElementById('btn-artex-agy-reset'),
    artexAgyMeta: document.getElementById('artex-agy-meta'),
    artexAgyOutput: document.getElementById('artex-agy-output'),
    // REA Studio Controls & Results
    btnSelectReaFile: document.getElementById('btn-select-rea-file'),
    btnSelectReaFolder: document.getElementById('btn-select-rea-folder'),
    reaFileInput: document.getElementById('rea-file-input'),
    reaFolderInput: document.getElementById('rea-folder-input'),
    reaDropzone: document.getElementById('rea-dropzone'),
    reaSelectedFileInfo: document.getElementById('rea-selected-file-info'),
    reaSelectedFileName: document.getElementById('rea-selected-file-name'),
    reaSelectedFileSize: document.getElementById('rea-selected-file-size'),
    btnStartReaUpload: document.getElementById('btn-start-rea-upload'),
    reaUploadProgress: document.getElementById('rea-upload-progress'),
    reaProgressFill: document.getElementById('rea-progress-fill'),
    reaProgressPercent: document.getElementById('rea-progress-percent'),
    reaProgressStatusText: document.getElementById('rea-progress-status-text'),
    reaRecentRibbon: document.getElementById('rea-recent-ribbon'),
    reaRecentChipsList: document.getElementById('rea-recent-chips-list'),
    btnRefreshReaHistory: document.getElementById('btn-refresh-rea-history'),
    reaEmptyStage: document.getElementById('rea-empty-stage'),
    reaResultsContainer: document.getElementById('rea-results-container'),
    conveyorStepperPills: document.getElementById('conveyor-stepper-pills'),
    btnExportReaCopy: document.getElementById('btn-export-rea-copy'),
    btnSidebarExportCopy: document.getElementById('btn-sidebar-export-copy'),
    reaExportCopyDrawer: document.getElementById('rea-export-copy-drawer'),
    btnExpandAllSteps: document.getElementById('btn-expand-all-steps'),
    btnCollapseAllSteps: document.getElementById('btn-collapse-all-steps'),
    geminiBanner: document.getElementById('gemini-banner'),
    geminiStatusTag: document.getElementById('gemini-status-tag'),
    geminiBannerTitle: document.getElementById('gemini-banner-title'),
    geminiBannerDesc: document.getElementById('gemini-banner-desc'),
    btnCopyGeminiPrompt: document.getElementById('btn-copy-gemini-prompt'),
    btnRedispatchGemini: document.getElementById('btn-redispatch-gemini'),
    btnTogglePromptPreview: document.getElementById('btn-toggle-prompt-preview'),
    geminiPromptPreviewDrawer: document.getElementById('gemini-prompt-preview-drawer'),
    geminiPromptText: document.getElementById('gemini-prompt-text'),
    resFormatTag: document.getElementById('res-format-tag'),
    resFileName: document.getElementById('res-file-name'),
    resFileSize: document.getElementById('res-file-size'),
    resFilePath: document.getElementById('res-file-path'),
    resEntropy: document.getElementById('res-entropy'),
    resEntropyBar: document.getElementById('res-entropy-bar'),
    resHashSha256: document.getElementById('res-hash-sha256'),
    resHashMd5: document.getElementById('res-hash-md5'),
    resFrameworkBody: document.getElementById('res-framework-body'),
    resSecurityBody: document.getElementById('res-security-body'),
    resDangerCount: document.getElementById('res-danger-count'),
    reaVerdictCard: document.getElementById('rea-verdict-card'),
    verdictScoreVal: document.getElementById('verdict-score-val'),
    verdictRiskBadge: document.getElementById('verdict-risk-badge'),
    verdictFileFormat: document.getElementById('verdict-file-format'),
    verdictHeadline: document.getElementById('verdict-headline'),
    verdictSummaryText: document.getElementById('verdict-summary-text'),
    verdictCriticalCount: document.getElementById('verdict-critical-count'),
    verdictWarningCount: document.getElementById('verdict-warning-count'),
    verdictGeminiStatus: document.getElementById('verdict-gemini-status'),
    conveyorStepsList: document.getElementById('conveyor-steps-list'),
    btnToggleAllExplanations: document.getElementById('btn-toggle-all-explanations'),
    btnJumpRunPipeline: document.getElementById('btn-jump-run-pipeline'),
    btnJumpOpenBinary: document.getElementById('btn-jump-open-binary'),
    btnJumpSearchStrings: document.getElementById('btn-jump-search-strings'),
    btnJumpDetectFramework: document.getElementById('btn-jump-detect-framework'),
    // Timeline
    timelineEventsFeed: document.getElementById('timeline-events-feed'),
    timelineSkillFilter: document.getElementById('timeline-skill-filter'),
    btnRefreshTimeline: document.getElementById('btn-refresh-timeline'),
    btnRecordFindingModal: document.getElementById('btn-record-finding-modal'),
    // Dossier
    dossierContentPre: document.getElementById('dossier-content-pre'),
    btnCopyDossier: document.getElementById('btn-copy-dossier'),
    btnDownloadDossier: document.getElementById('btn-download-dossier'),
    // Sidebar Toggle
    toolsSidebar: document.getElementById('tools-sidebar'),
    btnSidebarToggle: document.getElementById('btn-sidebar-toggle'),
    sidebarToggleArrow: document.getElementById('sidebar-toggle-arrow'),
    btnExpandSidebarPill: document.getElementById('btn-expand-sidebar-pill'),
    sidebarBadgeCount: document.getElementById('sidebar-badge-count'),
    // Modal
    findingModalBackdrop: document.getElementById('finding-modal-backdrop'),
    btnCloseFindingModal: document.getElementById('btn-close-finding-modal'),
    btnCancelFinding: document.getElementById('btn-cancel-finding'),
    newFindingForm: document.getElementById('new-finding-form'),
    // Stealth & Onion Node Modal
    btnStealthModal: document.getElementById('btn-stealth-modal'),
    stealthStatusBadge: document.getElementById('stealth-status-badge'),
    stealthModal: document.getElementById('stealth-modal'),
    btnCloseStealthModal: document.getElementById('btn-close-stealth-modal'),
    btnCancelStealth: document.getElementById('btn-cancel-stealth'),
    stealthConfigForm: document.getElementById('stealth-config-form'),
    stealthToggleInput: document.getElementById('stealth-toggle-input'),
    stealthProxyUrl: document.getElementById('stealth-proxy-url'),
    stealthDnsInput: document.getElementById('stealth-dns-input'),
    btnTestTor: document.getElementById('btn-test-tor'),
    stealthStatusCard: document.getElementById('stealth-status-card'),
    stealthIndicatorDot: document.getElementById('stealth-indicator-dot'),
    stealthCardTitle: document.getElementById('stealth-card-title'),
    stealthCardDesc: document.getElementById('stealth-card-desc'),
    stealthIpBanner: document.getElementById('stealth-ip-banner'),
    stealthExitIp: document.getElementById('stealth-exit-ip'),
    stealthTorVerified: document.getElementById('stealth-tor-verified'),
    // Rotating Proxies Pool Modal & Controls
    btnProxyPoolModal: document.getElementById('btn-proxy-pool-modal'),
    proxyPoolStatusBadge: document.getElementById('proxy-pool-status-badge'),
    proxyPoolModal: document.getElementById('proxy-pool-modal'),
    btnCloseProxyModal: document.getElementById('btn-close-proxy-modal'),
    btnCancelProxy: document.getElementById('btn-cancel-proxy'),
    proxyConfigForm: document.getElementById('proxy-config-form'),
    proxyPoolToggleInput: document.getElementById('proxy-pool-toggle-input'),
    proxyRotationMode: document.getElementById('proxy-rotation-mode'),
    proxyGatewayUrl: document.getElementById('proxy-gateway-url'),
    proxyListTextarea: document.getElementById('proxy-list-textarea'),
    proxyListCount: document.getElementById('proxy-list-count'),
    groupProxyGateway: document.getElementById('group-proxy-gateway'),
    groupProxyList: document.getElementById('group-proxy-list'),
    btnTestProxies: document.getElementById('btn-test-proxies'),
    proxyStatusCard: document.getElementById('proxy-status-card'),
    proxyIndicatorDot: document.getElementById('proxy-indicator-dot'),
    proxyCardTitle: document.getElementById('proxy-card-title'),
    proxyCardDesc: document.getElementById('proxy-card-desc'),
    proxyDiagnosticBanner: document.getElementById('proxy-diagnostic-banner'),
    proxyDetectedIpsList: document.getElementById('proxy-detected-ips-list'),
    proxyTestSummary: document.getElementById('proxy-test-summary'),
    proxyTestResultsList: document.getElementById('proxy-test-results-list'),
  };

  // Initialize
  async function init() {
    setupEventListeners();
    initReaStudio();
    initArtexView();
    await fetchServerInfo();
    await fetchStealthStatus();
    await fetchProxyPoolStatus();
    await fetchSkillsAndTools();
    await loadReaHistory(true);

    // Default select Stress Test Checkout tool if available, without initial collapse
    const defaultTool =
      state.tools.find(t => t.name === 'run_checkout_stress_test') ||
      state.tools.find(t => t.name === 'search_username_maigret') ||
      state.tools[0];
    if (defaultTool) {
      selectTool(defaultTool, false);
    }
  }

  // Event Listeners Setup
  function setupEventListeners() {
    // Sidebar Collapse / Expand Toggle
    if (elements.btnSidebarToggle) {
      elements.btnSidebarToggle.addEventListener('click', () => {
        setSidebarCollapsed(!state.sidebarCollapsed);
      });
    }

    if (elements.btnExpandSidebarPill) {
      elements.btnExpandSidebarPill.addEventListener('click', () => {
        setSidebarCollapsed(false);
      });
    }

    // Search input
    elements.toolSearchInput.addEventListener('input', (e) => {
      state.searchQuery = e.target.value.toLowerCase().trim();
      filterAndRenderTools();
    });

    // Keyboard shortcut Ctrl+K / Cmd+K for search
    window.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSidebarCollapsed(false);
        elements.toolSearchInput.focus();
        elements.toolSearchInput.select();
      } else if (e.altKey && e.key.toLowerCase() === 'm') {
        e.preventDefault();
        setSidebarCollapsed(!state.sidebarCollapsed);
      }
    });

    // Form buttons
    elements.btnPrefillExample.addEventListener('click', prefillExampleData);
    if (elements.presetExampleSelect) {
      elements.presetExampleSelect.addEventListener('change', (e) => {
        const val = e.target.value;
        if (!val || !state.activeTool) return;
        const presets = state.activeTool.scenario_presets || [];
        const found = presets.find(p => p.id === val);
        if (found) {
          applyPayloadToForm(found.payload, found.short_label || found.label);
        }
      });
    }
    elements.btnClearForm.addEventListener('click', clearFormFields);
    elements.btnExecuteTool.addEventListener('click', executeActiveTool);
    if (elements.btnStopExecution) {
      elements.btnStopExecution.addEventListener('click', emergencyStopExecution);
    }

    // Output tabs
    document.querySelectorAll('.output-tab-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const tab = btn.getAttribute('data-output-tab');
        switchOutputTab(tab);
      });
    });

    // Copy result button
    elements.btnCopyResult.addEventListener('click', copyResultToClipboard);

    // View Navigation Tabs
    elements.tabBtnWorkbench.addEventListener('click', () => switchView('workbench'));
    if (elements.tabBtnRea) {
      elements.tabBtnRea.addEventListener('click', () => switchView('rea'));
    }
    if (elements.tabBtnArtex) {
      elements.tabBtnArtex.addEventListener('click', () => {
        switchView('artex');
        loadArtexStatusAndTools();
      });
    }
    elements.tabBtnTimeline.addEventListener('click', () => {
      switchView('timeline');
      fetchTimeline();
    });
    elements.tabBtnDossier.addEventListener('click', () => {
      switchView('dossier');
      fetchDossierReport();
    });

    // Timeline Controls
    elements.btnRefreshTimeline.addEventListener('click', fetchTimeline);
    elements.timelineSkillFilter.addEventListener('change', fetchTimeline);

    // Finding Modal
    elements.btnRecordFindingModal.addEventListener('click', () => {
      elements.findingModalBackdrop.style.display = 'flex';
    });
    elements.btnCloseFindingModal.addEventListener('click', () => {
      elements.findingModalBackdrop.style.display = 'none';
    });
    elements.btnCancelFinding.addEventListener('click', () => {
      elements.findingModalBackdrop.style.display = 'none';
    });
    elements.newFindingForm.addEventListener('submit', handleSaveFinding);

    // Dossier Actions
    elements.btnCopyDossier.addEventListener('click', () => {
      const text = elements.dossierContentPre.textContent;
      navigator.clipboard.writeText(text);
      showToast('Dossiê copiado para a área de transferência!', 'success');
    });

    elements.btnDownloadDossier.addEventListener('click', () => {
      const text = elements.dossierContentPre.textContent;
      const blob = new Blob([text], { type: 'text/markdown;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `investigation_dossier_${Date.now()}.md`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showToast('Download do dossiê iniciado!', 'success');
    });

    // Stealth Modal & Onion Node Event Listeners
    if (elements.btnStealthModal) {
      elements.btnStealthModal.addEventListener('click', openStealthModal);
    }
    if (elements.btnCloseStealthModal) {
      elements.btnCloseStealthModal.addEventListener('click', closeStealthModal);
    }
    if (elements.btnCancelStealth) {
      elements.btnCancelStealth.addEventListener('click', closeStealthModal);
    }
    if (elements.stealthConfigForm) {
      elements.stealthConfigForm.addEventListener('submit', handleSaveStealth);
    }
    if (elements.btnTestTor) {
      elements.btnTestTor.addEventListener('click', handleTestTor);
    }

    // Quick presets buttons
    document.querySelectorAll('.btn-preset').forEach(btn => {
      btn.addEventListener('click', () => {
        const presetVal = btn.getAttribute('data-preset');
        if (presetVal && elements.stealthProxyUrl) {
          elements.stealthProxyUrl.value = presetVal;
        }
      });
    });

    // Close modal on backdrop click
    if (elements.stealthModal) {
      elements.stealthModal.addEventListener('click', (e) => {
        if (e.target === elements.stealthModal) {
          closeStealthModal();
        }
      });
    }

    // Rotating Proxy Pool Modal Controls
    if (elements.btnProxyPoolModal) {
      elements.btnProxyPoolModal.addEventListener('click', openProxyPoolModal);
    }
    if (elements.btnCloseProxyModal) {
      elements.btnCloseProxyModal.addEventListener('click', closeProxyPoolModal);
    }
    if (elements.btnCancelProxy) {
      elements.btnCancelProxy.addEventListener('click', closeProxyPoolModal);
    }
    if (elements.proxyConfigForm) {
      elements.proxyConfigForm.addEventListener('submit', handleSaveProxyPool);
    }
    if (elements.btnTestProxies) {
      elements.btnTestProxies.addEventListener('click', handleTestProxyPool);
    }
    if (elements.proxyRotationMode) {
      elements.proxyRotationMode.addEventListener('change', handleRotationModeChange);
    }
    if (elements.proxyListTextarea) {
      elements.proxyListTextarea.addEventListener('input', updateProxyTextareaCount);
    }

    if (elements.proxyPoolToggleInput) {
      elements.proxyPoolToggleInput.addEventListener('change', () => {
        const isChecked = elements.proxyPoolToggleInput.checked;
        if (elements.proxyIndicatorDot) {
          elements.proxyIndicatorDot.className = isChecked ? 'proxy-pulse-indicator status-on' : 'proxy-pulse-indicator status-off';
        }
        if (elements.proxyStatusCard) {
          elements.proxyStatusCard.classList.toggle('status-active', isChecked);
        }
        if (elements.proxyCardTitle) {
          elements.proxyCardTitle.textContent = isChecked
            ? 'Pool de Proxies LIGADO (Clique em Salvar para aplicar)'
            : 'Pool de Proxies DESLIGADO';
        }
      });
    }

    // Proxy quick presets buttons
    document.querySelectorAll('[data-proxy-preset]').forEach(btn => {
      btn.addEventListener('click', () => {
        const preset = btn.getAttribute('data-proxy-preset');
        applyProxyPreset(preset);
      });
    });

    if (elements.proxyPoolModal) {
      elements.proxyPoolModal.addEventListener('click', (e) => {
        if (e.target === elements.proxyPoolModal) {
          closeProxyPoolModal();
        }
      });
    }

    // Expose selectTool globally for click shortcuts
    window.selectToolByName = (name) => {
      const tool = state.tools.find(t => t.name === name);
      if (tool) selectTool(tool);
    };
  }

  // Switch Main Views (Workbench, REA Studio, ARTEX-CC, Timeline, Dossier)
  function switchView(viewName) {
    state.currentView = viewName;
    const allViews = [elements.viewWorkbench, elements.viewRea, elements.viewArtex, elements.viewTimeline, elements.viewDossier].filter(Boolean);
    const allTabs = [elements.tabBtnWorkbench, elements.tabBtnRea, elements.tabBtnArtex, elements.tabBtnTimeline, elements.tabBtnDossier].filter(Boolean);
    allViews.forEach(el => el.classList.remove('active-panel'));
    allTabs.forEach(el => el.classList.remove('active-btn', 'active'));

    if (viewName === 'workbench') {
      elements.viewWorkbench.classList.add('active-panel');
      elements.tabBtnWorkbench.classList.add('active');
    } else if (viewName === 'rea') {
      if (elements.viewRea) elements.viewRea.classList.add('active-panel');
      if (elements.tabBtnRea) elements.tabBtnRea.classList.add('active');
      loadReaHistory();
    } else if (viewName === 'artex') {
      if (elements.viewArtex) elements.viewArtex.classList.add('active-panel');
      if (elements.tabBtnArtex) elements.tabBtnArtex.classList.add('active');
    } else if (viewName === 'timeline') {
      elements.viewTimeline.classList.add('active-panel');
      elements.tabBtnTimeline.classList.add('active');
    } else if (viewName === 'dossier') {
      elements.viewDossier.classList.add('active-panel');
      elements.tabBtnDossier.classList.add('active');
    }
  }
  window.switchMainView = switchView;

  // Switch Output Sub-Tabs
  function switchOutputTab(tabName) {
    state.currentOutputTab = tabName;
    document.querySelectorAll('.output-tab-btn').forEach(btn => {
      btn.classList.toggle('active', btn.getAttribute('data-output-tab') === tabName);
    });

    [elements.outputViewVisual, elements.outputViewJson, elements.outputViewRaw].forEach(el => el.classList.remove('active'));

    if (tabName === 'visual') elements.outputViewVisual.classList.add('active');
    else if (tabName === 'json') elements.outputViewJson.classList.add('active');
    else if (tabName === 'raw') elements.outputViewRaw.classList.add('active');
  }

  // API: Fetch Server Metadata
  async function fetchServerInfo() {
    try {
      const res = await fetch('/api/info');
      if (!res.ok) throw new Error('Servidor não respondeu.');
      const data = await res.json();
      elements.serverStatusText.textContent = `MCP Hub v${data.version} Online (${data.total_tools} Ferramentas)`;
      elements.serverStatusPill.className = 'status-indicator-pill';
    } catch (err) {
      elements.serverStatusText.textContent = 'Erro ao conectar ao MCP Hub';
      elements.serverStatusPill.style.borderColor = 'var(--rose-danger)';
      elements.serverStatusPill.style.color = 'var(--rose-danger)';
    }
  }

  // API: Fetch Skills & Tools
  async function fetchSkillsAndTools() {
    try {
      const [skillsRes, toolsRes] = await fetchSkillsAndToolsData();
      state.skills = skillsRes.skills || [];
      state.tools = toolsRes.tools || [];
      renderSkillFilters();
      filterAndRenderTools();
    } catch (err) {
      elements.toolsListContainer.innerHTML = `<div class="loading-placeholder">Erro ao carregar ferramentas: ${err.message}</div>`;
    }
  }

  async function fetchSkillsAndToolsData() {
    const [skillsRes, toolsRes] = await Promise.all([
      fetch('/api/skills').then(r => r.json()),
      fetch('/api/tools').then(r => r.json()),
    ]);
    return [skillsRes, toolsRes];
  }

  // Render Skill Filter Pills
  function renderSkillFilters() {
    const totalTools = state.tools.length;
    let html = `
      <button type="button" class="skill-pill ${state.activeSkillFilter === 'all' ? 'active' : ''}" data-skill="all">
        <span>🌐</span> Todas (${totalTools})
      </button>
    `;

    state.skills.forEach(skill => {
      if (skill.id === 'general' && skill.tool_count === 0) return;
      html += `
        <button type="button" class="skill-pill ${state.activeSkillFilter === skill.id ? 'active' : ''}" data-skill="${skill.id}">
          <span>${skill.icon}</span> ${skill.name.split('(')[0].trim()} (${skill.tool_count})
        </button>
      `;
    });

    elements.skillFiltersContainer.innerHTML = html;

    // Filter pill click listeners
    elements.skillFiltersContainer.querySelectorAll('.skill-pill').forEach(btn => {
      btn.addEventListener('click', () => {
        state.activeSkillFilter = btn.getAttribute('data-skill');
        renderSkillFilters();
        filterAndRenderTools();
      });
    });
  }

  const SKILL_SHORT_BADGES = {
    stress_test: 'STRESS k6',
    osint_recon: 'OSINT',
    appsec: 'AppSec',
    security_audit: 'SAST',
    threat_intel: 'MITRE',
    cloud_container: 'Cloud',
    incident_response: 'DFIR',
    rea: 'REA',
    memory: 'Memory',
    general: 'Core',
  };

  const PARAM_SELECT_OPTIONS = {
    scenario_mode: [
      { value: 'production_read_only', label: '🛡️ 1. Produção Segura: Catálogo + Pedidos (0 Criação de Pedidos)' },
      { value: 'catalog_browsing_only', label: '🛡️ 2. Navegação de Catálogo em Produção (100% Browse - 0 Criações)' },
      { value: 'black_friday_funnel', label: '🛍️ 3. Funil Black Friday (Navegação Catálogo vs Compras: ex: 90% navegam, 10% compram)' },
      { value: 'standard_checkout', label: '🛒 4. Padrão (100% compram: get_sku -> create_order -> get_order -> vouchers)' },
      { value: 'flash_sale_hotspot', label: '⚡ 5. Venda Relâmpago / Contenção (100% VUs no mesmo SKU: testa lock wait e estoque)' },
      { value: 'multi_currency', label: '🌐 6. Multi-Parceiros Simultâneos (Distribuição concorrente entre moedas/parceiros)' },
    ],
    profile: [
      { value: 'smoke', label: 'smoke (5 checkouts/min por 3 min, ~15 pedidos)' },
      { value: 'pilot', label: 'pilot (warmup + 1x + 2x, 37 min, ~1,9 mil pedidos)' },
      { value: 'full', label: 'full (1h57min, warmup a soak + spike, ~8,7 mil pedidos)' },
      { value: 'black_friday', label: 'black_friday (40 min, pico 600/min [~3.300 req/min], 170 VUs / 340 máx)' },
    ],
    default_profile: [
      { value: 'smoke', label: 'smoke' },
      { value: 'pilot', label: 'pilot' },
      { value: 'full', label: 'full' },
      { value: 'black_friday', label: 'black_friday' },
    ],
    execution_mode: [
      { value: 'live_execute', label: 'live_execute (Padrão: Executa automaticamente todos os pedidos via HTTP)' },
      { value: 'simulate_only', label: 'simulate_only (Apenas simulação teórica de capacidade/VUs)' },
    ],
    environment: [
      { value: 'stg', label: 'stg (Staging - seg a sex 07:00 às 20:00 BRT)' },
      { value: 'prd', label: 'prd (Produção - janela sábado 01:30 BRT)' },
    ],
    stock_control_type: [
      { value: 'not_controlled', label: 'not_controlled (Estoque fixo 9999, nunca esgota)' },
      { value: 'quantity', label: 'quantity (Consome estoque - exige >= 1,2x do previsto)' },
    ],
  };

  // Filter & Render Tool List
  function filterAndRenderTools() {
    state.filteredTools = state.tools.filter(tool => {
      const matchesSkill = state.activeSkillFilter === 'all' || tool.skill === state.activeSkillFilter;
      const matchesSearch = !state.searchQuery ||
        tool.name.toLowerCase().includes(state.searchQuery) ||
        (tool.description && tool.description.toLowerCase().includes(state.searchQuery)) ||
        tool.skill.toLowerCase().includes(state.searchQuery);
      return matchesSkill && matchesSearch;
    });

    if (state.filteredTools.length === 0) {
      elements.toolsListContainer.innerHTML = `
        <div class="loading-placeholder">Nenhuma ferramenta encontrada com os filtros atuais.</div>
      `;
      return;
    }

    let html = '';
    state.filteredTools.forEach(tool => {
      const isActive = state.activeTool && state.activeTool.name === tool.name;
      const shortBadge = SKILL_SHORT_BADGES[tool.skill] || tool.skill.toUpperCase();
      const cardDesc = tool.short_description || cleanDocstring(tool.description);
      html += `
        <div class="tool-card-item ${isActive ? 'active' : ''}" data-tool-name="${tool.name}" title="${tool.name} [${shortBadge}]">
          <div class="tool-card-header-row">
            <span class="tool-item-name">${tool.name}</span>
            <span class="tool-skill-tag" style="background:${tool.skill_color}1f; color:${tool.skill_color}; border: 1px solid ${tool.skill_color}44;">
              <span class="skill-mini-icon">${tool.skill_icon || '⚡'}</span>
              <span class="skill-name-text">${shortBadge}</span>
            </span>
          </div>
          <p class="tool-item-desc">${escapeHtml(cardDesc)}</p>
        </div>
      `;
    });

    elements.toolsListContainer.innerHTML = html;

    // Card click events
    elements.toolsListContainer.querySelectorAll('.tool-card-item').forEach(card => {
      card.addEventListener('click', () => {
        const toolName = card.getAttribute('data-tool-name');
        const tool = state.tools.find(t => t.name === toolName);
        if (tool) selectTool(tool, true);
      });
    });
  }

  function cleanDocstring(text) {
    if (!text) return '';
    return text.split('\n\n')[0].replace(/\n/g, ' ').trim();
  }

  // Sidebar Collapse Controller
  function setSidebarCollapsed(collapsed) {
    state.sidebarCollapsed = collapsed;
    if (elements.toolsSidebar) {
      elements.toolsSidebar.classList.toggle('collapsed', collapsed);
    }
    if (elements.sidebarToggleArrow) {
      elements.sidebarToggleArrow.textContent = collapsed ? '▶' : '◀';
    }
    if (elements.btnSidebarToggle) {
      elements.btnSidebarToggle.title = collapsed ? 'Expandir Menu Lateral (Alt+M)' : 'Recolher Menu Lateral (Alt+M)';
    }
  }

  // Select Active Tool
  function selectTool(tool, autoCollapse = true) {
    state.activeTool = tool;

    // Update active styles on list
    elements.toolsListContainer.querySelectorAll('.tool-card-item').forEach(c => {
      c.classList.toggle('active', c.getAttribute('data-tool-name') === tool.name);
    });

    const shortBadge = SKILL_SHORT_BADGES[tool.skill] || tool.skill.toUpperCase();

    // Update Header
    elements.activeToolName.textContent = tool.name;
    elements.activeToolSkillBadge.textContent = `${tool.skill_icon || '🛡️'} ${shortBadge}`;
    elements.activeToolSkillBadge.style.borderColor = `${tool.skill_color}66`;
    elements.activeToolSkillBadge.style.color = tool.skill_color;
    elements.activeToolDescription.textContent = tool.description || 'Sem descrição detalhada.';

    // Automatically collapse sidebar on selection to maximize workbench workspace
    if (autoCollapse) {
      setSidebarCollapsed(true);
    }

    // Toggle Analyst Kit Download button for stress tools
    if (elements.btnExportStressKit) {
      const isStress = tool.name === 'run_checkout_stress_test' || tool.name === 'generate_k6_checkout_kit' || tool.name === 'preflight_checkout_readiness';
      elements.btnExportStressKit.style.display = isStress ? 'inline-flex' : 'none';
    }

    // Render Dynamic Form
    renderDynamicForm(tool);
  }

  // Dynamic Parameter Form Generator
  function renderDynamicForm(tool) {
    const schema = tool.input_schema || {};
    const properties = schema.properties || {};
    const requiredFields = schema.required || [];
    const paramDescs = tool.param_descriptions || {};

    const propKeys = Object.keys(properties);

    if (propKeys.length === 0) {
      elements.formFieldsGrid.innerHTML = `
        <div class="empty-params-note" style="color: var(--text-muted); font-size: 13px; padding: 12px 0;">
          ⚡ Esta ferramenta não requer nenhum parâmetro obrigatório. Pode ser executada diretamente.
        </div>
      `;
      return;
    }

    let fieldsHtml = '';

    propKeys.forEach(propName => {
      const propDef = properties[propName] || {};
      const isRequired = requiredFields.includes(propName);
      const title = propDef.title || propName;
      const typeStr = getParamTypeString(propDef);
      const description = paramDescs[propName] || propDef.description || '';
      const defaultValue = propDef.default !== undefined ? propDef.default : '';
      const placeholderText = description || title;

      fieldsHtml += `
        <div class="form-group" data-param-name="${propName}">
          <div class="form-label-row">
            <label for="param-${propName}" class="form-label">
              ${propName} ${isRequired ? '<span class="required-star">*</span>' : ''}
            </label>
            <span class="param-type-badge">${typeStr}</span>
          </div>
      `;

      // Determine appropriate input widget
      if (typeStr.includes('bool') || propDef.type === 'boolean') {
        const isChecked = defaultValue === true;
        fieldsHtml += `
          <div class="switch-wrapper">
            <label class="toggle-switch">
              <input type="checkbox" id="param-${propName}" name="${propName}" ${isChecked ? 'checked' : ''}>
              <span class="slider-switch"></span>
            </label>
            <span class="switch-label">${description || propName}</span>
          </div>
        `;
      } else if (PARAM_SELECT_OPTIONS[propName]) {
        const opts = PARAM_SELECT_OPTIONS[propName];
        fieldsHtml += `<select id="param-${propName}" name="${propName}" class="form-select">`;
        opts.forEach(o => {
          const selected = String(defaultValue) === o.value ? 'selected' : '';
          fieldsHtml += `<option value="${escapeHtml(o.value)}" ${selected}>${escapeHtml(o.label)}</option>`;
        });
        fieldsHtml += `</select>`;
      } else if (
        propName.includes('content') ||
        propName.includes('dockerfile') ||
        propName.includes('policy') ||
        propName.includes('description') ||
        propName.includes('summary') ||
        propName.includes('template')
      ) {
        fieldsHtml += `
          <textarea id="param-${propName}" name="${propName}" class="form-textarea" rows="3" placeholder="${escapeHtml(placeholderText)}">${defaultValue ? escapeHtml(String(defaultValue)) : ''}</textarea>
        `;
      } else if (propDef.type === 'integer' || propDef.type === 'number') {
        fieldsHtml += `
          <input type="number" id="param-${propName}" name="${propName}" class="form-input" value="${defaultValue}" placeholder="${escapeHtml(placeholderText)}">
        `;
      } else {
        // Standard text input
        fieldsHtml += `
          <input type="text" id="param-${propName}" name="${propName}" class="form-input" value="${defaultValue ? escapeHtml(String(defaultValue)) : ''}" placeholder="${escapeHtml(placeholderText)}">
        `;
      }

      if (description && !typeStr.includes('bool')) {
        fieldsHtml += `<span class="param-help-text">${escapeHtml(description)}</span>`;
      }

      fieldsHtml += `</div>`;
    });

    elements.formFieldsGrid.innerHTML = fieldsHtml;

    // Render Scenario Presets if available for this tool
    const presets = tool.scenario_presets || [];
    if (presets.length > 0 && elements.toolPresetsBanner && elements.presetChipsContainer) {
      elements.toolPresetsBanner.style.display = 'block';
      let chipsHtml = '';
      let selectHtml = '<option value="">⚡ Escolher Cenário para Preencher...</option>';

      presets.forEach(preset => {
        const isBf = preset.id === 'black_friday_funnel';
        const chipBorder = isBf ? '#f97316' : 'rgba(255,255,255,0.18)';
        const chipBg = isBf ? 'rgba(249, 115, 22, 0.22)' : 'rgba(255,255,255,0.06)';
        const chipColor = isBf ? '#ffedd5' : '#e2e8f0';

        chipsHtml += `
          <button type="button" class="preset-chip-btn" data-preset-id="${preset.id}" style="font-size: 11px; font-weight: 600; padding: 5px 11px; border-radius: 6px; border: 1px solid ${chipBorder}; background: ${chipBg}; color: ${chipColor}; cursor: pointer; display: inline-flex; align-items: center; gap: 5px; transition: all 0.2s ease;">
            <span>${escapeHtml(preset.short_label || preset.label)}</span>
            ${preset.badge ? `<span style="font-size: 9px; padding: 1px 5px; border-radius: 3px; background: ${isBf ? '#ea580c' : '#475569'}; color: #fff; font-weight: 700;">${escapeHtml(preset.badge)}</span>` : ''}
          </button>
        `;

        selectHtml += `<option value="${preset.id}">${escapeHtml(preset.label)}</option>`;
      });

      elements.presetChipsContainer.innerHTML = chipsHtml;

      if (elements.presetExampleSelect) {
        elements.presetExampleSelect.innerHTML = selectHtml;
        elements.presetExampleSelect.style.display = 'inline-block';
      }

      // Attach click events to preset chips
      elements.presetChipsContainer.querySelectorAll('.preset-chip-btn').forEach(btn => {
        btn.addEventListener('click', () => {
          const pid = btn.getAttribute('data-preset-id');
          const p = presets.find(x => x.id === pid);
          if (p) {
            applyPayloadToForm(p.payload, p.short_label || p.label);
            if (elements.presetExampleSelect) {
              elements.presetExampleSelect.value = pid;
            }
          }
        });
      });
    } else {
      if (elements.toolPresetsBanner) elements.toolPresetsBanner.style.display = 'none';
      if (elements.presetExampleSelect) elements.presetExampleSelect.style.display = 'none';
    }
  }

  function getParamTypeString(def) {
    if (def.type) return def.type;
    if (def.anyOf) {
      const types = def.anyOf.map(t => t.type).filter(Boolean);
      return types.join(' | ') || 'any';
    }
    return 'string';
  }

  function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  // Apply a payload to the form
  function applyPayloadToForm(payload, label) {
    if (!payload || typeof payload !== 'object') return;
    Object.keys(payload).forEach(key => {
      const input = document.getElementById(`param-${key}`);
      if (!input) return;
      if (input.type === 'checkbox') {
        input.checked = Boolean(payload[key]);
      } else {
        input.value = typeof payload[key] === 'object' ? JSON.stringify(payload[key], null, 2) : payload[key];
      }
    });
    showToast(label ? `Cenário "${label}" preenchido!` : 'Exemplo preenchido!', 'success');
  }

  // Pre-fill Example Data
  function prefillExampleData() {
    if (!state.activeTool) return;
    const presets = state.activeTool.scenario_presets || [];
    if (presets.length > 0) {
      // Pick first preset (Black Friday Funnel by default)
      const p = presets[0];
      applyPayloadToForm(p.payload, p.short_label || p.label);
      if (elements.presetExampleSelect) {
        elements.presetExampleSelect.value = p.id;
      }
    } else {
      const example = state.activeTool.example_payload || {};
      applyPayloadToForm(example, state.activeTool.name);
    }
  }

  // Clear Form Fields
  function clearFormFields() {
    if (!state.activeTool) return;
    elements.dynamicToolForm.reset();
    showToast('Campos limpos.', 'info');
  }

  // Execute Active Tool
  async function executeActiveTool() {
    if (!state.activeTool) {
      showToast('Nenhuma ferramenta selecionada.', 'error');
      return;
    }

    const tool = state.activeTool;
    const schema = tool.input_schema || {};
    const properties = schema.properties || {};
    const args = {};

    // Collect values from form
    Object.keys(properties).forEach(propName => {
      const input = document.getElementById(`param-${propName}`);
      if (!input) return;

      const propDef = properties[propName] || {};
      const typeStr = getParamTypeString(propDef);

      if (input.type === 'checkbox') {
        args[propName] = input.checked;
      } else {
        const val = input.value.trim();
        if (val !== '') {
          if (typeStr === 'integer') {
            args[propName] = parseInt(val, 10);
          } else if (typeStr === 'number') {
            args[propName] = parseFloat(val);
          } else if (typeStr.includes('array') && val.includes(',')) {
            args[propName] = val.split(',').map(s => s.trim()).filter(Boolean);
          } else {
            args[propName] = val;
          }
        }
      }
    });

    // Update UI to running state
    activeAbortController = new AbortController();
    setRunningState(true);

    if (tool.name === 'run_checkout_stress_test') {
      startStressStatusPolling();
    }

    try {
      const res = await fetch(`/api/tools/${encodeURIComponent(tool.name)}/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ arguments: args }),
        signal: activeAbortController.signal,
      });

      const data = await res.json();
      state.lastExecutionResult = data;

      // Update timer & status pill
      elements.resultDurationBadge.style.display = 'inline-flex';
      elements.resultDurationMs.textContent = data.duration_ms || '0';

      const wasAborted = Boolean(
        data && data.data && (
          data.data.aborted_by_operator ||
          (data.data.summary && data.data.summary.aborted_by_operator)
        )
      );

      if (wasAborted) {
        setResultPill('Interrompido (STOP)', 'status-running');
        showToast('Teste interrompido pelo operador. Relatório consolidado gerado!', 'info');
      } else if (data.success && !data.is_error) {
        setResultPill('Sucesso', 'status-success');
        showToast(`Executado em ${data.duration_ms}ms`, 'success');
      } else {
        setResultPill('Erro / Falha', 'status-error');
        showToast(`Erro na execução da ferramenta`, 'error');
      }

      // Render Outputs across tabs
      renderExecutionOutput(tool, data);
    } catch (err) {
      console.warn('Execution fetch error/abort:', err);
      const rendered = await tryFetchAndRenderLastReport();
      if (rendered) {
        setResultPill('Interrompido (STOP)', 'status-running');
        showToast('Relatório consolidado carregado!', 'success');
      } else {
        if (err.name === 'AbortError') {
          setResultPill('Interrompido', 'status-error');
          showToast('Conexão finalizada pelo operador (STOP)', 'info');
          renderAbortedOutput();
        } else {
          setResultPill('Falha de Rede', 'status-error');
          showToast(`Erro: ${err.message}`, 'error');
          renderErrorOutput(err);
        }
      }
    } finally {
      stopStressStatusPolling();
      activeAbortController = null;
      setRunningState(false);
    }
  }

  let activeAbortController = null;
  let stressPollingInterval = null;

  async function tryFetchAndRenderLastReport() {
    try {
      const repRes = await fetch('/api/tools/stress/report');
      if (!repRes.ok) return false;
      const rep = await repRes.json();
      if (rep && (rep.live_execution_report || rep.summary || rep.black_friday_funnel)) {
        const wrapped = {
          tool: state.activeTool ? state.activeTool.name : 'run_checkout_stress_test',
          success: true,
          is_error: false,
          duration_ms: (rep.live_execution_report && rep.live_execution_report.total_wall_duration_ms) || (rep.total_wall_duration_ms) || 0,
          data: rep,
        };
        state.lastExecutionResult = wrapped;
        if (elements.resultDurationBadge) elements.resultDurationBadge.style.display = 'inline-flex';
        if (elements.resultDurationMs) elements.resultDurationMs.textContent = wrapped.duration_ms || '0';
        setResultPill('Interrompido (STOP)', 'status-running');
        const targetTool = state.activeTool || state.tools.find(t => t.name === 'run_checkout_stress_test') || { name: 'run_checkout_stress_test', skill: 'stress_test' };
        renderExecutionOutput(targetTool, wrapped);
        return true;
      }
    } catch (e) {
      console.error('Error fetching last report:', e);
    }
    return false;
  }

  function startStressStatusPolling() {
    stopStressStatusPolling();
    const hudContainer = document.getElementById('live-stress-hud-container');
    if (hudContainer) {
      hudContainer.style.display = 'block';
      hudContainer.innerHTML = `
        <div class="finding-issue-card severity-low" style="border-left: 4px solid #f97316; margin-bottom: 12px; background: rgba(249, 115, 22, 0.06); padding: 12px 14px;">
          <div class="finding-title-row">
            <span class="finding-title" style="color: #f97316; display: flex; align-items: center; gap: 8px;">
              <span style="display:inline-block; width:10px; height:10px; border-radius:50%; background:#f97316; box-shadow: 0 0 10px #f97316;"></span>
              TESTE DE ESTRESSE PERSISTENTE EM ANDAMENTO
            </span>
            <span class="severity-badge badge-low" id="hud-status-rate" style="font-family: var(--font-mono); font-size: 11px;">Iniciando...</span>
          </div>
          <div style="margin: 10px 0 8px 0; background: rgba(255,255,255,0.08); border-radius: 4px; height: 10px; overflow: hidden; border: 1px solid rgba(255,255,255,0.06);">
            <div id="hud-progress-fill" style="width: 1%; height: 100%; background: linear-gradient(90deg, #ea580c, #f97316, #fb923c); transition: width 0.5s ease;"></div>
          </div>
          <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 8px; font-size: 11.5px; margin-top: 8px;" id="hud-metrics-grid">
            <div>⏱️ Tempo: <strong id="hud-val-time" style="color: #38bdf8;">0s</strong></div>
            <div>⚡ Ritmo: <strong id="hud-val-rate">0/min</strong></div>
            <div>📦 Sessões: <strong id="hud-val-sessions" style="color: #f8fafc;">0</strong></div>
            <div>🛒 Pedidos 2xx: <strong id="hud-val-orders" style="color: #4ade80;">0</strong></div>
            <div>🔍 Catálogo 200: <strong id="hud-val-sku">0</strong></div>
            <div>📋 Consultas 200: <strong id="hud-val-consult" style="color: #38bdf8;">0</strong></div>
            <div>⚠️ Erros 422: <strong id="hud-val-errors">0</strong></div>
            <div>🔄 Proxies: <strong id="hud-val-proxy" style="color: #38bdf8;">--</strong></div>
          </div>
        </div>
      `;
    }

    stressPollingInterval = setInterval(async () => {
      try {
        const r = await fetch('/api/tools/stress/status');
        if (!r.ok) return;
        const s = await r.json();
        if (!s) return;

        const elRate = document.getElementById('hud-status-rate');
        const elFill = document.getElementById('hud-progress-fill');
        const elTime = document.getElementById('hud-val-time');
        const elNomRate = document.getElementById('hud-val-rate');
        const elSessions = document.getElementById('hud-val-sessions');
        const elOrders = document.getElementById('hud-val-orders');
        const elSku = document.getElementById('hud-val-sku');
        const elConsult = document.getElementById('hud-val-consult');
        const elErrors = document.getElementById('hud-val-errors');

        if (elRate) elRate.textContent = `${s.sessions_per_minute || 0} sessões/min`;
        if (elFill) elFill.style.width = `${Math.min(100, Math.max(1, s.progress_pct || 1))}%`;

        const elMin = Math.floor((s.elapsed_seconds || 0) / 60);
        const elSec = Math.floor((s.elapsed_seconds || 0) % 60);
        const totMin = Math.floor((s.total_duration_minutes || 0));
        if (elTime) elTime.textContent = `${elMin}:${elSec < 10 ? '0' : ''}${elSec} / ${totMin}m (${s.progress_pct || 0}%)`;
        if (elNomRate) elNomRate.textContent = `${s.sessions_per_minute || 0}/min`;
        if (elSessions) elSessions.textContent = `${s.sessions_dispatched || 0} / ${s.total_sessions_target || 0}`;

        const isSafeScenario = (s.scenario_mode === 'production_read_only' || s.scenario_mode === 'catalog_browsing_only');
        if (elOrders) {
          elOrders.textContent = isSafeScenario ? '0 (Seguro)' : String(s.orders_created || 0);
        }
        if (elSku) elSku.textContent = `${s.get_sku_success || 0}/${s.get_sku_total || 0}`;
        if (elConsult) elConsult.textContent = `${s.get_order_success || 0}/${s.get_order_total || 0}`;
        if (elErrors) elErrors.textContent = `422: ${s.errors_422 || 0} | 5xx: ${s.errors_5xx || 0}`;

        const elProxy = document.getElementById('hud-val-proxy');
        if (elProxy) {
          if (s.proxy_pool_enabled) {
            elProxy.textContent = `ON (${s.proxy_pool_count || 0} nós)`;
            elProxy.style.color = '#38bdf8';
          } else {
            elProxy.textContent = 'OFF (IP único)';
            elProxy.style.color = '#94a3b8';
          }
        }
      } catch (e) {}
    }, 1000);
  }

  function stopStressStatusPolling() {
    if (stressPollingInterval) {
      clearInterval(stressPollingInterval);
      stressPollingInterval = null;
    }
    const hudContainer = document.getElementById('live-stress-hud-container');
    if (hudContainer) {
      hudContainer.style.display = 'none';
      hudContainer.innerHTML = '';
    }
  }

  async function emergencyStopExecution() {
    if (!confirm('Deseja interromper o teste de estresse? O relatório consolidado de todas as sessões disparadas até este momento será gerado na tela.')) {
      return;
    }

    if (elements.btnStopExecution) {
      elements.btnStopExecution.disabled = true;
      if (elements.btnStopText) elements.btnStopText.textContent = 'Parando e gerando relatório...';
    }

    try {
      await fetch('/api/tools/abort', { method: 'POST' });
    } catch (e) {}

    showToast('⛔ Parando teste e consolidando relatório...', 'info');

    // DO NOT abort the active fetch! Let the backend reply with the full report!
    // As a safety net, if the main fetch hasn't completed in 2.5 seconds, fetch the report endpoint directly:
    setTimeout(async () => {
      if (state.lastExecutionResult && state.lastExecutionResult.data && !state.lastExecutionResult.is_error) {
        return; // already rendered
      }
      const rendered = await tryFetchAndRenderLastReport();
      if (rendered) {
        stopStressStatusPolling();
        setRunningState(false);
      }
    }, 2500);
  }

  function renderAbortedOutput() {
    elements.outputEmptyState.style.display = 'none';
    elements.visualResultsFeed.style.display = 'block';
    elements.visualResultsFeed.innerHTML = `
      <div class="visual-summary-banner" style="border-color: #ef4444; background: rgba(239, 68, 68, 0.08);">
        <div>
          <div class="summary-headline" style="color: #ef4444;">⛔ TESTE DE ESTRESSE INTERROMPIDO (EMERGENCY STOP)</div>
          <div class="summary-detail">A execução foi paralisada imediatamente pelo operador através do botão STOP.</div>
          <div style="font-size: 11px; color: var(--text-muted); margin-top: 6px;">
            O sinal de parada de emergência foi enviado ao backend. Todas as threads ativas de envio de requisições foram canceladas para proteger a saúde e estabilidade do ambiente.
          </div>
        </div>
        <div class="summary-count-badge" style="color: #ef4444; border-color: #ef4444;">PARADO</div>
      </div>
      <div class="finding-issue-card severity-critical" style="margin-top: 14px;">
        <div class="finding-title-row">
          <span class="finding-title">🛑 Procedimento de Emergência Acionado</span>
          <span class="severity-badge badge-critical">ABORTADO</span>
        </div>
        <p class="finding-detail-text">
          Nenhuma requisição adicional está sendo disparada contra o alvo. Caso o teste tenha sido disparado via k6 externo no cluster Kubernetes, execute o comando abaixo no terminal para suspender o pod imediatamente:
        </p>
        <div class="finding-code-snip" style="margin-top: 8px;">
          kubectl --context &lt;ctx&gt; -n load-test patch job k6-checkout -p '{"spec":{"suspend":true}}'
        </div>
      </div>
    `;
    elements.jsonViewerContent.textContent = JSON.stringify({
      status: "aborted_by_operator",
      message: "Execução interrompida manualmente pelo botão STOP.",
      timestamp: new Date().toISOString()
    }, null, 2);
    elements.rawViewerContent.textContent = "[ABORT] Teste interrompido pelo operador via Emergency STOP.";
  }

  function setRunningState(isRunning) {
    elements.btnExecuteTool.disabled = isRunning;
    if (elements.btnStopExecution) {
      elements.btnStopExecution.style.display = isRunning ? 'inline-flex' : 'none';
      elements.btnStopExecution.disabled = false;
      if (elements.btnStopText) elements.btnStopText.textContent = 'PARAR TESTE (STOP)';
    }
    if (isRunning) {
      elements.btnExecText.textContent = 'Executando...';
      elements.btnExecIcon.textContent = '⏳';
      setResultPill('Processando...', 'status-running');
      elements.outputEmptyState.style.display = 'none';
      elements.visualResultsFeed.style.display = 'block';
      elements.visualResultsFeed.innerHTML = `
        <div class="loading-placeholder">
          <div class="empty-icon-radar" style="margin: 0 auto 12px auto;">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
              <circle cx="12" cy="12" r="9"/>
            </svg>
          </div>
          Disparando requisições e monitorando indicadores em tempo real...<br>
          <span style="font-size: 11px; color: #ef4444; margin-top: 6px; display: inline-block;">(Você pode clicar no botão vermelho <strong>PARAR TESTE (STOP)</strong> ao lado a qualquer momento para abortar)</span>
        </div>
      `;
    } else {
      elements.btnExecText.textContent = 'Executar Ferramenta';
      elements.btnExecIcon.textContent = '🚀';
    }
  }

  function setResultPill(text, className) {
    elements.resultStatusPill.className = `output-status-pill ${className}`;
    elements.resultStatusText.textContent = text;
  }

  // Render Execution Output in Visual, JSON, and Raw views
  function renderExecutionOutput(tool, payload) {
    const data = payload.data;
    const rawText = payload.raw_text || JSON.stringify(data, null, 2);

    // 1. JSON Viewer
    elements.jsonViewerContent.textContent = JSON.stringify(data, null, 2);

    // 2. Raw Text Viewer
    elements.rawViewerContent.textContent = rawText;

    // 3. Smart Visual View
    elements.outputEmptyState.style.display = 'none';
    elements.visualResultsFeed.style.display = 'block';

    if (tool.name === 'run_checkout_stress_test') {
      renderCheckoutStressVisual(data);
    } else if (tool.name === 'generate_k6_checkout_kit') {
      renderK6KitVisual(data);
    } else if (tool.name === 'preflight_checkout_readiness') {
      renderPreflightReadinessVisual(data);
    } else if (tool.name === 'search_username_maigret') {
      renderMaigretVisual(data);
    } else if (tool.name === 'get_maigret_stats') {
      renderMaigretStatsVisual(data);
    } else if (tool.name === 'inspect_http_headers') {
      renderHttpHeadersVisual(data);
    } else if (tool.name === 'inspect_tls_certificate') {
      renderTlsVisual(data);
    } else if (tool.name === 'lookup_dns_records') {
      renderDnsVisual(data);
    } else if (tool.name === 'map_mitre_attack') {
      renderMitreVisual(data);
    } else if (tool.name === 'audit_dockerfile') {
      renderDockerfileVisual(data);
    } else if (tool.name === 'audit_iam_policy') {
      renderIamPolicyVisual(data);
    } else if (tool.name === 'triage_security_incident') {
      renderIncidentTriageVisual(data);
    } else if (tool.name.startsWith('scan_secrets') || tool.name.startsWith('run_sast') || tool.name.startsWith('audit_owasp')) {
      renderSastVisual(data, tool.name);
    } else {
      renderGenericVisual(data, tool);
    }
  }

  function renderErrorOutput(err) {
    elements.outputEmptyState.style.display = 'none';
    elements.visualResultsFeed.style.display = 'block';
    elements.visualResultsFeed.innerHTML = `
      <div class="finding-issue-card severity-critical">
        <div class="finding-title-row">
          <span class="finding-title">Erro durante execução da ferramenta</span>
          <span class="severity-badge badge-critical">Exceção</span>
        </div>
        <p class="finding-detail-text">${escapeHtml(err.message)}</p>
      </div>
    `;
    elements.jsonViewerContent.textContent = JSON.stringify({ error: err.message }, null, 2);
    elements.rawViewerContent.textContent = err.stack || err.message;
  }

  // --- SPECIALIZED VISUAL RENDERERS ---

  // 0A. Checkout Stress Test (k6 / PicPay-Style) Visual View
  function renderCheckoutStressVisual(data) {
    if (!data || typeof data !== 'object') {
      renderGenericVisual(data);
      return;
    }

    if (data.error) {
      const isSafety = Boolean(data.safety_lock_triggered);
      elements.visualResultsFeed.innerHTML = `
        <div class="finding-issue-card ${isSafety ? 'severity-critical' : 'severity-high'}" style="${isSafety ? 'border-left: 4px solid #ef4444;' : ''}">
          <div class="finding-title-row">
            <span class="finding-title">${isSafety ? '🛡️ Trava de Segurança Ativada (Produção Protegida)' : '🛑 Bloqueio / Erro de Validação'}</span>
            <span class="severity-badge badge-critical">${isSafety ? 'PRODUÇÃO PROTEGIDA' : 'BLOQUEADO'}</span>
          </div>
          <p class="finding-detail-text">${escapeHtml(data.error)}</p>
          ${isSafety ? `
            <div style="margin-top: 10px; padding: 8px 12px; background: rgba(239, 68, 68, 0.1); border-radius: 6px; font-size: 11px; color: #fca5a5;">
              💡 <strong>Regra de Produção:</strong> Em ambiente de produção não é permitido disparar <code>POST /orders</code>. Para testar em produção sem riscos, use o cenário <code>catalog_browsing_only</code> (100% navegação de catálogo). Para testes com criação de pedidos, aponte para o ambiente de staging (<code>https://stg.easylive.com.br</code>).
            </div>
          ` : ''}
        </div>
      `;
      return;
    }

    const cap = data.capacity_and_vus || {};
    const target = data.target || {};
    const live = data.live_execution_report;
    const lsum = (live && live.summary) || {};
    const stages = data.stages_timeline || [];
    const steps = data.checkout_steps || [];
    const contract = data.contract_validation || {};
    const orderIdCheck = contract.order_id_check || {};
    const thresholds = (data.thresholds_verdict && data.thresholds_verdict.thresholds) || [];
    const cmds = data.commands || {};
    const sql = data.cleanup_sql || {};
    const probe = data.live_probe_results;

    const funnel = data.black_friday_funnel || (live && live.black_friday_funnel);
    const hotspot = data.flash_sale_hotspot || (live && live.flash_sale_hotspot);
    const multiCur = data.multi_currency_breakdown || (live && live.multi_currency_breakdown);
    const scenarioMode = data.scenario_mode || (target && target.scenario_mode) || 'standard_checkout';
    const isBrowseOnly = scenarioMode === 'catalog_browsing_only' || scenarioMode === 'browse_only';
    const isProdReadOnly = scenarioMode === 'production_read_only' || scenarioMode === 'production_consultation' || scenarioMode === 'production_safe';
    const isSafeProd = isBrowseOnly || isProdReadOnly;

    const badgeText = isSafeProd
      ? (isProdReadOnly
          ? `${(live && lsum.get_sku_200_ok) || `${cap.checkouts_executed_now || 0} Consultas`} (0 Criações)`
          : `${(live && lsum.get_sku_200_ok) || `${cap.checkouts_executed_now || 0} Consultas`} (0 Pedidos Criados)`)
      : (live
        ? `${lsum.orders_created_2xx || 0}/${lsum.checkouts_executed || 0} Pedidos Criados`
        : `~${cap.estimated_orders || 0} Pedidos`);

    const bannerBorder = isSafeProd ? '#10b981' : '#f97316';
    const badgeColor = isSafeProd ? '#10b981' : '#f97316';

    let html = `
      <div class="visual-summary-banner" style="border-color: ${bannerBorder};">
        <div>
          <div class="summary-headline">
            ${isSafeProd ? '🛡️' : '🔥'} Stress Test Checkout [${escapeHtml((data.profile || '').toUpperCase())}] — RUN_ID: ${escapeHtml(data.run_id || '')} ${scenarioMode !== 'standard_checkout' ? `[${escapeHtml(scenarioMode)}]` : ''}
          </div>
          <div class="summary-detail">${escapeHtml(data.scenario_description || data.profile_summary || '')}</div>
          <div style="font-size: 11px; color: var(--text-muted); margin-top: 4px; font-family: var(--font-mono);">
            Alvo: <strong>${escapeHtml(target.base_url || '')}/${escapeHtml(target.currency_prefix || 'teste_api')}</strong> | SKUs: <strong>${escapeHtml((target.sku_ids || []).join(', '))}</strong> | Sessões: <strong>${live ? lsum.checkouts_executed : (cap.checkouts_executed_now || cap.estimated_orders)}</strong>
          </div>
        </div>
        <div class="summary-count-badge" style="color: ${badgeColor};">${escapeHtml(badgeText)}</div>
      </div>
      <div style="display: flex; gap: 8px; margin: 10px 0 6px 0; align-items: center; justify-content: flex-end; flex-wrap: wrap;">
        <a href="/api/reports/download-docx" download="Relatorio_Teste_Carga_Black_Friday_EasyLive.docx" style="display: inline-flex; align-items: center; gap: 6px; padding: 6px 12px; font-size: 11.5px; text-decoration: none; border-radius: 4px; background: rgba(37, 99, 235, 0.15); border: 1px solid #2563eb; color: #60a5fa; font-weight: 600;">
          📄 Baixar Relatório Word (.docx)
        </a>
        <button type="button" onclick="window.appendCurrentTestToDocx()" style="display: inline-flex; align-items: center; gap: 6px; padding: 6px 12px; font-size: 11.5px; border-radius: 4px; background: rgba(16, 185, 129, 0.15); border: 1px solid #10b981; color: #34d399; font-weight: 600; cursor: pointer;">
          ➕ Anexar este Teste como Nova Bateria no .docx
        </button>
      </div>
    `;

    // Live Execution Summary Banner & Alert if Auth Missing
    if (live) {
      const r422 = lsum.create_422_by_reason || {};
      const authMissing = !live.credentials_configured && (lsum.http_auth_or_404_errors > 0 || (!isSafeProd && lsum.orders_created_2xx === 0));

      if (isProdReadOnly) {
        html += `
          <div class="finding-issue-card severity-low" style="margin-top: 10px; border-left: 4px solid #10b981;">
            <div class="finding-title-row">
              <span class="finding-title">🛡️ MODO PRODUÇÃO SEGURA: Catálogo + Consulta de Pedidos</span>
              <span class="severity-badge badge-low">ZERO PEDIDOS CRIADOS (SAFE READ-ONLY)</span>
            </div>
            <p class="finding-detail-text">
              Trava de segurança de produção ativa: foram executadas requisições a produtos <code>GET /products/sku/:id</code> e consultas de pedidos/vouchers <code>GET /orders/:id</code>. <strong>ESTRITAMENTE ZERO chamadas POST /orders disparadas</strong>, garantindo total isolamento contra reservas de estoque indevidas, geração de vouchers reais, disparos de webhooks de parceiros e locks de escrita no MySQL.
            </p>
          </div>
        `;
      } else if (isBrowseOnly) {
        html += `
          <div class="finding-issue-card severity-low" style="margin-top: 10px; border-left: 4px solid #10b981;">
            <div class="finding-title-row">
              <span class="finding-title">🛡️ MODO PRODUÇÃO SEGURA: Apenas Navegação de Catálogo Ativa</span>
              <span class="severity-badge badge-low">ZERO PEDIDOS CRIADOS</span>
            </div>
            <p class="finding-detail-text">
              Trava de segurança de produção ativa: foram executadas exclusivamente consultas de catálogo <code>GET /products/sku/:id</code> com rotação entre os SKUs informados. <strong>Zero chamadas POST /orders disparadas</strong>, garantindo total isolamento contra reservas de estoque, vouchers reais, pagamentos e locks de escrita no banco de dados.
            </p>
          </div>
        `;
      }

      if (authMissing) {
        html += `
          <div class="finding-issue-card severity-high" style="margin-top: 10px;">
            <div class="finding-title-row">
              <span class="finding-title">⚠️ Atenção às Credenciais Basic Auth / Allowlist da Moeda (${escapeHtml(target.currency_prefix || '')})</span>
              <span class="severity-badge badge-high">AUTH: ${escapeHtml(live.auth_source || 'none')}</span>
            </div>
            <p class="finding-detail-text">
              A ferramenta disparou automaticamente todas as requisições HTTP contra <code>${escapeHtml(target.base_url)}/${escapeHtml(target.currency_prefix)}</code>, mas nenhuma credencial Basic Auth foi informada nos campos <code>api_login</code> / <code>api_password</code> (ou o IP não está na allowlist da moeda). Preencha <code>api_login</code> e <code>api_password</code> para autenticar na API de parceiros.
            </p>
          </div>
        `;
      }

      const isAborted = Boolean(lsum.aborted_by_operator || live.aborted_by_operator);
      const wallMin = live.total_wall_duration_min || (live.total_wall_duration_ms ? (live.total_wall_duration_ms / 60000).toFixed(2) : '0');
      const rateNominal = live.sessions_per_minute_nominal || live.sessions_per_minute || target.checkouts_count || 0;
      const rateAchieved = live.sessions_per_minute_achieved || (live.total_wall_duration_ms > 0 ? (lsum.checkouts_executed / (live.total_wall_duration_ms / 60000)).toFixed(1) : rateNominal);

      if (isAborted) {
        html += `
          <div class="finding-issue-card severity-medium" style="margin-top: 10px; border-left: 4px solid #f59e0b; background: rgba(245, 158, 11, 0.08);">
            <div class="finding-title-row">
              <span class="finding-title" style="color: #f59e0b;">⛔ TESTE INTERROMPIDO PELO OPERADOR (EMERGENCY STOP)</span>
              <span class="severity-badge badge-medium">RELATÓRIO CONSOLIDADO (${wallMin} MIN)</span>
            </div>
            <p class="finding-detail-text">
              A execução contínua foi interrompida com segurança pelo operador através do botão STOP. Todas as requisições em trânsito foram finalizadas e os dados consolidados abaixo refletem <strong>100% das ${lsum.checkouts_executed || 0} sessões disparadas até a interrupção</strong> (ritmo real: <strong>${rateAchieved} sessões/min</strong>).
            </p>
          </div>
        `;
      }

      html += `
        <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 14px 0 8px 0;">⚡ Resultado do Teste de Estresse Persistente (${lsum.total_http_requests || 0} requisições HTTP em ${wallMin} min — Ritmo: ${rateNominal} sessões/min):</h4>
        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 10px;">
          <div class="finding-issue-card ${lsum.orders_created_2xx > 0 ? 'severity-low' : 'severity-high'}">
            <div class="finding-title">Pedidos Criados (POST /orders)</div>
            <div class="finding-detail-text">
              Criados (2xx): <strong>${lsum.orders_created_2xx || 0} / ${lsum.checkouts_executed || 0}</strong><br>
              Rejeitados: <strong>${lsum.rejected_orders || 0}</strong>
            </div>
          </div>
          <div class="finding-issue-card ${lsum.checkouts_completed_all_4_steps > 0 ? 'severity-low' : 'severity-medium'}">
            <div class="finding-title">Fluxo Completo (4 Passos OK)</div>
            <div class="finding-detail-text">
              Sucesso Total: <strong>${lsum.checkouts_completed_all_4_steps || 0} / ${lsum.checkouts_executed || 0} (${lsum.checkout_success_rate_pct || 0}%)</strong><br>
              VUs simultâneos usados: <strong>${live.workers_vus_used || 1}</strong>
            </div>
          </div>
          <div class="finding-issue-card severity-low">
            <div class="finding-title">Leituras HTTP 200 OK</div>
            <div class="finding-detail-text">
              get_sku: <strong>${escapeHtml(lsum.get_sku_200_ok || '0/0')}</strong><br>
              get_order: <strong>${escapeHtml(lsum.get_order_200_ok || '0/0')}</strong> | vouchers: <strong>${escapeHtml(lsum.get_vouchers_info_200_ok || '0/0')}</strong>
            </div>
          </div>
          <div class="finding-issue-card ${(lsum.http_5xx_errors > 0 || lsum.http_network_errors > 0) ? 'severity-critical' : 'severity-low'}">
            <div class="finding-title">Erros & Classificação</div>
            <div class="finding-detail-text">
              422 Negócio: <strong>${lsum.business_failed_422 || 0}</strong> (other: ${r422.other || 0}, stock: ${r422.out_of_stock || 0})<br>
              401/403/404: <strong>${lsum.http_auth_or_404_errors || 0}</strong> | 429: <strong>${lsum.http_429_rate_limited || 0}</strong> | 5xx: <strong>${lsum.http_5xx_errors || 0}</strong> | Rede(0): <strong>${lsum.http_network_errors || 0}</strong>
            </div>
          </div>
        </div>
      `;

      // 1. Black Friday Funnel Visual Card
      if (funnel && (scenarioMode === 'black_friday_funnel' || funnel.browsers_count > 0)) {
        html += `
          <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 14px 0 8px 0;">🛍️ Funil Black Friday (Navegantes do Catálogo vs Compradores de Checkout):</h4>
          <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px;">
            <div class="finding-issue-card severity-low">
              <div class="finding-title">Visitantes Totais</div>
              <div class="finding-detail-text">
                Total de Sessões/VUs: <strong>${funnel.total_visitors}</strong><br>
                Conversão Efetiva: <strong>${funnel.actual_conversion_rate_pct}%</strong> (alvo: ${funnel.target_conversion_rate_pct}%)
              </div>
            </div>
            <div class="finding-issue-card severity-low">
              <div class="finding-title">Navegantes (Catálogo Apenas)</div>
              <div class="finding-detail-text">
                Browsers: <strong>${funnel.browsers_count} (${((funnel.browsers_count / (funnel.total_visitors || 1)) * 100).toFixed(1)}%)</strong><br>
                Latência Catálogo (p95): <strong>${funnel.browse_catalog_p95_ms} ms</strong>
              </div>
            </div>
            <div class="finding-issue-card ${funnel.buyers_checkout_success_rate_pct >= 95 ? 'severity-low' : 'severity-high'}">
              <div class="finding-title">Compradores (Checkout Fechado)</div>
              <div class="finding-detail-text">
                Buyers: <strong>${funnel.buyers_count} (${((funnel.buyers_count / (funnel.total_visitors || 1)) * 100).toFixed(1)}%)</strong> | Sucesso: <strong>${funnel.buyers_checkout_success_rate_pct}%</strong><br>
                Latência POST /orders (p95): <strong>${funnel.checkout_create_p95_ms} ms</strong>
              </div>
            </div>
          </div>
        `;
      }

      // 2. Flash Sale Hotspot Visual Card
      if (hotspot && (scenarioMode === 'flash_sale_hotspot' || hotspot.total_attempts > 0)) {
        html += `
          <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 14px 0 8px 0;">⚡ Venda Relâmpago / Contenção de Estoque no Mesmo SKU (Hotspot SKU ${escapeHtml(String(hotspot.hotspot_target_sku))}):</h4>
          <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px;">
            <div class="finding-issue-card severity-low">
              <div class="finding-title">SKU Disputado & Volume</div>
              <div class="finding-detail-text">
                SKU Hotspot: <strong>${escapeHtml(String(hotspot.hotspot_target_sku))}</strong><br>
                Tentativas Simultâneas: <strong>${hotspot.total_attempts}</strong>
              </div>
            </div>
            <div class="finding-issue-card severity-low">
              <div class="finding-title">Pedidos Ganhos vs Esgotamento</div>
              <div class="finding-detail-text">
                Ganhos (2xx): <strong>${hotspot.orders_won_2xx}</strong><br>
                Esgotamento (422 out_of_stock): <strong>${hotspot.depletions_422_out_of_stock}</strong>
              </div>
            </div>
            <div class="finding-issue-card ${hotspot.contention_deadlocks_422_other === 0 ? 'severity-low' : 'severity-critical'}">
              <div class="finding-title">Contenção de Banco (Locks/Deadlocks)</div>
              <div class="finding-detail-text">
                Falhas 422 (other): <strong>${hotspot.contention_deadlocks_422_other}</strong><br>
                Status: <strong>${escapeHtml(hotspot.containment_verdict)}</strong>
              </div>
            </div>
          </div>
        `;
      }

      // 3. Multi-Currency Breakdown Table
      if (multiCur && Object.keys(multiCur).length > 1) {
        html += `
          <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 14px 0 8px 0;">🌐 Concorrência Simultânea de Múltiplos Parceiros / Moedas:</h4>
          <div style="overflow-x: auto; border: 1px solid rgba(255,255,255,0.08); border-radius: 8px;">
            <table style="width: 100%; border-collapse: collapse; font-size: 12px; text-align: left;">
              <thead>
                <tr style="background: rgba(168, 85, 247, 0.15); color: #c084fc; font-family: var(--font-mono);">
                  <th style="padding: 8px 10px;">Moeda / Parceiro</th>
                  <th style="padding: 8px 10px;">Credenciais / Auth</th>
                  <th style="padding: 8px 10px;">Total Requisições</th>
                  <th style="padding: 8px 10px;">Pedidos 2xx Criados</th>
                  <th style="padding: 8px 10px;">Checkouts 4 Passos OK</th>
                  <th style="padding: 8px 10px;">Latência Média</th>
                  <th style="padding: 8px 10px;">Latência p95</th>
                </tr>
              </thead>
              <tbody>
        `;
        Object.values(multiCur).forEach(mc => {
          const authOk = mc.auth_source && !mc.auth_source.includes('none') && !mc.auth_source.includes('não');
          html += `
            <tr style="border-top: 1px solid rgba(255,255,255,0.06);">
              <td style="padding: 7px 10px; font-weight: 700; font-family: var(--font-mono); color: #fff;">${escapeHtml(mc.currency)}</td>
              <td style="padding: 7px 10px; font-size: 11px; color: ${authOk ? '#a7f3d0' : '#fca5a5'}; font-family: var(--font-mono);">${escapeHtml(mc.auth_source || 'none')}</td>
              <td style="padding: 7px 10px;">${mc.requests_count}</td>
              <td style="padding: 7px 10px; color: #4ade80; font-weight: 700;">${mc.orders_created_2xx}</td>
              <td style="padding: 7px 10px;">${mc.checkouts_completed}</td>
              <td style="padding: 7px 10px; font-family: var(--font-mono);">${mc.avg_latency_ms} ms</td>
              <td style="padding: 7px 10px; font-family: var(--font-mono); color: #38bdf8;">${mc.p95_latency_ms} ms</td>
            </tr>
          `;
        });
        html += `
              </tbody>
            </table>
          </div>
        `;
      }
    }

    // Capacity & Little's Law KPI Cards
    html += `
      <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 10px; margin-top: 12px;">
        <div class="finding-issue-card severity-low">
          <div class="finding-title">VUs (Lei de Little: 17s/checkout)</div>
          <div class="finding-detail-text">
            preAllocatedVUs: <strong>${cap.pre_allocated_vus}</strong><br>
            maxVUs (2x folga): <strong>${cap.max_vus}</strong>
          </div>
        </div>
        <div class="finding-issue-card severity-low">
          <div class="finding-title">Pico de Chegada Aberta</div>
          <div class="finding-detail-text">
            <strong>${cap.peak_checkouts_per_min}</strong> checkouts/min<br>
            ~<strong>${cap.peak_requests_per_min}</strong> req/min (5,5 req/checkout)
          </div>
        </div>
        <div class="finding-issue-card severity-low">
          <div class="finding-title">Estoque Recomendado (1,2x)</div>
          <div class="finding-detail-text">
            Consumo: <strong>${cap.stock_requirement ? cap.stock_requirement.total_units_consumed : 0}</strong> un.<br>
            Mínimo 1,2x: <strong>${cap.stock_requirement ? cap.stock_requirement.min_recommended_stock_1_2x : 0}</strong> (ou 9999 not_controlled)
          </div>
        </div>
        <div class="finding-issue-card ${cap.fits_stg_kong_rate_limit ? 'severity-low' : 'severity-high'}">
          <div class="finding-title">Rate-Limit Kong (1000 req/min/IP)</div>
          <div class="finding-detail-text">
            ${cap.fits_stg_kong_rate_limit
              ? '✅ Cabe no kong-pub stg (c/ ~84 req/min NAT)'
              : '⚠️ Exige exceção no Kong e allowlist Cloudflare/Wazuh (5x/spike)'}
          </div>
        </div>
      </div>
    `;

    // 4-Step Concrete Iteration Flow Executed by the Tool
    html += `
      <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 16px 0 8px 0;">🔄 Fluxo da Iteração Executado Automaticamente pela Ferramenta (1 Checkout = 5 a 6 requisições):</h4>
      <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 8px;">
    `;
    steps.forEach((st, idx) => {
      const ls = st.live_stats;
      const concreteList = Array.isArray(st.concrete_routes) ? st.concrete_routes : [`${st.method} ${st.route}`];
      html += `
        <div class="finding-issue-card severity-low" style="margin: 0;">
          <div class="finding-title-row">
            <span class="finding-title">${idx + 1}. ${escapeHtml(st.step)}</span>
            <span class="severity-badge badge-low">p95 &lt; ${st.threshold_p95_ms}ms</span>
          </div>
          <div class="finding-code-snip" style="margin: 4px 0; font-size: 10.5px; word-break: break-all;">${concreteList.map(r => escapeHtml(r)).join('<br>')}</div>
          <p class="finding-detail-text" style="font-size: 11px;">
            ${escapeHtml(st.execution_explanation || st.calls_per_checkout)}<br>
            <strong>Critério:</strong> ${escapeHtml(st.success_criteria)}
            ${ls ? `<br><span style="color: #38bdf8; font-family: var(--font-mono);">▶ Executadas: ${ls.calls_executed} | OK: ${escapeHtml(String(ls.ok_count))} | p95 real: ${ls.p95_ms}ms (média: ${ls.avg_ms}ms)</span>` : ''}
          </p>
        </div>
      `;
    });
    html += `</div>`;

    // Live Preflight SKU Results
    if (probe && Array.isArray(probe.results) && probe.results.length > 0) {
      html += `<h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 16px 0 8px 0;">🌐 Preflight Automático dos SKUs (setup — GET /${escapeHtml(target.currency_prefix || '')}/products/sku/:id):</h4>`;
      probe.results.forEach(pr => {
        const ok = pr.status_code === 200;
        html += `
          <div class="finding-issue-card ${ok ? 'severity-low' : 'severity-high'}" style="margin-bottom: 6px;">
            <div class="finding-title-row">
              <span class="finding-title">SKU ${escapeHtml(String(pr.sku_id))} — ${escapeHtml(pr.url)}</span>
              <span class="severity-badge ${ok ? 'badge-low' : 'badge-high'}">HTTP ${pr.status_code} (${pr.latency_ms} ms)</span>
            </div>
            <p class="finding-detail-text">
              ${escapeHtml(pr.verdict)}
              ${pr.active !== null && pr.active !== undefined ? ` | active: <strong>${pr.active}</strong> | availability: <strong>${pr.availability}</strong> | stock: <strong>${pr.stock}</strong>` : ''}
            </p>
            ${pr.response_preview ? `<pre class="finding-code-snip" style="margin-top: 4px; font-size: 10px; white-space: pre-wrap;">${escapeHtml(pr.response_preview)}</pre>` : ''}
          </div>
        `;
      });
    }

    // Detailed Table of Every Executed Order / Checkout Iteration
    if (live && Array.isArray(live.iterations_log) && live.iterations_log.length > 0) {
      html += `
        <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 16px 0 8px 0;">📋 Log de Pedidos / Checkouts Executados pela Ferramenta (${live.iterations_log.length} iterações exibidas):</h4>
        ${live.iterations_log_note ? `<div style="font-size: 11.5px; color: #38bdf8; margin-bottom: 8px; font-family: var(--font-mono);">ℹ️ ${escapeHtml(live.iterations_log_note)}</div>` : ''}
        <div style="overflow-x: auto; max-height: 420px; overflow-y: auto; border: 1px solid rgba(255,255,255,0.08); border-radius: 8px;">
          <table style="width: 100%; border-collapse: collapse; font-size: 11.5px; text-align: left;">
            <thead>
              <tr style="background: rgba(56, 189, 248, 0.14); color: #38bdf8; font-family: var(--font-mono); position: sticky; top: 0;">
                <th style="padding: 7px 8px;">#</th>
                <th style="padding: 7px 8px;">partner_order_id (18 díg)</th>
                <th style="padding: 7px 8px;">SKU Comprado</th>
                <th style="padding: 7px 8px;">1. get_sku (2-3x)</th>
                <th style="padding: 7px 8px;">2. create_order (POST)</th>
                <th style="padding: 7px 8px;">3. get_order (GET)</th>
                <th style="padding: 7px 8px;">4. vouchers_info</th>
                <th style="padding: 7px 8px;">Tempo Total</th>
              </tr>
            </thead>
            <tbody>
      `;
      live.iterations_log.forEach(it => {
        const sSku = it.steps ? it.steps.get_sku : null;
        const sCreate = it.steps ? it.steps.create_order : null;
        const sGet = it.steps ? it.steps.get_order : null;
        const sVouch = it.steps ? it.steps.get_vouchers_info : null;
        const rowColor = it.checkout_success ? 'rgba(34, 197, 94, 0.06)' : 'rgba(239, 68, 68, 0.06)';
        const orderIdDisplay = it.partner_order_id ? escapeHtml(it.partner_order_id) : '<span style="color: var(--text-muted); font-style: italic;">— (navegação)</span>';
        const purchasedDisplay = it.purchased_sku ? `SKU ${escapeHtml(String(it.purchased_sku))}` : '<span style="color: var(--text-muted); font-style: italic;">— (catálogo)</span>';
        const browsedDisplay = (it.browsed_skus && it.browsed_skus.length > 0) ? ` <span style="color: var(--text-muted); font-size: 10px;">(lidos: ${escapeHtml(it.browsed_skus.join('→'))})</span>` : '';
        const skuCol = sSku ? `${sSku.calls_count}x | HTTP ${sSku.last_status} (${sSku.avg_latency_ms}ms)` : '—';
        const createCol = sCreate
          ? `<span style="font-weight: 700; color: ${sCreate.create_ok ? '#4ade80' : '#f87171'};">${escapeHtml(sCreate.verdict || `HTTP ${sCreate.status_code}`)} (${sCreate.latency_ms}ms)</span>`
          : '<span style="color: var(--text-muted); font-style: italic;">— (desativado)</span>';
        const getCol = sGet
          ? `HTTP ${sGet.status_code} (${sGet.latency_ms}ms)`
          : '<span style="color: var(--text-muted); font-style: italic;">—</span>';
        const vouchCol = sVouch
          ? `HTTP ${sVouch.status_code} (${sVouch.latency_ms}ms)`
          : '<span style="color: var(--text-muted); font-style: italic;">—</span>';

        html += `
          <tr style="border-top: 1px solid rgba(255,255,255,0.06); background: ${rowColor};">
            <td style="padding: 6px 8px; font-weight: 700; color: #fff;">#${it.iteration}</td>
            <td style="padding: 6px 8px; font-family: var(--font-mono); color: #f8fafc;">${orderIdDisplay}</td>
            <td style="padding: 6px 8px; font-family: var(--font-mono); color: #f97316;">${purchasedDisplay}${browsedDisplay}</td>
            <td style="padding: 6px 8px; font-family: var(--font-mono);">${skuCol}</td>
            <td style="padding: 6px 8px; font-family: var(--font-mono);">${createCol}</td>
            <td style="padding: 6px 8px; font-family: var(--font-mono);">${getCol}</td>
            <td style="padding: 6px 8px; font-family: var(--font-mono);">${vouchCol}</td>
            <td style="padding: 6px 8px; font-family: var(--font-mono); color: var(--text-muted);">${it.total_duration_ms}ms</td>
          </tr>
        `;
      });
      html += `
            </tbody>
          </table>
        </div>
      `;
    }

    // Stages Table
    if (stages.length > 0) {
      html += `
        <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 16px 0 8px 0;">📈 Tabela de Etapas (ramping-arrival-rate, timeUnit: 1m):</h4>
        <div style="overflow-x: auto; border: 1px solid rgba(255,255,255,0.08); border-radius: 8px;">
          <table style="width: 100%; border-collapse: collapse; font-size: 12px; text-align: left;">
            <thead>
              <tr style="background: rgba(249, 115, 22, 0.12); color: #f97316; font-family: var(--font-mono);">
                <th style="padding: 8px 10px;">Etapa (tag)</th>
                <th style="padding: 8px 10px;">Checkouts/min</th>
                <th style="padding: 8px 10px;">Req/min</th>
                <th style="padding: 8px 10px;">Duração</th>
                <th style="padding: 8px 10px;">Offset / BRT</th>
                <th style="padding: 8px 10px;">Create p95 / p99</th>
                <th style="padding: 8px 10px;">Borda Kong</th>
              </tr>
            </thead>
            <tbody>
      `;
      stages.forEach(s => {
        const m = s.metrics || {};
        html += `
          <tr style="border-top: 1px solid rgba(255,255,255,0.06);">
            <td style="padding: 7px 10px; font-weight: 700; font-family: var(--font-mono); color: #fff;">${escapeHtml(s.stage)}</td>
            <td style="padding: 7px 10px;">${s.checkouts_per_min}/min</td>
            <td style="padding: 7px 10px;">~${s.approx_req_per_min}/min</td>
            <td style="padding: 7px 10px;">${escapeHtml(s.duration)}</td>
            <td style="padding: 7px 10px; color: var(--text-muted);">${escapeHtml(s.offset_start)} (${escapeHtml(s.brt_start)})</td>
            <td style="padding: 7px 10px; font-family: var(--font-mono);">${m.create_order_p95_ms}ms / ${m.create_order_p99_ms}ms</td>
            <td style="padding: 7px 10px; font-size: 11px;">${escapeHtml(s.kong_rate_limit_status)}</td>
          </tr>
        `;
      });
      html += `
            </tbody>
          </table>
        </div>
      `;
    }

    // Thresholds & Verdict at 2x
    html += `<h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 16px 0 8px 0;">🎯 Thresholds & Critérios de Aprovação (2x e Abort Automático):</h4>`;
    thresholds.forEach(th => {
      html += `
        <div class="finding-issue-card ${th.passed ? 'severity-low' : 'severity-high'}" style="margin-top: 6px;">
          <div class="finding-title-row">
            <span class="finding-title" style="font-family: var(--font-mono);">${escapeHtml(th.metric)}</span>
            <span class="severity-badge ${th.passed ? 'badge-low' : 'badge-high'}">${escapeHtml(th.expression)}</span>
          </div>
          <p class="finding-detail-text">Valor: <strong>${escapeHtml(th.simulated_value)}</strong> — ${escapeHtml(th.notes)}</p>
        </div>
      `;
    });

    // Contract Payload & Bigint Verification
    html += `
      <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 16px 0 8px 0;">📄 Contrato core/EasyLive (order_parser.rb) & partner_order_id (18 dígitos bigint):</h4>
      <div class="finding-issue-card ${orderIdCheck.fits_postgres_mysql_bigint ? 'severity-low' : 'severity-critical'}">
        <div class="finding-title-row">
          <span class="finding-title">Faixa partner_order_id da rodada: ${escapeHtml(contract.order_id_range || orderIdCheck.order_id || '')} (${orderIdCheck.length || 0} dígitos)</span>
          <span class="severity-badge ${orderIdCheck.fits_postgres_mysql_bigint ? 'badge-low' : 'badge-critical'}">
            ${orderIdCheck.fits_postgres_mysql_bigint ? 'BIGINT SAFE' : 'OVERFLOW RISK'}
          </span>
        </div>
        <p class="finding-detail-text">
          Omitidos de propósito: <code>status</code> e <code>payment_gateway</code>. Em <code>create_422{reason:other}</code>, atenção a <code>StandardError</code> convertido em 422 pelo controller (lock wait, deadlock ou pool esgotado).
        </p>
        <pre class="finding-code-snip" style="margin-top: 8px; white-space: pre-wrap;">${escapeHtml(JSON.stringify(contract.sample_order_payload || {}, null, 2))}</pre>
      </div>
    `;

    // CLI, Abort & SQL Cleanup Commands
    html += `
      <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 16px 0 8px 0;">🚀 Comando Local k6 Equivalente (com Vault & Web Dashboard :5665):</h4>
      <pre class="finding-code-snip" style="white-space: pre-wrap;">${escapeHtml(cmds.local_k6_run || '')}</pre>

      <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 16px 0 8px 0;">🛑 Procedimento de Abort Manual Rápido (API REST :6565 -> Exit 103):</h4>
      <pre class="finding-code-snip" style="white-space: pre-wrap;">${escapeHtml(cmds.emergency_abort_rest_api || '')}</pre>

      <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 16px 0 8px 0;">🧹 Consultas SQL de Conferência e Limpeza Pós-Teste:</h4>
      <pre class="finding-code-snip" style="white-space: pre-wrap;">${escapeHtml(sql.combined_sql || '')}</pre>
    `;

    elements.visualResultsFeed.innerHTML = html;
  }

  // 0B. k6 Checkout Kit Generator Visual View
  function renderK6KitVisual(data) {
    if (!data || typeof data !== 'object') {
      renderGenericVisual(data);
      return;
    }

    const artifacts = data.artifacts || [];
    const workflow = data.gitops_argocd_workflow || [];

    let html = `
      <div class="visual-summary-banner" style="border-color: #f97316;">
        <div>
          <div class="summary-headline">📦 ${escapeHtml(data.kit_name || 'Kit k6 Checkout')}</div>
          <div class="summary-detail">Versão k6 fixada no Job: <strong>v${escapeHtml(data.k6_version || '2.3.0')}</strong> | 3 artefatos prontos para GitOps / ArgoCD</div>
        </div>
        <div class="summary-count-badge" style="color: #f97316;">${artifacts.length} Arquivos</div>
      </div>
    `;

    if (data.saved_to_disk && Array.isArray(data.saved_files)) {
      html += `
        <div class="finding-issue-card severity-low" style="margin-top: 10px;">
          <div class="finding-title">💾 Arquivos gravados em disco:</div>
          <div class="finding-detail-text" style="font-family: var(--font-mono);">${data.saved_files.map(f => escapeHtml(f)).join('<br>')}</div>
        </div>
      `;
    }

    if (workflow.length > 0) {
      html += `<h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 14px 0 8px 0;">🔄 Fluxo Operacional no Cluster (ArgoCD Auto-Sync + selfHeal):</h4>`;
      workflow.forEach(w => {
        html += `
          <div class="finding-issue-card severity-low" style="margin-top: 6px;">
            <div class="finding-title">${escapeHtml(w.step)}</div>
            <p class="finding-detail-text">${escapeHtml(w.action)}</p>
          </div>
        `;
      });
    }

    artifacts.forEach(art => {
      html += `
        <div class="finding-issue-card severity-low" style="margin-top: 12px;">
          <div class="finding-title-row">
            <span class="finding-title" style="font-family: var(--font-mono); color: #f97316;">📄 ${escapeHtml(art.file)}</span>
            <span class="severity-badge badge-low">${escapeHtml(art.purpose)}</span>
          </div>
          <pre class="finding-code-snip" style="margin-top: 8px; max-height: 320px; overflow-y: auto; white-space: pre;">${escapeHtml(art.content || '')}</pre>
        </div>
      `;
    });

    elements.visualResultsFeed.innerHTML = html;
  }

  // 0C. Preflight & Readiness Audit Visual View
  function renderPreflightReadinessVisual(data) {
    if (!data || typeof data !== 'object') {
      renderGenericVisual(data);
      return;
    }

    const ready = Boolean(data.ready_to_launch);
    const blockers = data.blockers || [];
    const warnings = data.warnings || [];
    const passed = data.passed_checks || [];
    const aborts = data.immediate_abort_triggers || [];

    let html = `
      <div class="visual-summary-banner" style="border-color: ${ready ? 'var(--emerald-success)' : 'var(--rose-danger)'};">
        <div>
          <div class="summary-headline">Checklist de Prontidão [${escapeHtml((data.environment || '').toUpperCase())} / ${escapeHtml((data.profile || '').toUpperCase())}]</div>
          <div class="summary-detail">${escapeHtml(data.verdict || '')}</div>
        </div>
        <div class="summary-count-badge" style="color: ${ready ? 'var(--emerald-success)' : 'var(--rose-danger)'}; font-size: 14px;">
          ${ready ? 'LIBERADO' : `${blockers.length} BLOQUEIOS`}
        </div>
      </div>
    `;

    if (blockers.length > 0) {
      html += `<h4 style="font-size: 13px; font-weight: 700; color: var(--rose-danger); margin: 14px 0 8px 0;">🛑 Pré-Requisitos Bloqueantes Pendentes (${blockers.length}):</h4>`;
      blockers.forEach(b => {
        html += `
          <div class="finding-issue-card severity-critical" style="margin-top: 6px;">
            <div class="finding-title-row">
              <span class="finding-title">${escapeHtml(b.item)}</span>
              <span class="severity-badge badge-critical">${escapeHtml(b.severity || 'BLOCKER')}</span>
            </div>
            <p class="finding-detail-text">${escapeHtml(b.detail)}</p>
          </div>
        `;
      });
    }

    if (warnings.length > 0) {
      html += `<h4 style="font-size: 13px; font-weight: 700; color: #fbbf24; margin: 14px 0 8px 0;">⚠️ Avisos Operacionais:</h4>`;
      warnings.forEach(w => {
        html += `
          <div class="finding-issue-card severity-medium" style="margin-top: 6px;">
            <div class="finding-title">${escapeHtml(w.item)}</div>
            <p class="finding-detail-text">${escapeHtml(w.detail)}</p>
          </div>
        `;
      });
    }

    if (passed.length > 0) {
      html += `<h4 style="font-size: 13px; font-weight: 700; color: var(--emerald-success); margin: 14px 0 8px 0;">✅ Verificações Aprovadas (${passed.length}):</h4>`;
      passed.forEach(p => {
        html += `
          <div class="finding-issue-card severity-low" style="margin-top: 5px; padding: 8px 12px;">
            <div class="finding-detail-text">✓ ${escapeHtml(p)}</div>
          </div>
        `;
      });
    }

    if (aborts.length > 0) {
      html += `<h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 14px 0 8px 0;">🚨 Gatilhos de Abort Manual Imediato durante a Rodada:</h4>`;
      aborts.forEach(a => {
        html += `
          <div class="finding-issue-card severity-high" style="margin-top: 5px; padding: 8px 12px;">
            <div class="finding-detail-text">⚡ ${escapeHtml(a)}</div>
          </div>
        `;
      });
    }

    elements.visualResultsFeed.innerHTML = html;
  }

  // 1. Maigret OSINT Visual View
  function renderMaigretVisual(data) {
    if (!data || typeof data !== 'object') {
      renderGenericVisual(data);
      return;
    }

    const username = data.username || 'alvo';
    const totalFound = data.total_accounts_found || 0;
    const accounts = data.accounts || [];
    const interests = data.inferred_interests_tags || [];
    const summary = data.summary || '';

    let html = `
      <div class="visual-summary-banner">
        <div>
          <div class="summary-headline">🔎 Investigação Maigret: @${escapeHtml(username)}</div>
          <div class="summary-detail">${escapeHtml(summary)}</div>
        </div>
        <div class="summary-count-badge">${totalFound} Contas</div>
      </div>
    `;

    if (interests.length > 0) {
      html += `
        <div class="maigret-tags-row" style="margin: 4px 0;">
          <strong style="font-size: 11px; color: var(--text-muted); align-self: center;">INTERESSES / TAGS:</strong>
          ${interests.map(t => `<span class="maigret-tag-chip" style="background: rgba(0, 240, 255, 0.1); color: var(--cyan-neon);">${escapeHtml(t)}</span>`).join('')}
        </div>
      `;
    }

    if (accounts.length === 0) {
      html += `
        <div class="finding-issue-card severity-low" style="margin-top: 10px;">
          <p class="finding-detail-text">Nenhuma conta pública confirmada nos sites escaneados para o usuário '@${escapeHtml(username)}'.</p>
        </div>
      `;
    } else {
      html += `<div class="maigret-accounts-grid">`;
      accounts.forEach(acc => {
        const metadata = acc.metadata || {};
        const avatarUrl = metadata.image;
        const fullname = metadata.fullname || '';
        const site = acc.site || 'Site';
        const url = acc.url || '#';
        const tags = acc.tags || [];

        html += `
          <div class="maigret-account-card">
            <div class="maigret-card-top">
              ${avatarUrl ? `
                <img src="${escapeHtml(avatarUrl)}" alt="Avatar" class="maigret-avatar" onerror="this.style.display='none';">
              ` : `
                <div class="maigret-avatar-placeholder">${site.slice(0, 2).toUpperCase()}</div>
              `}
              <div class="maigret-info">
                <div class="maigret-site-title">
                  <span>${escapeHtml(site)}</span>
                  ${acc.alexa_rank ? `<span style="font-size: 10px; color: var(--text-muted); font-weight: normal;">#${acc.alexa_rank}</span>` : ''}
                </div>
                ${fullname ? `<div class="maigret-fullname">${escapeHtml(fullname)}</div>` : ''}
                ${metadata.created_at ? `<div style="font-size: 10px; color: var(--text-muted);">Registrado: ${escapeHtml(metadata.created_at)}</div>` : ''}
              </div>
            </div>

            ${tags.length > 0 ? `
              <div class="maigret-tags-row">
                ${tags.map(t => `<span class="maigret-tag-chip">${escapeHtml(t)}</span>`).join('')}
              </div>
            ` : ''}

            <div class="maigret-card-footer">
              <span class="maigret-meta-metrics">
                ${metadata.follower_count ? `👥 ${metadata.follower_count} seguidores` : ''}
              </span>
              <a href="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer" class="maigret-link-btn">
                Acessar Perfil ↗
              </a>
            </div>
          </div>
        `;
      });
      html += `</div>`;
    }

    if (data.persisted_report_file) {
      html += `
        <div style="font-size: 11px; color: var(--text-muted); margin-top: 10px; font-family: var(--font-mono);">
          💾 Dossiê JSON salvo em: ${escapeHtml(data.persisted_report_file)}
        </div>
      `;
    }

    elements.visualResultsFeed.innerHTML = html;
  }

  // 2. Maigret Database Stats Visual
  function renderMaigretStatsVisual(data) {
    const totalSites = data.total_supported_sites || 8077;
    const topTags = data.top_categories_tags || [];
    let html = `
      <div class="visual-summary-banner">
        <div>
          <div class="summary-headline">Base de Dados Maigret OSINT</div>
          <div class="summary-detail">Cobertura global de redes sociais, fóruns, blogs e plataformas técnicas.</div>
        </div>
        <div class="summary-count-badge">${totalSites} Sites</div>
      </div>
      <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 12px 0 6px 0;">Principais Categorias & Tags Suportadas:</h4>
      <div class="maigret-tags-row">
        ${topTags.map(t => `<span class="maigret-tag-chip" style="background: rgba(0,240,255,0.1); color: var(--cyan-neon); font-size: 11px; padding: 4px 8px;">${escapeHtml(t.tag || String(t))}</span>`).join('')}
      </div>
    `;
    elements.visualResultsFeed.innerHTML = html;
  }

  // 3. HTTP Security Headers Visual
  function renderHttpHeadersVisual(data) {
    const score = data.security_score_percentage || 0;
    const missing = data.missing_security_headers || [];
    const present = data.present_security_headers || {};

    let html = `
      <div class="score-card-hero">
        <div class="score-circle-wrapper" style="--score-pct: ${score};">
          <div class="score-inner-text">${score}%</div>
        </div>
        <div class="score-meta">
          <h4>Postura de Cabeçalhos HTTP (${data.url || ''})</h4>
          <p>Status HTTP: <strong>${data.status_code || 200}</strong> | Proteções presentes: ${Object.keys(present).length}</p>
        </div>
      </div>
    `;

    if (missing.length > 0) {
      html += `<h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 14px 0 8px 0;">Cabeçalhos de Segurança Ausentes (${missing.length}):</h4>`;
      missing.forEach(m => {
        html += `
          <div class="finding-issue-card severity-medium">
            <div class="finding-title-row">
              <span class="finding-title">${escapeHtml(m.header)}</span>
              <span class="severity-badge badge-medium">Ausente</span>
            </div>
            <p class="finding-detail-text">${escapeHtml(m.purpose)}</p>
          </div>
        `;
      });
    }

    elements.visualResultsFeed.innerHTML = html;
  }

  // 4. TLS Certificate Visual
  function renderTlsVisual(data) {
    const valid = data.certificate_valid;
    let html = `
      <div class="visual-summary-banner" style="border-color: ${valid ? 'var(--emerald-success)' : 'var(--rose-danger)'};">
        <div>
          <div class="summary-headline">Certificado TLS: ${escapeHtml(data.hostname || '')}</div>
          <div class="summary-detail">Emissor: ${escapeHtml(data.issuer || '')} | Protocolo: ${escapeHtml(data.tls_version || '')}</div>
        </div>
        <div class="summary-count-badge" style="color: ${valid ? 'var(--emerald-success)' : 'var(--rose-danger)'}; font-size: 15px;">
          ${valid ? 'VÁLIDO' : 'EXPIRADO'}
        </div>
      </div>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 12px;">
        <div class="finding-issue-card severity-low">
          <div class="finding-title">Validade</div>
          <div class="finding-detail-text">Expira em: <strong>${escapeHtml(data.valid_until || '')}</strong> (${data.days_until_expiration || 0} dias restantes)</div>
        </div>
        <div class="finding-issue-card severity-low">
          <div class="finding-title">Cifra de Negociação</div>
          <div class="finding-detail-text">${escapeHtml(data.cipher_suite || 'N/A')}</div>
        </div>
      </div>
    `;
    elements.visualResultsFeed.innerHTML = html;
  }

  // 5. DNS Records & Email Hygiene Visual
  function renderDnsVisual(data) {
    const posture = data.email_security_posture || {};
    let html = `
      <div class="visual-summary-banner">
        <div>
          <div class="summary-headline">Postura de E-mail & DNS: ${escapeHtml(data.domain || '')}</div>
          <div class="summary-detail">Proteção contra spoofing e personificação de identidade.</div>
        </div>
      </div>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 12px;">
        <div class="finding-issue-card ${posture.spf_configured ? 'severity-low' : 'severity-high'}">
          <div class="finding-title">Registro SPF</div>
          <div class="finding-detail-text">${escapeHtml(posture.spf_assessment || 'Não configurado')}</div>
        </div>
        <div class="finding-issue-card ${posture.dmarc_configured ? 'severity-low' : 'severity-high'}">
          <div class="finding-title">Política DMARC</div>
          <div class="finding-detail-text">${escapeHtml(posture.dmarc_assessment || 'Não configurado')}</div>
        </div>
      </div>
    `;
    elements.visualResultsFeed.innerHTML = html;
  }

  // 6. MITRE ATT&CK Visual
  function renderMitreVisual(data) {
    const results = data.results || [];
    let html = `
      <div class="visual-summary-banner">
        <div>
          <div class="summary-headline">Mapeamento MITRE ATT&CK Enterprise</div>
          <div class="summary-detail">${results.length} técnicas identificadas para a consulta.</div>
        </div>
        <div class="summary-count-badge">${results.length} TTPs</div>
      </div>
    `;
    results.forEach(t => {
      html += `
        <div class="finding-issue-card severity-low" style="margin-top: 10px;">
          <div class="finding-title-row">
            <span class="finding-title">${escapeHtml(t.technique_id)}: ${escapeHtml(t.name)}</span>
            <span class="severity-badge badge-low">${escapeHtml(t.tactic)}</span>
          </div>
          <p class="finding-detail-text">${escapeHtml(t.description)}</p>
          ${t.mitigation ? `<div class="finding-code-snip">Mitigação Defensiva: ${escapeHtml(t.mitigation)}</div>` : ''}
        </div>
      `;
    });
    elements.visualResultsFeed.innerHTML = html;
  }

  // 7. Dockerfile CIS Audit
  function renderDockerfileVisual(data) {
    const issues = data.issues || [];
    let html = `
      <div class="visual-summary-banner" style="border-color: ${issues.length > 0 ? 'var(--rose-danger)' : 'var(--emerald-success)'};">
        <div>
          <div class="summary-headline">Auditoria CIS Dockerfile</div>
          <div class="summary-detail">${issues.length} não-conformidades de segurança detectadas.</div>
        </div>
        <div class="summary-count-badge">${issues.length} Riscos</div>
      </div>
    `;
    issues.forEach(iss => {
      html += `
        <div class="finding-issue-card severity-high" style="margin-top: 8px;">
          <div class="finding-title-row">
            <span class="finding-title">${escapeHtml(iss.rule || 'CIS Benchmark')}</span>
            <span class="severity-badge badge-high">${escapeHtml(iss.severity || 'HIGH')}</span>
          </div>
          <p class="finding-detail-text">${escapeHtml(iss.description)}</p>
          ${iss.remediation ? `<div class="finding-code-snip">Remediação: ${escapeHtml(iss.remediation)}</div>` : ''}
        </div>
      `;
    });
    elements.visualResultsFeed.innerHTML = html;
  }

  // 8. IAM Policy Audit
  function renderIamPolicyVisual(data) {
    const risks = data.risks || [];
    let html = `
      <div class="visual-summary-banner" style="border-color: ${risks.length > 0 ? 'var(--rose-danger)' : 'var(--emerald-success)'};">
        <div>
          <div class="summary-headline">Auditoria de Políticas IAM de Nuvem</div>
          <div class="summary-detail">${risks.length} permissões excessivas ou riscos de escalonamento.</div>
        </div>
        <div class="summary-count-badge">${risks.length} Alertas</div>
      </div>
    `;
    risks.forEach(r => {
      html += `
        <div class="finding-issue-card severity-critical" style="margin-top: 8px;">
          <div class="finding-title-row">
            <span class="finding-title">${escapeHtml(r.type || 'IAM Privilege Risk')}</span>
            <span class="severity-badge badge-critical">CRITICAL</span>
          </div>
          <p class="finding-detail-text">${escapeHtml(r.description || '')}</p>
        </div>
      `;
    });
    elements.visualResultsFeed.innerHTML = html;
  }

  // 9. DFIR Incident Triage
  function renderIncidentTriageVisual(data) {
    const sev = data.severity || 'P3 - Medium';
    const playbook = data.immediate_containment_playbook || [];
    let html = `
      <div class="visual-summary-banner" style="border-color: var(--rose-danger);">
        <div>
          <div class="summary-headline">Triagem DFIR: ${escapeHtml(data.incident_id || 'INC-NOVO')}</div>
          <div class="summary-detail">Classificação NIST: <strong>${escapeHtml(sev)}</strong></div>
        </div>
        <div class="summary-count-badge" style="color: var(--rose-danger);">${escapeHtml(sev.split(' ')[0])}</div>
      </div>
      <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin: 12px 0 8px 0;">Playbook de Contenção Imediata:</h4>
    `;
    playbook.forEach((item, idx) => {
      html += `
        <div class="finding-issue-card severity-medium" style="margin-top: 6px;">
          <div class="finding-title-row">
            <span class="finding-title">Passo ${idx + 1}: ${escapeHtml(item.action || item)}</span>
          </div>
        </div>
      `;
    });
    elements.visualResultsFeed.innerHTML = html;
  }

  // 10. SAST, Secrets & OWASP Findings
  function renderSastVisual(data, toolName) {
    const findings = data.findings || data.violations || [];
    let html = `
      <div class="visual-summary-banner">
        <div>
          <div class="summary-headline">Varredura de Código & Higiene: ${escapeHtml(toolName)}</div>
          <div class="summary-detail">${findings.length} achados reportados. Arquivos inspecionados: ${data.files_scanned || 'N/A'}.</div>
        </div>
        <div class="summary-count-badge">${findings.length} Achados</div>
      </div>
    `;
    findings.forEach(f => {
      const sev = (f.severity || 'medium').toLowerCase();
      html += `
        <div class="finding-issue-card severity-${sev}" style="margin-top: 8px;">
          <div class="finding-title-row">
            <span class="finding-title">${escapeHtml(f.title || f.rule || 'Vulnerabilidade')}</span>
            <span class="severity-badge badge-${sev}">${escapeHtml(f.severity || 'MEDIUM')}</span>
          </div>
          <p class="finding-detail-text">${escapeHtml(f.description || '')}</p>
          ${f.file ? `<div class="finding-code-snip">${escapeHtml(f.file)}${f.line ? `:${f.line}` : ''}</div>` : ''}
        </div>
      `;
    });
    elements.visualResultsFeed.innerHTML = html;
  }

  // Generic Visual Fallback
  function renderGenericVisual(data, tool) {
    if (typeof data !== 'object' || data === null) {
      elements.visualResultsFeed.innerHTML = `
        <div class="finding-issue-card severity-low">
          <p class="finding-detail-text">${escapeHtml(String(data))}</p>
        </div>
      `;
      return;
    }

    let html = `
      <div class="visual-summary-banner">
        <div class="summary-headline">Execução Concluída com Sucesso</div>
      </div>
      <div style="display: flex; flex-direction: column; gap: 8px; margin-top: 12px;">
    `;

    Object.keys(data).forEach(k => {
      const v = data[k];
      const valStr = typeof v === 'object' ? JSON.stringify(v) : String(v);
      html += `
        <div class="finding-issue-card severity-low">
          <div class="finding-title">${escapeHtml(k)}</div>
          <div class="finding-detail-text">${escapeHtml(valStr)}</div>
        </div>
      `;
    });

    html += `</div>`;
    elements.visualResultsFeed.innerHTML = html;
  }

  // Copy result to clipboard
  function copyResultToClipboard() {
    if (!state.lastExecutionResult) {
      showToast('Nenhum resultado para copiar.', 'error');
      return;
    }
    const text = JSON.stringify(state.lastExecutionResult.data, null, 2);
    navigator.clipboard.writeText(text);
    showToast('JSON copiado com sucesso!', 'success');
  }

  // --- TIMELINE CONTROLLER ---
  async function fetchTimeline() {
    try {
      const skill = elements.timelineSkillFilter.value;
      const url = `/api/memory/timeline?limit=60${skill ? `&skill=${encodeURIComponent(skill)}` : ''}`;
      const res = await fetch(url);
      const data = await res.json();
      renderTimelineEvents(data.timeline || []);
    } catch (err) {
      elements.timelineEventsFeed.innerHTML = `<div class="loading-placeholder">Erro ao carregar linha do tempo: ${err.message}</div>`;
    }
  }

  function renderTimelineEvents(events) {
    if (events.length === 0) {
      elements.timelineEventsFeed.innerHTML = `<div class="loading-placeholder">Nenhuma atividade registrada ainda nesta habilidade.</div>`;
      return;
    }

    let html = '';
    events.forEach(evt => {
      const skill = state.skills.find(s => s.id === evt.skill) || { icon: '🛡️', color: '#6366f1' };
      html += `
        <div class="timeline-event-card">
          <div class="event-icon-box" style="color: ${skill.color};">
            ${skill.icon}
          </div>
          <div class="event-content-box">
            <div class="event-header-row">
              <span class="event-tool-name">${escapeHtml(evt.tool_name)}</span>
              <span class="event-time-stamp">${escapeHtml(evt.timestamp)} (${evt.duration_ms}ms)</span>
            </div>
            <p class="event-summary-text">${escapeHtml(evt.summary)}</p>
          </div>
        </div>
      `;
    });

    elements.timelineEventsFeed.innerHTML = html;
  }

  // Save Finding to Memory
  async function handleSaveFinding(e) {
    e.preventDefault();
    const title = document.getElementById('finding-title').value.trim();
    const category = document.getElementById('finding-category').value;
    const skill = document.getElementById('finding-skill').value;
    const tags = document.getElementById('finding-tags').value.split(',').map(s => s.trim()).filter(Boolean);
    const content = document.getElementById('finding-content').value.trim();

    try {
      const res = await fetch('/api/memory/remember', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title, category, skill, tags, content }),
      });
      if (res.ok) {
        showToast('Descoberta salva na memória universal com sucesso!', 'success');
        elements.findingModalBackdrop.style.display = 'none';
        elements.newFindingForm.reset();
        if (state.currentView === 'timeline') fetchTimeline();
      }
    } catch (err) {
      showToast(`Erro ao salvar: ${err.message}`, 'error');
    }
  }

  // --- DOSSIER CONTROLLER ---
  async function fetchDossierReport() {
    try {
      elements.dossierContentPre.textContent = 'Gerando dossiê de investigação a partir da base SQLite...';
      const res = await fetch('/api/memory/report');
      const text = await res.text();
      elements.dossierContentPre.textContent = text;
    } catch (err) {
      elements.dossierContentPre.textContent = `Erro ao gerar dossiê: ${err.message}`;
    }
  }

  // --- STEALTH MODE & ONION NODE CONTROLLER ---
  async function fetchStealthStatus() {
    try {
      const res = await fetch('/api/stealth/status');
      if (res.ok) {
        const cfg = await res.json();
        state.stealthConfig = cfg;
        updateStealthUI(cfg);
      }
    } catch (err) {
      console.warn('Erro ao consultar status stealth:', err);
    }
  }

  function updateStealthUI(cfg) {
    if (!cfg) return;
    const isEnabled = Boolean(cfg.enabled);

    // Header badge & button pill
    if (elements.stealthStatusBadge) {
      if (isEnabled) {
        elements.stealthStatusBadge.textContent = 'ATIVO';
        elements.stealthStatusBadge.className = 'stealth-badge-status active';
        if (elements.btnStealthModal) elements.btnStealthModal.classList.add('active');
      } else {
        elements.stealthStatusBadge.textContent = 'OFF';
        elements.stealthStatusBadge.className = 'stealth-badge-status off';
        if (elements.btnStealthModal) elements.btnStealthModal.classList.remove('active');
      }
    }

    // Modal state cards
    if (elements.stealthIndicatorDot) {
      elements.stealthIndicatorDot.className = isEnabled 
        ? 'stealth-pulse-indicator status-on' 
        : 'stealth-pulse-indicator status-off';
    }

    if (elements.stealthStatusCard) {
      if (isEnabled) {
        elements.stealthStatusCard.classList.add('status-active');
      } else {
        elements.stealthStatusCard.classList.remove('status-active');
      }
    }

    if (elements.stealthCardTitle) {
      elements.stealthCardTitle.textContent = isEnabled 
        ? 'Modo Stealth ATIVO (Tráfego Camuflado)' 
        : 'Modo Stealth Desativado';
    }

    if (elements.stealthCardDesc) {
      elements.stealthCardDesc.textContent = isEnabled
        ? `Tráfego de rede e OSINT roteados via ${cfg.proxy_url || 'socks5://127.0.0.1:9050'}`
        : 'Conexões são realizadas diretamente com seu endereço IP real de operadora.';
    }

    // Inputs
    if (elements.stealthToggleInput) {
      elements.stealthToggleInput.checked = isEnabled;
    }
    if (elements.stealthProxyUrl && cfg.proxy_url) {
      elements.stealthProxyUrl.value = cfg.proxy_url;
    }
    if (elements.stealthDnsInput) {
      elements.stealthDnsInput.checked = cfg.dns_over_tor !== false;
    }

    // Exit IP details if tested
    if (cfg.last_exit_ip && elements.stealthIpBanner) {
      elements.stealthIpBanner.classList.remove('hidden');
      if (elements.stealthExitIp) elements.stealthExitIp.textContent = cfg.last_exit_ip;
      if (elements.stealthTorVerified) {
        elements.stealthTorVerified.textContent = cfg.is_tor ? 'Confirmado (Rede Tor)' : 'Proxy Ativo';
        elements.stealthTorVerified.style.color = cfg.is_tor ? '#34d399' : '#fbbf24';
      }
    }
  }

  function openStealthModal() {
    if (state.stealthConfig) {
      updateStealthUI(state.stealthConfig);
    } else {
      fetchStealthStatus();
    }
    if (elements.stealthModal) {
      elements.stealthModal.style.display = 'flex';
    }
  }

  function closeStealthModal() {
    if (elements.stealthModal) {
      elements.stealthModal.style.display = 'none';
    }
  }

  async function handleSaveStealth(e) {
    e.preventDefault();
    const enabled = elements.stealthToggleInput ? elements.stealthToggleInput.checked : true;
    const proxy_url = elements.stealthProxyUrl ? elements.stealthProxyUrl.value.trim() : 'socks5://127.0.0.1:9050';
    const dns_over_tor = elements.stealthDnsInput ? elements.stealthDnsInput.checked : true;

    try {
      const res = await fetch('/api/stealth/configure', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled, proxy_url, dns_over_tor }),
      });
      const data = await res.json();
      if (res.ok) {
        state.stealthConfig = {
          ...state.stealthConfig,
          enabled,
          proxy_url,
          dns_over_tor,
        };
        updateStealthUI(state.stealthConfig);
        showToast(data.message || (enabled ? 'Modo Stealth ativado com sucesso!' : 'Modo Stealth desativado.'), 'success');
        closeStealthModal();
      } else {
        showToast(`Erro ao salvar: ${data.error || 'Falha na requisição'}`, 'error');
      }
    } catch (err) {
      showToast(`Erro ao conectar com API: ${err.message}`, 'error');
    }
  }

  async function handleTestTor() {
    if (!elements.btnTestTor) return;
    const originalText = elements.btnTestTor.innerHTML;
    elements.btnTestTor.disabled = true;
    elements.btnTestTor.innerHTML = '<span class="btn-icon">⏳</span> Testando...';

    const proxy_url = elements.stealthProxyUrl ? elements.stealthProxyUrl.value.trim() : 'socks5://127.0.0.1:9050';

    try {
      const res = await fetch('/api/stealth/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ proxy_url, timeout: 6.0 }),
      });
      const data = await res.json();

      if (data.connected) {
        showToast(data.message || 'Nó Tor conectado com sucesso!', 'success');
        if (elements.stealthIpBanner) elements.stealthIpBanner.classList.remove('hidden');
        if (elements.stealthExitIp) elements.stealthExitIp.textContent = data.exit_ip || 'IP Oculto';
        if (elements.stealthTorVerified) {
          elements.stealthTorVerified.textContent = data.is_tor ? 'Confirmado (Rede Tor)' : 'Proxy Detectado';
          elements.stealthTorVerified.style.color = '#34d399';
        }
        if (elements.stealthIndicatorDot) {
          elements.stealthIndicatorDot.className = 'stealth-pulse-indicator status-on';
        }
      } else {
        showToast(data.message || 'Não foi possível conectar ao nó Tor.', 'error');
        if (elements.stealthIndicatorDot) {
          elements.stealthIndicatorDot.className = 'stealth-pulse-indicator status-warn';
        }
      }
    } catch (err) {
      showToast(`Falha no teste: ${err.message}`, 'error');
    } finally {
      elements.btnTestTor.disabled = false;
      elements.btnTestTor.innerHTML = originalText;
    }
  }

  // --- ROTATING PROXY POOL CONTROLLER ---
  async function fetchProxyPoolStatus() {
    try {
      const res = await fetch('/api/proxy-pool/status');
      if (res.ok) {
        const cfg = await res.json();
        state.proxyPoolConfig = cfg;
        updateProxyPoolUI(cfg);
      }
    } catch (err) {
      console.warn('Erro ao consultar status proxy pool:', err);
    }
  }

  function updateProxyPoolUI(cfg) {
    if (!cfg) return;
    const isEnabled = Boolean(cfg.enabled);
    const count = (cfg.proxies && cfg.proxies.length) || cfg.active_count || 0;
    const mode = cfg.rotation_mode || 'round_robin';

    // Header badge & button pill
    if (elements.proxyPoolStatusBadge) {
      if (isEnabled) {
        elements.proxyPoolStatusBadge.textContent = 'ON';
        elements.proxyPoolStatusBadge.className = 'proxy-badge-status active';
        if (elements.btnProxyPoolModal) elements.btnProxyPoolModal.classList.add('active');
      } else {
        elements.proxyPoolStatusBadge.textContent = 'OFF';
        elements.proxyPoolStatusBadge.className = 'proxy-badge-status off';
        if (elements.btnProxyPoolModal) elements.btnProxyPoolModal.classList.remove('active');
      }
    }

    // Modal state cards
    if (elements.proxyIndicatorDot) {
      elements.proxyIndicatorDot.className = isEnabled 
        ? 'proxy-pulse-indicator status-on' 
        : 'proxy-pulse-indicator status-off';
    }

    if (elements.proxyStatusCard) {
      if (isEnabled) {
        elements.proxyStatusCard.classList.add('status-active');
      } else {
        elements.proxyStatusCard.classList.remove('status-active');
      }
    }

    if (elements.proxyCardTitle) {
      elements.proxyCardTitle.textContent = isEnabled 
        ? `Pool de Proxies ATIVO (${count} nós configurados)` 
        : 'Pool de Proxies DESLIGADO';
    }

    if (elements.proxyCardDesc) {
      if (isEnabled) {
        if (mode === 'tor_socks5') {
          elements.proxyCardDesc.textContent = 'Rota ativa via circuito Tor SOCKS5 local (127.0.0.1:9050).';
        } else if (mode === 'rotating_gateway') {
          elements.proxyCardDesc.textContent = `Rota ativa via Gateway Único Rotativo: ${cfg.gateway_url || 'não informado'}`;
        } else {
          elements.proxyCardDesc.textContent = `Rota distribuída em Round-Robin entre ${count} proxies configurados.`;
        }
      } else {
        elements.proxyCardDesc.textContent = 'Requisições saem pelo IP único da máquina atual (sujeito ao rate limit de 1.000 req/min do Kong).';
      }
    }

    // Inputs
    if (elements.proxyPoolToggleInput) {
      elements.proxyPoolToggleInput.checked = isEnabled;
    }
    if (elements.proxyRotationMode && cfg.rotation_mode) {
      elements.proxyRotationMode.value = cfg.rotation_mode;
      handleRotationModeChange();
    }
    if (elements.proxyGatewayUrl && cfg.gateway_url) {
      elements.proxyGatewayUrl.value = cfg.gateway_url;
    }
    if (elements.proxyListTextarea && cfg.proxies) {
      elements.proxyListTextarea.value = Array.isArray(cfg.proxies) ? cfg.proxies.join('\n') : String(cfg.proxies);
      updateProxyTextareaCount();
    }

    // Detected IPs / diagnostic banner
    if (cfg.detected_ips && cfg.detected_ips.length > 0 && elements.proxyDiagnosticBanner) {
      elements.proxyDiagnosticBanner.classList.remove('hidden');
      if (elements.proxyDetectedIpsList) {
        elements.proxyDetectedIpsList.textContent = cfg.detected_ips.join(', ');
      }
      if (elements.proxyTestSummary) {
        elements.proxyTestSummary.textContent = `${cfg.detected_ips.length} IPs distintos verificados e saudáveis.`;
        elements.proxyTestSummary.style.color = '#38bdf8';
      }
    }
  }

  function openProxyPoolModal() {
    if (state.proxyPoolConfig) {
      updateProxyPoolUI(state.proxyPoolConfig);
    } else {
      fetchProxyPoolStatus();
    }
    if (elements.proxyPoolModal) {
      elements.proxyPoolModal.style.display = 'flex';
    }
  }

  function closeProxyPoolModal() {
    if (elements.proxyPoolModal) {
      elements.proxyPoolModal.style.display = 'none';
    }
  }

  function handleRotationModeChange() {
    if (!elements.proxyRotationMode) return;
    const mode = elements.proxyRotationMode.value;
    if (mode === 'rotating_gateway') {
      if (elements.groupProxyGateway) elements.groupProxyGateway.style.display = 'block';
      if (elements.groupProxyList) elements.groupProxyList.style.display = 'none';
    } else if (mode === 'tor_socks5') {
      if (elements.groupProxyGateway) elements.groupProxyGateway.style.display = 'none';
      if (elements.groupProxyList) elements.groupProxyList.style.display = 'none';
    } else {
      // round_robin
      if (elements.groupProxyGateway) elements.groupProxyGateway.style.display = 'none';
      if (elements.groupProxyList) elements.groupProxyList.style.display = 'block';
    }
  }

  function updateProxyTextareaCount() {
    if (!elements.proxyListTextarea || !elements.proxyListCount) return;
    const lines = elements.proxyListTextarea.value
      .split(/[\r\n,;]+/)
      .map(s => s.trim())
      .filter(s => s.length > 0);
    elements.proxyListCount.textContent = `${lines.length} ${lines.length === 1 ? 'proxy' : 'proxies'}`;
  }

  function applyProxyPreset(preset) {
    if (preset === 'tor_daemon') {
      if (elements.proxyRotationMode) {
        elements.proxyRotationMode.value = 'tor_socks5';
        handleRotationModeChange();
      }
      showToast('Modo Tor SOCKS5 (Porta 9050) selecionado!', 'info');
    } else if (preset === 'tor_browser') {
      if (elements.proxyRotationMode) {
        elements.proxyRotationMode.value = 'round_robin';
        handleRotationModeChange();
      }
      if (elements.proxyListTextarea) {
        elements.proxyListTextarea.value = 'socks5h://127.0.0.1:9150';
        updateProxyTextareaCount();
      }
      showToast('Tor Browser (Porta 9150) preenchido!', 'info');
    } else if (preset === 'webshare_sample') {
      if (elements.proxyRotationMode) {
        elements.proxyRotationMode.value = 'rotating_gateway';
        handleRotationModeChange();
      }
      if (elements.proxyGatewayUrl) {
        elements.proxyGatewayUrl.value = 'http://usuario:senha@p.webshare.io:80';
      }
      showToast('Modelo de Gateway preenchido (insira seus dados reais)!', 'info');
    } else if (preset === 'clear_pool') {
      if (elements.proxyListTextarea) {
        elements.proxyListTextarea.value = '';
        updateProxyTextareaCount();
      }
      if (elements.proxyGatewayUrl) {
        elements.proxyGatewayUrl.value = '';
      }
      if (elements.proxyTestResultsList) {
        elements.proxyTestResultsList.innerHTML = '';
      }
      if (elements.proxyDiagnosticBanner) {
        elements.proxyDiagnosticBanner.classList.add('hidden');
      }
      showToast('Lista de proxies limpa.', 'info');
    }
  }

  async function handleSaveProxyPool(e) {
    e.preventDefault();
    const enabled = elements.proxyPoolToggleInput ? elements.proxyPoolToggleInput.checked : false;
    const rotation_mode = elements.proxyRotationMode ? elements.proxyRotationMode.value : 'round_robin';
    const gateway_url = elements.proxyGatewayUrl ? elements.proxyGatewayUrl.value.trim() : '';
    const raw_proxies = elements.proxyListTextarea ? elements.proxyListTextarea.value : '';

    const proxies = raw_proxies
      .split(/[\r\n,;]+/)
      .map(s => s.trim())
      .filter(s => s.length > 0);

    try {
      const res = await fetch('/api/proxy-pool/configure', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enabled,
          rotation_mode,
          gateway_url,
          proxies,
        }),
      });
      const data = await res.json();
      if (res.ok) {
        state.proxyPoolConfig = {
          ...state.proxyPoolConfig,
          enabled,
          rotation_mode,
          gateway_url,
          proxies,
          active_count: proxies.length,
        };
        updateProxyPoolUI(state.proxyPoolConfig);
        showToast(data.message || (enabled ? 'Pool de Proxies ativado!' : 'Pool de Proxies desativado.'), 'success');
        closeProxyPoolModal();
      } else {
        showToast(`Erro ao salvar: ${data.error || 'Falha na requisição'}`, 'error');
      }
    } catch (err) {
      showToast(`Erro ao conectar com API: ${err.message}`, 'error');
    }
  }

  async function handleTestProxyPool() {
    if (!elements.btnTestProxies) return;
    const originalText = elements.btnTestProxies.innerHTML;
    elements.btnTestProxies.disabled = true;
    elements.btnTestProxies.innerHTML = '<span class="btn-icon">⏳</span> Testando...';

    const rotation_mode = elements.proxyRotationMode ? elements.proxyRotationMode.value : 'round_robin';
    const gateway_url = elements.proxyGatewayUrl ? elements.proxyGatewayUrl.value.trim() : '';
    const raw_proxies = elements.proxyListTextarea ? elements.proxyListTextarea.value : '';
    const proxies = raw_proxies
      .split(/[\r\n,;]+/)
      .map(s => s.trim())
      .filter(s => s.length > 0);

    try {
      const res = await fetch('/api/proxy-pool/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          rotation_mode,
          gateway_url,
          proxies,
          timeout: 6.0,
        }),
      });
      const data = await res.json();

      if (elements.proxyDiagnosticBanner) elements.proxyDiagnosticBanner.classList.remove('hidden');

      if (data.success) {
        showToast(data.message || 'Proxies testados com sucesso!', 'success');
        if (elements.proxyDetectedIpsList) {
          elements.proxyDetectedIpsList.textContent = (data.detected_ips && data.detected_ips.length > 0)
            ? data.detected_ips.join(', ')
            : 'IP refletido com sucesso';
        }
        if (elements.proxyTestSummary) {
          elements.proxyTestSummary.textContent = `${data.online_count}/${data.tested_count} nós online. Latência verificada.`;
          elements.proxyTestSummary.style.color = '#38bdf8';
        }
      } else {
        showToast(data.message || 'Falha ao testar conectividade dos proxies.', 'error');
        if (elements.proxyDetectedIpsList) {
          elements.proxyDetectedIpsList.textContent = 'Nenhum';
        }
        if (elements.proxyTestSummary) {
          elements.proxyTestSummary.textContent = data.message || 'Nenhum proxy respondeu com sucesso.';
          elements.proxyTestSummary.style.color = '#f87171';
        }
      }

      // Render individual proxy breakdown
      if (elements.proxyTestResultsList && Array.isArray(data.results)) {
        let resultsHtml = '';
        data.results.forEach(r => {
          const isOnline = Boolean(r.connected);
          const badgeClass = isOnline ? 'badge-online' : 'badge-offline';
          const itemClass = isOnline ? 'online' : 'offline';
          const badgeText = isOnline ? 'ONLINE' : 'OFFLINE';
          const msg = r.message || (isOnline ? `IP: ${r.exit_ip} (${r.latency_ms}ms)` : (r.error || 'Falha de conexão'));
          resultsHtml += `
            <div class="proxy-test-item ${itemClass}">
              <div class="proxy-item-top">
                <span class="proxy-item-url">${escapeHtml(r.proxy || '')}</span>
                <span class="proxy-item-status-badge ${badgeClass}">${badgeText}</span>
              </div>
              <div class="proxy-item-msg">${escapeHtml(msg)}</div>
            </div>
          `;
        });
        elements.proxyTestResultsList.innerHTML = resultsHtml;
      }
    } catch (err) {
      showToast(`Falha no diagnóstico: ${err.message}`, 'error');
    } finally {
      elements.btnTestProxies.disabled = false;
      elements.btnTestProxies.innerHTML = originalText;
    }
  }

  // Toast Notifications
  function showToast(message, type = 'info') {
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.textContent = message;
    elements.toastContainer.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transform = 'translateY(-10px)';
      toast.style.transition = 'all 0.3s ease';
      setTimeout(() => toast.remove(), 300);
    }, 3200);
  }

  window.appendCurrentTestToDocx = async function() {
    try {
      const res = await fetch('/api/tools/stress/append-docx', { method: 'POST' });
      const data = await res.json();
      if (data.success) {
        showToast(data.message, 'success');
        alert('✅ ' + data.message);
      } else {
        showToast(data.error || 'Erro ao anexar', 'error');
        alert('⚠️ ' + (data.error || 'Nenhum teste recente encontrado para anexar.'));
      }
    } catch (e) {
      showToast('Falha na requisição: ' + e.message, 'error');
      alert('Falha na requisição: ' + e.message);
    }
  };

  // ==========================================================================
  // REA STUDIO & BINARY UPLOAD CONTROLLER
  // ==========================================================================

  function formatBytes(bytes) {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  }

  function initReaStudio() {
    if (!elements.btnSelectReaFile || !elements.reaFileInput) return;

    elements.btnSelectReaFile.addEventListener('click', () => {
      elements.reaFileInput.click();
    });

    elements.reaFileInput.addEventListener('change', (e) => {
      const files = e.target.files;
      if (files && files.length > 0) handleReaFilesSelected(Array.from(files));
    });

    if (elements.btnSelectReaFolder && elements.reaFolderInput) {
      elements.btnSelectReaFolder.addEventListener('click', () => {
        elements.reaFolderInput.click();
      });

      elements.reaFolderInput.addEventListener('change', (e) => {
        const rawFiles = e.target.files;
        if (rawFiles && rawFiles.length > 0) {
          const validFiles = Array.from(rawFiles).filter(f => !f.name.startsWith('.'));
          if (validFiles.length > 0) handleReaFilesSelected(validFiles);
        }
      });
    }

    if (elements.reaDropzone) {
      elements.reaDropzone.addEventListener('dragover', (e) => {
        e.preventDefault();
        elements.reaDropzone.classList.add('drag-over');
      });
      elements.reaDropzone.addEventListener('dragleave', (e) => {
        e.preventDefault();
        elements.reaDropzone.classList.remove('drag-over');
      });
      elements.reaDropzone.addEventListener('drop', (e) => {
        e.preventDefault();
        elements.reaDropzone.classList.remove('drag-over');
        const files = e.dataTransfer && e.dataTransfer.files;
        if (files && files.length > 0) handleReaFilesSelected(Array.from(files));
      });
    }

    if (elements.btnStartReaUpload) {
      elements.btnStartReaUpload.addEventListener('click', () => {
        if (state.selectedReaFiles && state.selectedReaFiles.length > 0) {
          uploadAndAnalyzeBinary(state.selectedReaFiles);
        }
      });
    }

    if (elements.btnCopyGeminiPrompt) {
      elements.btnCopyGeminiPrompt.addEventListener('click', copyGeminiPromptToClipboard);
    }

    if (elements.btnRedispatchGemini) {
      elements.btnRedispatchGemini.addEventListener('click', redispatchGeminiPrompt);
    }

    if (elements.btnExportReaCopy) {
      elements.btnExportReaCopy.addEventListener('click', exportReaCopyToDocuments);
    }

    if (elements.btnSidebarExportCopy) {
      elements.btnSidebarExportCopy.addEventListener('click', exportReaCopyToDocuments);
    }

    if (elements.btnTogglePromptPreview) {
      elements.btnTogglePromptPreview.addEventListener('click', () => {
        const isHidden = elements.geminiPromptPreviewDrawer.style.display === 'none';
        elements.geminiPromptPreviewDrawer.style.display = isHidden ? 'block' : 'none';
        elements.btnTogglePromptPreview.innerHTML = isHidden ? '<span>🙈</span> Ocultar Prompt' : '<span>👁️</span> Ver Prompt';
      });
    }

    if (elements.btnRefreshReaHistory) {
      elements.btnRefreshReaHistory.addEventListener('click', () => loadReaHistory(false));
    }

    if (elements.btnExpandAllSteps) {
      elements.btnExpandAllSteps.addEventListener('click', () => {
        for (let i = 1; i <= 8; i++) {
          const body = document.getElementById(`step-body-${i}`);
          const chevron = document.getElementById(`step-chevron-${i}`);
          if (body) body.style.display = 'flex';
          if (chevron) chevron.textContent = '▼';
        }
      });
    }

    if (elements.btnCollapseAllSteps) {
      elements.btnCollapseAllSteps.addEventListener('click', () => {
        for (let i = 1; i <= 8; i++) {
          const body = document.getElementById(`step-body-${i}`);
          const exp = document.getElementById(`step-exp-${i}`);
          const chevron = document.getElementById(`step-chevron-${i}`);
          if (body) body.style.display = 'none';
          if (exp) exp.style.display = 'none';
          if (chevron) chevron.textContent = '▶';
        }
      });
    }

    if (elements.btnToggleAllExplanations) {
      elements.btnToggleAllExplanations.addEventListener('click', () => {
        const boxes = document.querySelectorAll('.step-explanation-box');
        if (!boxes.length) return;
        const isHidden = boxes[0].style.display === 'none';
        boxes.forEach(b => {
          b.style.display = isHidden ? 'flex' : 'none';
        });
        elements.btnToggleAllExplanations.innerHTML = isHidden ? '<span>💡</span> Ocultar Explicações' : '<span>💡</span> Explicações Didáticas';
      });
    }

    window.jumpToConveyorStep = function (stepNum) {
      const card = document.getElementById(`step-card-${stepNum}`);
      const body = document.getElementById(`step-body-${stepNum}`);
      const chevron = document.getElementById(`step-chevron-${stepNum}`);
      if (body) body.style.display = 'flex';
      if (chevron) chevron.textContent = '▼';
      if (card) {
        card.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    };

    if (elements.btnJumpRunPipeline) {
      elements.btnJumpRunPipeline.addEventListener('click', () => {
        if (state.lastReaResult && state.lastReaResult.file_path) {
          executeReaPipeline(state.lastReaResult.file_path);
        } else {
          showToast('Nenhum arquivo ativo para re-executar a esteira.', 'error');
        }
      });
    }

    // Direct Workbench Jump Actions
    if (elements.btnJumpOpenBinary) {
      elements.btnJumpOpenBinary.addEventListener('click', () => {
        if (state.lastReaResult && state.lastReaResult.file_path) {
          jumpToWorkbenchTool('open_binary', { file_path: state.lastReaResult.file_path });
        }
      });
    }
    if (elements.btnJumpSearchStrings) {
      elements.btnJumpSearchStrings.addEventListener('click', () => {
        if (state.lastReaResult && state.lastReaResult.file_path) {
          jumpToWorkbenchTool('search_strings', { file_path: state.lastReaResult.file_path, query: '', min_length: 5 });
        }
      });
    }
    if (elements.btnJumpDetectFramework) {
      elements.btnJumpDetectFramework.addEventListener('click', () => {
        if (state.lastReaResult && state.lastReaResult.file_path) {
          jumpToWorkbenchTool('detect_framework', { target_path: state.lastReaResult.file_path });
        }
      });
    }
  }

  function handleReaFilesSelected(files) {
    if (!files || files.length === 0) return;
    state.selectedReaFiles = files;

    if (files.length === 1) {
      const file = files[0];
      if (elements.reaSelectedFileName) elements.reaSelectedFileName.textContent = file.name;
      if (elements.reaSelectedFileSize) elements.reaSelectedFileSize.textContent = `(${formatBytes(file.size)})`;
    } else {
      const totalBytes = files.reduce((acc, f) => acc + f.size, 0);
      const namesPreview = files.slice(0, 3).map(f => f.name).join(', ') + (files.length > 3 ? '...' : '');
      if (elements.reaSelectedFileName) {
        elements.reaSelectedFileName.textContent = `📦 Pacote XAPK (${files.length} arquivos: ${namesPreview})`;
      }
      if (elements.reaSelectedFileSize) {
        elements.reaSelectedFileSize.textContent = `(${formatBytes(totalBytes)} total)`;
      }
    }
    if (elements.reaSelectedFileInfo) elements.reaSelectedFileInfo.style.display = 'inline-flex';

    // Auto-start upload and analysis for immediate results
    uploadAndAnalyzeBinary(files);
  }

  function uploadAndAnalyzeBinary(filesInput) {
    if (!filesInput) return;
    const files = Array.isArray(filesInput) ? filesInput : [filesInput];
    if (files.length === 0) return;

    if (elements.reaUploadProgress) elements.reaUploadProgress.style.display = 'block';
    if (elements.reaProgressFill) elements.reaProgressFill.style.width = '0%';
    if (elements.reaProgressPercent) elements.reaProgressPercent.textContent = '0%';
    if (elements.reaProgressStatusText) {
      if (files.length > 1) {
        elements.reaProgressStatusText.textContent = `Enviando conjunto XAPK (${files.length} arquivos divididos)...`;
      } else {
        elements.reaProgressStatusText.textContent = `Enviando ${files[0].name}...`;
      }
    }

    const formData = new FormData();
    files.forEach(f => {
      formData.append('file', f, f.name);
    });

    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/rea/upload', true);

    xhr.upload.onprogress = function (e) {
      if (e.lengthComputable) {
        const pct = Math.round((e.loaded / e.total) * 100);
        if (elements.reaProgressFill) elements.reaProgressFill.style.width = pct + '%';
        if (elements.reaProgressPercent) elements.reaProgressPercent.textContent = pct + '%';
        if (pct >= 100) {
          if (elements.reaProgressStatusText) {
            elements.reaProgressStatusText.textContent = files.length > 1
              ? `Conjunto XAPK recebido! Consolidando os ${files.length} arquivos e executando esteira REA...`
              : 'Binário recebido! Executando triagem e esteira REA...';
          }
        } else {
          if (elements.reaProgressStatusText) {
            elements.reaProgressStatusText.textContent = `Enviando ${files.length > 1 ? files.length + ' arquivos' : 'arquivo'} (${pct}%)...`;
          }
        }
      }
    };

    xhr.onload = function () {
      if (elements.reaUploadProgress) elements.reaUploadProgress.style.display = 'none';

      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          const data = JSON.parse(xhr.responseText);
          if (data.error) {
            showToast('⚠️ Erro na análise: ' + data.error, 'error');
            return;
          }
          state.lastReaResult = data;
          renderReaAnalysisResults(data);
          showToast('✅ Desmonte estático concluído! Prompt despachado para o Gemini.', 'success');
        } catch (err) {
          showToast('Erro ao processar resposta: ' + err.message, 'error');
        }
      } else {
        showToast(`Falha no upload (HTTP ${xhr.status}): ${xhr.statusText}`, 'error');
      }
    };

    xhr.onerror = function () {
      if (elements.reaUploadProgress) elements.reaUploadProgress.style.display = 'none';
      showToast('Erro de rede na comunicação com o servidor REA.', 'error');
    };

    xhr.send(formData);
  }

  function renderReaAnalysisResults(data) {
    if (!elements.reaResultsContainer) return;
    if (elements.reaEmptyStage) elements.reaEmptyStage.style.display = 'none';
    elements.reaResultsContainer.style.display = 'flex';

    const verdict = data.overall_verdict || {};
    const steps = data.pipeline_steps || [];

    // 1. Verdict Banner
    if (elements.verdictScoreVal) {
      elements.verdictScoreVal.textContent = verdict.security_score !== undefined ? verdict.security_score : '100';
    }
    if (elements.verdictRiskBadge) {
      const risk = verdict.risk_level || 'CLEAN';
      elements.verdictRiskBadge.textContent = risk;
      elements.verdictRiskBadge.className = `verdict-risk-badge ${risk}`;
    }
    if (elements.verdictFileFormat) {
      elements.verdictFileFormat.textContent = data.format || 'Binário';
    }
    if (elements.verdictHeadline) {
      elements.verdictHeadline.textContent = `Esteira REA Concluída: ${data.file_name || 'Amostra'}`;
    }
    if (elements.verdictSummaryText) {
      elements.verdictSummaryText.textContent = verdict.summary || 'Todas as etapas da esteira de engenharia reversa foram executadas com sucesso.';
    }
    if (elements.verdictCriticalCount) {
      elements.verdictCriticalCount.textContent = verdict.critical_issues || 0;
    }
    if (elements.verdictWarningCount) {
      elements.verdictWarningCount.textContent = verdict.warnings || 0;
    }
    if (elements.verdictGeminiStatus) {
      elements.verdictGeminiStatus.textContent = data.gemini_dispatched ? 'Conectado ✨' : 'Pronto 📋';
    }

    // 2. Gemini Integration Banner
    if (elements.geminiPromptText) {
      elements.geminiPromptText.textContent = data.prompt || data.generated_prompt || 'Prompt indisponível';
    }
    if (data.gemini_dispatched) {
      if (elements.geminiStatusTag) {
        elements.geminiStatusTag.innerHTML = '<span class="badge-dot pulse-green"></span><span>ENVIADO AO VS CODE GEMINI</span>';
      }
      if (elements.geminiBannerTitle) {
        elements.geminiBannerTitle.textContent = `Sessão Ativa (${(data.conversation_id || '').substring(0, 8)}...)`;
      }
      if (elements.geminiBannerDesc) {
        elements.geminiBannerDesc.textContent = 'O dossiê consolidado foi entregue à sessão ativa do Gemini no VS Code.';
      }
    } else {
      if (elements.geminiStatusTag) {
        elements.geminiStatusTag.innerHTML = '<span class="badge-dot" style="background:#94a3b8;"></span><span>PRONTO PARA CÓPIA</span>';
      }
      if (elements.geminiBannerTitle) {
        elements.geminiBannerTitle.textContent = 'Dossiê Gerado Localmente';
      }
      if (elements.geminiBannerDesc) {
        elements.geminiBannerDesc.textContent = 'Copie o prompt ou clique em Reenviar para transmitir ao VS Code.';
      }
    }

    // 2.5. Interactive 1..8 Stepper Pills Bar
    const SHORT_STEP_NAMES = {
      1: 'Ingestão',
      2: 'Formato/Splits',
      3: 'Stack',
      4: 'Segurança',
      5: 'APIs',
      6: 'IOCs',
      7: 'Assembly',
      8: 'Copiloto IA',
    };
    if (elements.conveyorStepperPills) {
      elements.conveyorStepperPills.innerHTML = steps.map(s => `
        <button type="button" class="stepper-jump-pill status-${s.status || 'success'}" onclick="window.jumpToConveyorStep(${s.step})" title="Ir para Etapa ${s.step}: ${escapeHtml(s.name)}">
          <span class="pill-num">${s.step}</span>
          <span>${SHORT_STEP_NAMES[s.step] || ('Etapa ' + s.step)}</span>
        </button>
      `).join('');
    }

    // 3. Render 8-Step Conveyor Stepper
    if (elements.conveyorStepsList) {
      let stepsHtml = '';
      steps.forEach(s => {
        const statusClass = `status-${s.status || 'success'}`;
        const statusLabel = s.status === 'danger' ? 'Crítico' : (s.status === 'warning' ? 'Atenção' : 'Concluído');
        const bodyContent = renderStepTechnicalBody(s);

        stepsHtml += `
          <div class="conveyor-step-card ${statusClass}" id="step-card-${s.step}">
            <div class="step-card-header" onclick="window.toggleStepCard(${s.step})">
              <div class="step-header-left">
                <div class="step-number-bubble">${s.step}</div>
                <div class="step-title-group">
                  <span class="step-title-icon">${s.icon || '⚙️'}</span>
                  <span class="step-title-text">${escapeHtml(s.name)}</span>
                  <span class="step-badge-pill">${escapeHtml(s.badge || '')}</span>
                </div>
              </div>
              <div class="step-header-right">
                <span class="step-status-tag ${s.status}">${statusLabel}</span>
                <span class="step-toggle-icon" id="step-chevron-${s.step}">▼</span>
              </div>
            </div>

            <!-- Explicação Didática da Etapa -->
            <div class="step-explanation-box" id="step-exp-${s.step}">
              <span class="explanation-icon">💡</span>
              <div class="explanation-content">
                <strong>Como funciona esta etapa:</strong> ${escapeHtml(s.explanation || '')}
              </div>
            </div>

            <!-- Dados Técnicos Detalhados -->
            <div class="step-body-container" id="step-body-${s.step}">
              ${bodyContent}
            </div>
          </div>
        `;
      });

      elements.conveyorStepsList.innerHTML = stepsHtml;
    }

    loadReaHistory(false);
  }

  function renderStepTechnicalBody(step) {
    const d = step.data || {};
    let html = '';

    // Step 1: Ingestão, Hashes e Entropia
    if (step.id === 'triage_integrity') {
      const hashes = d.hashes || {};
      const alerts = d.alerts || [];
      const ent = d.entropy || 0.0;
      const entPct = Math.min(100, Math.round((ent / 8.0) * 100));

      html += `
        <div class="step-data-grid">
          <div class="step-data-item">
            <span class="step-data-label">Arquivo & Tamanho</span>
            <span class="step-data-val">${escapeHtml(d.file_name || '')} (${escapeHtml(d.file_size_human || '')})</span>
          </div>
          <div class="step-data-item">
            <span class="step-data-label">Entropia de Shannon (0 a 8.0)</span>
            <span class="step-data-val">${ent.toFixed(4)} / 8.0000 — ${escapeHtml(d.entropy_assessment || '')}</span>
          </div>
        </div>
        <div class="entropy-meter-wrapper" style="margin-top: 4px;">
          <div class="entropy-meter-bar" style="width: ${entPct}%; background: ${ent > 7.1 ? 'linear-gradient(90deg, #f59e0b, #ef4444)' : (ent > 6.0 ? 'linear-gradient(90deg, #10b981, #f59e0b)' : '#10b981')};"></div>
        </div>
        <div class="rea-hashes-box" style="margin-top: 6px;">
          <div class="hash-row"><span class="hash-label">SHA-256:</span><span class="hash-val">${escapeHtml(hashes.sha256 || 'N/A')}</span></div>
          <div class="hash-row"><span class="hash-label">MD5:</span><span class="hash-val">${escapeHtml(hashes.md5 || 'N/A')}</span></div>
          <div class="hash-row"><span class="hash-label">SHA-1:</span><span class="hash-val">${escapeHtml(hashes.sha1 || 'N/A')}</span></div>
        </div>
      `;

      if (alerts.length > 0) {
        alerts.forEach(a => {
          const isInfo = a.startsWith('Pacote XAPK') || a.includes('unificados') || a.includes('unidos');
          html += `<div style="color: ${isInfo ? '#38bdf8' : '#f87171'}; font-size: 11.5px; margin-top: 4px;">${isInfo ? '📦' : '⚠️'} <strong>${isInfo ? 'Consolidação XAPK:' : 'Alerta de Packer:'}</strong> ${escapeHtml(a)}</div>`;
        });
      }
    }

    // Step 2: Formato e Arquitetura
    else if (step.id === 'format_arch' || step.id === 'format_architecture') {
      const isSplit = d.is_split_bundle || (d.splits_detail && d.splits_detail.length > 0);
      html += `
        <div class="step-data-grid">
          <div class="step-data-item">
            <span class="step-data-label">Formato Executável</span>
            <span class="step-data-val" style="color: #38bdf8;">${escapeHtml(d.format || '')} — ${escapeHtml(d.description || '')}</span>
          </div>
          <div class="step-data-item">
            <span class="step-data-label">Arquitetura de CPU & Bitness</span>
            <span class="step-data-val">${escapeHtml(d.architecture || '')} (${d.bits || 32}-bit)</span>
          </div>
          ${isSplit ? `
            <div class="step-data-item">
              <span class="step-data-label">Split APK Base (Principal)</span>
              <span class="step-data-val" style="color: #34d399;">⭐ ${escapeHtml(d.base_split_name || 'base.apk')}</span>
            </div>
            <div class="step-data-item">
              <span class="step-data-label">Arquivos Unidos na Esteira</span>
              <span class="step-data-val" style="color: #a78bfa;">${d.total_splits_joined || d.splits_detail.length} splits unidos em análise única</span>
            </div>
          ` : `
            <div class="step-data-item">
              <span class="step-data-label">Endereço de Ponto de Entrada</span>
              <span class="step-data-val" style="color: #a78bfa;">${d.entry_point_hex ? escapeHtml(d.entry_point_hex) : 'Padrão / Desconhecido'}</span>
            </div>
            <div class="step-data-item">
              <span class="step-data-label">Total de Seções / Componentes</span>
              <span class="step-data-val">${d.sections_count || d.total_components || 0}</span>
            </div>
          `}
        </div>
      `;

      if (isSplit && d.splits_detail && d.splits_detail.length > 0) {
        html += `
          <div class="xapk-splits-box" style="margin-top: 10px; background: rgba(15, 23, 42, 0.65); border: 1px solid rgba(56, 189, 248, 0.25); border-radius: 6px; padding: 10px;">
            <div style="font-size: 11.5px; font-weight: 700; color: #38bdf8; margin-bottom: 8px; display: flex; align-items: center; justify-content: space-between;">
              <span>📦 Composição do Pacote XAPK (${d.splits_detail.length} Arquivos Unidos)</span>
              <span class="flag-badge safe" style="font-size: 10px;">União Automática na Esteira</span>
            </div>
            <div style="display: flex; flex-direction: column; gap: 5px;">
        `;
        d.splits_detail.forEach(s => {
          const isBase = s.is_base || s.filename.toLowerCase().includes('base');
          html += `
            <div style="display: flex; align-items: center; justify-content: space-between; background: rgba(30, 41, 59, 0.5); padding: 6px 10px; border-radius: 4px; font-size: 11.5px;">
              <div style="display: flex; align-items: center; gap: 6px;">
                <span style="font-weight: 600; color: ${isBase ? '#38bdf8' : '#e2e8f0'};">
                  ${isBase ? '⭐ ' : '📄 '}${escapeHtml(s.filename)}
                </span>
                <span style="color: #94a3b8; font-size: 10.5px;">(${escapeHtml(s.description || s.role)})</span>
              </div>
              <div style="display: flex; gap: 6px; align-items: center;">
                ${s.native_abis && s.native_abis.length > 0 ? `<span class="flag-badge" style="background: rgba(168, 85, 247, 0.2); color: #c084fc; font-size: 10px;">${escapeHtml(s.native_abis.join(', '))}</span>` : ''}
                ${s.dex_count > 0 ? `<span class="flag-badge" style="background: rgba(16, 185, 129, 0.2); color: #34d399; font-size: 10px;">${s.dex_count} DEX</span>` : ''}
                <span class="format-pill" style="font-size: 10px;">${escapeHtml(s.role)}</span>
              </div>
            </div>
          `;
        });
        html += `
            </div>
          </div>
        `;
      }
    }

    // Step 3: Stack & Framework
    else if (step.id === 'stack_runtime') {
      const findings = d.all_findings || [];
      const workflows = d.recommended_workflows || [];

      if (findings.length > 0) {
        html += '<div style="display: flex; flex-direction: column; gap: 6px;">';
        findings.forEach(f => {
          html += `
            <div class="framework-item-card">
              <div class="framework-item-title">
                <span>${escapeHtml(f.framework || '')}</span>
                <span class="format-pill">${escapeHtml(f.confidence || 'Alta')} Confiança</span>
              </div>
              <div class="framework-item-desc">${escapeHtml(f.details || '')}</div>
            </div>
          `;
        });
        html += '</div>';
      } else {
        html += '<div style="color: var(--text-muted); font-style: italic; font-size: 12px;">Binário nativo padrão ou empacotado sem marcadores de frameworks de terceiros.</div>';
      }

      if (workflows.length > 0) {
        html += '<div style="margin-top: 8px; font-weight: 700; color: #cbd5e1; font-size: 12px;">Roteiro Ótimo de Desmonte Recomendado:</div>';
        workflows.forEach(w => {
          html += `<div class="framework-item-advice">➡️ ${escapeHtml(w)}</div>`;
        });
      }
    }

    // Step 4: Mitigações e Permissões
    else if (step.id === 'security_mitigations' || step.id === 'security_posture') {
      const isAndroid = d.permissions || d.security_flags || (d.target_type && d.target_type.includes('Android')) || d.apk;
      const pe = d.pe || (d.target_type && d.target_type.includes('PE') ? d : null);
      const elf = d.elf || (d.target_type && d.target_type.includes('ELF') ? d : null);

      if (isAndroid) {
        const secFlags = d.security_flags || (d.apk && d.apk.manifest ? d.apk.manifest.security_flags : {}) || {};
        const perms = d.permissions || (d.apk && d.apk.manifest ? d.apk.manifest.permissions : []) || [];
        const pkgName = d.package_name || (d.apk && d.apk.manifest ? d.apk.manifest.package_name : 'Desconhecido');
        const dexCount = d.dex_files_count || (d.apk ? d.apk.dex_count : 1);
        const dexSizeMb = d.dex_total_size_mb || (d.apk ? d.apk.dex_size_mb : 0);
        const abis = d.native_libraries_abis || [];

        html += '<div class="sec-flags-row">';
        html += secFlags.debuggable ? '<span class="flag-badge danger">⚠️ debuggable = true</span>' : '<span class="flag-badge safe">🛡️ debuggable = false</span>';
        html += secFlags.usesCleartextTraffic ? '<span class="flag-badge danger">⚠️ Cleartext Traffic Ativo (HTTP)</span>' : '<span class="flag-badge safe">🛡️ Cleartext Desativado</span>';
        html += secFlags.allowBackup ? '<span class="flag-badge danger">⚠️ allowBackup = true</span>' : '<span class="flag-badge safe">🛡️ allowBackup = false</span>';
        if (d.is_split_bundle) {
          html += `<span class="flag-badge" style="background: rgba(56, 189, 248, 0.2); color: #38bdf8;">📦 ${d.total_splits_joined} Splits Consolidados</span>`;
        }
        html += '</div>';

        html += `
          <div class="step-data-grid" style="margin: 6px 0;">
            <div class="step-data-item"><span class="step-data-label">Pacote Android</span><span class="step-data-val" style="color: #60a5fa;">${escapeHtml(pkgName)}</span></div>
            <div class="step-data-item"><span class="step-data-label">Bytecode DEX Unificado</span><span class="step-data-val">${dexCount} DEX (${dexSizeMb} MB)</span></div>
            ${abis.length > 0 ? `<div class="step-data-item"><span class="step-data-label">ABIs Nativas (.so)</span><span class="step-data-val" style="color: #c084fc;">${escapeHtml(abis.join(', '))}</span></div>` : ''}
          </div>
        `;

        if (d.summary) {
          html += `<div style="font-size: 11px; color: #94a3b8; margin: 4px 0 8px 0; background: rgba(30, 41, 59, 0.4); padding: 6px 8px; border-radius: 4px;">ℹ️ ${escapeHtml(d.summary)}</div>`;
        }

        if (perms.length > 0) {
          html += `<div style="font-weight: 700; color: #cbd5e1; margin: 8px 0 4px 0; font-size: 12px;">Permissões Declaradas (${perms.length}):</div>`;
          html += '<div class="perm-chips-grid">';
          perms.forEach(p => {
            html += `
              <div class="perm-chip ${p.risk || 'STANDARD'}">
                <span class="perm-chip-name">${escapeHtml(p.permission || '')}</span>
                <span class="perm-chip-desc">${escapeHtml(p.description || '')} (${escapeHtml(p.category || '')})</span>
              </div>
            `;
          });
          html += '</div>';
        }
      } else if (pe) {
        const mit = pe.mitigations || pe.security_mitigations || {};
        html += '<div class="sec-flags-row">';
        html += mit.aslr ? '<span class="flag-badge safe">🛡️ ASLR Habilitado</span>' : '<span class="flag-badge danger">⚠️ Sem ASLR</span>';
        html += mit.dep_nx ? '<span class="flag-badge safe">🛡️ DEP/NX Ativo</span>' : '<span class="flag-badge danger">⚠️ Sem DEP/NX</span>';
        html += mit.cfg ? '<span class="flag-badge safe">🛡️ Control Flow Guard</span>' : '<span class="flag-badge danger">⚠️ Sem CFG</span>';
        html += mit.authenticode_signed ? '<span class="flag-badge safe">🛡️ Assinado Digitalmente</span>' : '<span class="flag-badge danger">⚠️ Binário Não Assinado</span>';
        html += '</div>';

        if (pe.suspicious_sections && pe.suspicious_sections.length > 0) {
          html += '<div style="color: #f87171; font-weight: 700; margin-top: 6px; font-size: 12px;">Seções com Anomalias Críticas (W^X / Alta Entropia):</div>';
          pe.suspicious_sections.forEach(s => {
            html += `<div style="color: #fca5a5; font-size: 11.5px; margin: 2px 0;">• Seção <strong>${escapeHtml(s.section)}</strong>: ${escapeHtml((s.anomalies || []).join('; '))} (Entropia: ${s.entropy})</div>`;
          });
        }
      } else if (elf) {
        const mit = elf.mitigations || {};
        html += '<div class="sec-flags-row">';
        html += mit.nx ? '<span class="flag-badge safe">🛡️ NX Stack Ativo</span>' : '<span class="flag-badge danger">⚠️ Sem NX</span>';
        html += mit.pie ? '<span class="flag-badge safe">🛡️ PIE Habilitado</span>' : '<span class="flag-badge danger">⚠️ Sem PIE</span>';
        html += mit.relro ? '<span class="flag-badge safe">🛡️ RELRO Ativo</span>' : '<span class="flag-badge danger">⚠️ Sem RELRO</span>';
        html += '</div>';
      } else {
        html += '<div style="color: var(--text-muted); font-size: 12px;">Postura padrão avaliada sem violações declarativas.</div>';
      }
    }

    // Step 5: APIs Sensíveis
    else if (step.id === 'sensitive_apis' || step.id === 'api_surface') {
      const flagged = d.flagged_apis_by_category || d.flagged_apis || {};
      const nativeImports = d.native_imports || [];
      const keys = Object.keys(flagged);

      if (keys.length > 0) {
        html += '<div style="display: flex; flex-direction: column; gap: 8px;">';
        keys.forEach(k => {
          const apis = flagged[k] || [];
          html += `
            <div>
              <span style="font-size: 11.5px; font-weight: 700; color: #fdba74;">${escapeHtml(k)}:</span>
              <div class="ioc-tags-grid" style="margin-top: 4px;">
                ${apis.map(api => `<span class="ioc-tag cmd">⚡ ${escapeHtml(api)}</span>`).join('')}
              </div>
            </div>
          `;
        });
        html += '</div>';
      } else if (nativeImports.length > 0) {
        html += `
          <div style="font-size: 11.5px; color: #cbd5e1; margin-bottom: 4px;"><strong>Chamadas Nativas (.so) Identificadas:</strong></div>
          <div class="ioc-tags-grid">
            ${nativeImports.slice(0, 15).map(imp => `<span class="ioc-tag">${escapeHtml(imp)}</span>`).join('')}
          </div>
        `;
      } else {
        html += '<div style="color: var(--text-muted); font-size: 12px; font-style: italic;">Nenhuma API sensível de alto risco (injeção, shell ou C2) detectada na tabela estática.</div>';
      }
    }

    // Step 6: Strings & IOCs
    else if (step.id === 'strings_iocs' || step.id === 'string_intelligence') {
      const urls = d.urls || [];
      const ips = d.ipv4 || d.ips || [];
      const paths = d.windows_paths || d.paths || [];
      const cmds = d.suspicious_commands || [];
      const regKeys = d.registry_keys || [];

      let hasIocs = false;
      if (urls.length > 0) {
        hasIocs = true;
        html += `<div style="font-size: 11.5px; font-weight: 700; color: #93c5fd; margin-bottom: 4px;">URLs / Endpoints (${urls.length}):</div>`;
        html += '<div class="ioc-tags-grid" style="margin-bottom: 8px;">';
        urls.slice(0, 12).forEach(u => {
          html += `<span class="ioc-tag url" title="${escapeHtml(u)}">🔗 ${escapeHtml(u)}</span>`;
        });
        html += '</div>';
      }

      if (ips.length > 0) {
        hasIocs = true;
        html += `<div style="font-size: 11.5px; font-weight: 700; color: #fdba74; margin-bottom: 4px;">Endereços IPv4 (${ips.length}):</div>`;
        html += '<div class="ioc-tags-grid" style="margin-bottom: 8px;">';
        ips.slice(0, 8).forEach(ip => {
          html += `<span class="ioc-tag ip">📡 ${escapeHtml(ip)}</span>`;
        });
        html += '</div>';
      }

      if (cmds.length > 0) {
        hasIocs = true;
        html += `<div style="font-size: 11.5px; font-weight: 700; color: #f87171; margin-bottom: 4px;">Comandos de Shell / Script (${cmds.length}):</div>`;
        html += '<div class="ioc-tags-grid" style="margin-bottom: 8px;">';
        cmds.slice(0, 8).forEach(c => {
          html += `<span class="ioc-tag cmd">⚠️ ${escapeHtml(c)}</span>`;
        });
        html += '</div>';
      }

      if (paths.length > 0) {
        hasIocs = true;
        html += `<div style="font-size: 11.5px; font-weight: 700; color: #c4b5fd; margin-bottom: 4px;">Caminhos de Arquivo (${paths.length}):</div>`;
        html += '<div class="ioc-tags-grid" style="margin-bottom: 8px;">';
        paths.slice(0, 8).forEach(p => {
          html += `<span class="ioc-tag path">📁 ${escapeHtml(p)}</span>`;
        });
        html += '</div>';
      }

      if (regKeys.length > 0) {
        hasIocs = true;
        html += `<div style="font-size: 11.5px; font-weight: 700; color: #a78bfa; margin-bottom: 4px;">Chaves de Registro Windows (${regKeys.length}):</div>`;
        html += '<div class="ioc-tags-grid">';
        regKeys.slice(0, 8).forEach(rk => {
          html += `<span class="ioc-tag key">🔑 ${escapeHtml(rk)}</span>`;
        });
        html += '</div>';
      }

      if (!hasIocs) {
        html += '<div style="color: var(--text-muted); font-size: 12px; font-style: italic;">Nenhum IOC de rede ou caminho de sistema suspeito foi descoberto nas strings legíveis.</div>';
      }
    }

    // Step 7: Desmonte Estático (Capstone)
    else if (step.id === 'entry_disassembly') {
      const instrs = d.instructions || [];
      if (instrs.length > 0) {
        html += `
          <div style="font-size: 11.5px; color: #cbd5e1; margin-bottom: 4px;">
            Desmonte do Ponto de Entrada (Offset: <strong>${escapeHtml(d.disassembled_address || '0x0')}</strong>, Engine: <strong>${escapeHtml(d.engine || 'Capstone')}</strong>):
          </div>
          <div class="assembly-box">
        `;
        instrs.slice(0, 20).forEach(ins => {
          html += `
            <div class="asm-row">
              <span class="asm-addr">${escapeHtml(ins.address || '')}</span>
              <span class="asm-bytes">${escapeHtml(ins.bytes || '')}</span>
              <span class="asm-mnemonic">${escapeHtml(ins.mnemonic || '')}</span>
              <span class="asm-operands">${escapeHtml(ins.op_str || '')}</span>
            </div>
          `;
        });
        html += '</div>';
      } else {
        html += `<div style="color: var(--text-muted); font-size: 12px; font-style: italic;">${escapeHtml(d.note || 'Desmonte nativo não aplicável para este formato em bytecode de alto nível.')}</div>`;
      }
    }

    // Step 8: Copiloto Gemini
    else if (step.id === 'gemini_copilot') {
      html += `
        <div class="step-data-grid">
          <div class="step-data-item">
            <span class="step-data-label">Transmissão para Fila VS Code</span>
            <span class="step-data-val" style="color: #34d399;">${d.gemini_dispatched ? '✅ Entregue com Sucesso' : 'Pronto para Cópia'}</span>
          </div>
          <div class="step-data-item">
            <span class="step-data-label">Sessão / ID de Conversa</span>
            <span class="step-data-val" style="color: #818cf8;">${escapeHtml(d.conversation_id || 'Ativa')}</span>
          </div>
        </div>
        <div style="margin-top: 8px;">
          <div style="font-size: 11.5px; font-weight: 700; color: #94a3b8; margin-bottom: 4px;">Prévia do Dossiê Formatado para IA:</div>
          <pre class="gemini-prompt-code" style="max-height: 120px;">${escapeHtml(d.prompt_preview || '')}</pre>
        </div>
      `;
    }

    return html;
  }

  window.toggleStepCard = function(stepNum) {
    const body = document.getElementById(`step-body-${stepNum}`);
    const exp = document.getElementById(`step-exp-${stepNum}`);
    const chevron = document.getElementById(`step-chevron-${stepNum}`);
    if (!body) return;

    const isCollapsed = body.style.display === 'none';
    body.style.display = isCollapsed ? 'flex' : 'none';
    if (exp) exp.style.display = isCollapsed ? 'flex' : 'none';
    if (chevron) {
      chevron.textContent = isCollapsed ? '▼' : '▶';
    }
  };

  async function executeReaPipeline(filePath, dispatchGemini = true) {
    if (!filePath) return;

    if (elements.reaUploadProgress) elements.reaUploadProgress.style.display = 'block';
    if (elements.reaProgressFill) elements.reaProgressFill.style.width = '50%';
    if (elements.reaProgressPercent) elements.reaProgressPercent.textContent = '50%';
    if (elements.reaProgressStatusText) {
      elements.reaProgressStatusText.textContent = `Executando Esteira Unificada REA (8 etapas) em ${filePath}...`;
    }

    try {
      const res = await fetch('/api/rea/pipeline', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          file_path: filePath,
          extract_strings: true,
          disassemble_entry: true,
          dispatch_to_gemini: dispatchGemini,
        }),
      });

      if (elements.reaUploadProgress) elements.reaUploadProgress.style.display = 'none';

      const data = await res.json();
      if (data.error) {
        showToast('⚠️ Erro na esteira REA: ' + data.error, 'error');
        return;
      }

      state.lastReaResult = data;
      renderReaAnalysisResults(data);
      if (dispatchGemini) {
        showToast('✅ Esteira REA executada com sucesso! 8 etapas concluídas.', 'success');
      }
    } catch (e) {
      if (elements.reaUploadProgress) elements.reaUploadProgress.style.display = 'none';
      showToast('Erro de comunicação na esteira REA: ' + e.message, 'error');
    }
  }

  async function loadReaHistory(autoLoadLatest = false) {
    if (!elements.reaRecentChipsList) return;
    try {
      const res = await fetch('/api/rea/history');
      const data = await res.json();
      const uploads = data.uploads || [];
      if (uploads.length === 0) {
        elements.reaRecentChipsList.innerHTML = '<span class="recent-placeholder">Nenhuma amostra enviada ainda. Faça o primeiro upload acima!</span>';
        if (!state.lastReaResult && elements.reaEmptyStage) {
          elements.reaEmptyStage.style.display = 'flex';
        }
        return;
      }

      let html = '';
      uploads.slice(0, 15).forEach(item => {
        const displayName = item.name.startsWith('📦') ? item.name : `📄 ${item.name}`;
        html += `
          <div class="recent-chip" title="Caminho: ${escapeHtml(item.path)}" onclick="window.loadRecentReaSample('${escapeHtml(item.path)}', '${escapeHtml(item.name)}')">
            <span style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(displayName)}</span>
            <span style="opacity: 0.7; font-size: 10px; flex-shrink: 0;">${escapeHtml(item.size_human)}</span>
          </div>
        `;
      });
      elements.reaRecentChipsList.innerHTML = html;

      if (autoLoadLatest && !state.lastReaResult && uploads.length > 0) {
        executeReaPipeline(uploads[0].path, false);
      }
    } catch (e) {
      console.warn('Falha ao carregar histórico REA:', e);
    }
  }

  window.loadRecentReaSample = function (filePath, fileName) {
    executeReaPipeline(filePath);
    showToast(`⚙️ Executando esteira REA completa em ${fileName}...`, 'success');
  };

  function jumpToWorkbenchTool(toolName, params) {
    switchView('workbench');
    const tool = state.tools.find(t => t.name === toolName);
    if (tool) {
      selectTool(tool);
      setTimeout(() => {
        applyPayloadToForm(params, 'Amostra REA');
      }, 100);
    }
  }

  function copyGeminiPromptToClipboard() {
    if (!state.lastReaResult || !state.lastReaResult.prompt) {
      showToast('Nenhum prompt disponível para copiar.', 'error');
      return;
    }
    navigator.clipboard.writeText(state.lastReaResult.prompt)
      .then(() => {
        showToast('📋 Prompt copiado com sucesso! Cole na sessão do Gemini no VS Code.', 'success');
      })
      .catch(err => {
        showToast('Falha ao copiar: ' + err.message, 'error');
      });
  }

  async function redispatchGeminiPrompt() {
    if (!state.lastReaResult || !state.lastReaResult.prompt) {
      showToast('Nenhum prompt disponível para reenviar.', 'error');
      return;
    }
    try {
      showToast('🚀 Transmitindo prompt para a sessão do VS Code...', 'info');
      const res = await fetch('/api/rea/dispatch-prompt', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          prompt: state.lastReaResult.prompt,
          title: `Reenvio REA: ${state.lastReaResult.file_name}`,
          file_path: state.lastReaResult.file_path,
        }),
      });
      const data = await res.json();
      if (data.success) {
        showToast('✅ Prompt entregue com sucesso à sessão ativa do Gemini!', 'success');
        if (elements.geminiStatusTag) {
          elements.geminiStatusTag.innerHTML = '<span class="badge-dot pulse-green"></span><span>PROMPT REENVIADO PARA O VS CODE GEMINI COM SUCESSO</span>';
        }
      } else {
        showToast('⚠️ Falha ao entregar: ' + (data.error || 'Erro desconhecido'), 'error');
      }
    } catch (e) {
      showToast('Erro de conexão ao despachar prompt: ' + e.message, 'error');
    }
  }

  async function exportReaCopyToDocuments() {
    const filePath = state.lastReaResult && state.lastReaResult.file_path;
    if (!filePath) {
      showToast('Selecione ou carregue uma amostra na esteira REA primeiro.', 'error');
      return;
    }

    const origToolbarHtml = elements.btnExportReaCopy ? elements.btnExportReaCopy.innerHTML : '';
    const origSidebarHtml = elements.btnSidebarExportCopy ? elements.btnSidebarExportCopy.innerHTML : '';
    if (elements.btnExportReaCopy) {
      elements.btnExportReaCopy.disabled = true;
      elements.btnExportReaCopy.innerHTML = '<span>⏳</span> Criando Cópia & Projeto em Documentos...';
    }
    if (elements.btnSidebarExportCopy) {
      elements.btnSidebarExportCopy.disabled = true;
      elements.btnSidebarExportCopy.innerHTML = '<span>⏳</span> Gerando Pasta em Documentos...';
    }

    showToast('📦 Gerando cópia pronta unificada, código reconstruído e documentação em ~/Documentos...', 'info');

    try {
      const res = await fetch('/api/rea/export-copy', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          file_path: filePath,
          open_folder: true,
        }),
      });
      const data = await res.json();
      if (data.error) {
        showToast('⚠️ Erro ao exportar cópia: ' + data.error, 'error');
        return;
      }

      state.lastExportedCopy = data;
      renderExportedCopyDrawer(data);
      showToast(`✅ Pasta criada em Documentos/${data.project_name} (${data.total_files_created} arquivos)!`, 'success');
    } catch (e) {
      showToast('Erro ao criar cópia em Documentos: ' + e.message, 'error');
    } finally {
      if (elements.btnExportReaCopy) {
        elements.btnExportReaCopy.disabled = false;
        elements.btnExportReaCopy.innerHTML = origToolbarHtml;
      }
      if (elements.btnSidebarExportCopy) {
        elements.btnSidebarExportCopy.disabled = false;
        elements.btnSidebarExportCopy.innerHTML = origSidebarHtml;
      }
    }
  }

  function renderExportedCopyDrawer(data) {
    if (!elements.reaExportCopyDrawer) return;
    elements.reaExportCopyDrawer.style.display = 'flex';

    const files = data.files_created || [];
    const copyFiles = files.filter(f => f.startsWith('1_COPIA_PRONTA/'));
    const codeFiles = files.filter(f => f.startsWith('2_CODIGO_FONTE_RECONSTRUIDO/'));
    const libFiles = files.filter(f => f.startsWith('3_BIBLIOTECAS_E_RECURSOS_EXTRAIDOS/'));

    elements.reaExportCopyDrawer.innerHTML = `
      <div class="export-drawer-header">
        <div class="export-drawer-title">
          <span>✅</span>
          <span>Cópia Pronta &amp; Projeto Reconstruído Criados em Documentos!</span>
          <span class="flag-badge safe">${data.total_files_created || files.length} Arquivos Gerados</span>
        </div>
        <div style="display: flex; gap: 6px; align-items: center;">
          <button type="button" class="btn-secondary btn-xs" onclick="navigator.clipboard.writeText('${escapeHtml(data.project_dir || '')}').then(() => alert('Caminho copiado: ${escapeHtml(data.project_dir || '')}'))">
            <span>📋</span> Copiar Caminho da Pasta
          </button>
          <button type="button" class="btn-primary btn-xs" onclick="window.dispatchExportedFolderToGemini()">
            <span>✨</span> Enviar Pasta Criada ao VS Code Gemini
          </button>
          <button type="button" class="btn-secondary btn-xs" onclick="document.getElementById('rea-export-copy-drawer').style.display='none'">
            <span>✖</span> Fechar
          </button>
        </div>
      </div>

      <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap;">
        <span style="font-size: 11.5px; color: #cbd5e1; font-weight: 700;">📂 Pasta Aberta em Documentos:</span>
        <span class="export-path-pill">${escapeHtml(data.project_dir || '')}</span>
        ${data.merged_apk_path ? `<span class="flag-badge" style="background: rgba(56, 189, 248, 0.2); color: #38bdf8;">⭐ APK Universal Unificado Gerado</span>` : ''}
      </div>

      <div class="export-folders-grid">
        <div class="export-folder-box">
          <h5>📦 1_COPIA_PRONTA (${copyFiles.length} arquivos)</h5>
          <p>
            ${data.merged_apk_path
              ? `Contém o <strong>APK Unificado Pronto</strong> (<code>${escapeHtml(data.merged_apk_path.split('/').pop())}</code>) fundindo todos os splits + pasta <code>splits_originais/</code>.`
              : `Contém a cópia pronta integral do executável/binário analisado.`}
          </p>
          <div style="font-family: var(--font-mono); font-size: 10.5px; color: #a7f3d0; max-height: 90px; overflow-y: auto; margin-top: 4px;">
            ${copyFiles.map(f => `• ${escapeHtml(f.replace('1_COPIA_PRONTA/', ''))}`).join('<br>')}
          </div>
        </div>

        <div class="export-folder-box">
          <h5>💻 2_CODIGO_FONTE_RECONSTRUIDO (${codeFiles.length} arquivos)</h5>
          <p>
            <strong>${data.classes_reconstructed_count || 0} classes</strong> reconstruídas do DEX + <strong>${data.jni_functions_extracted_count || 0} funções JNI C++</strong> desmontadas em ARM64/x86, Manifesto e scripts de build.
          </p>
          <div style="font-family: var(--font-mono); font-size: 10.5px; color: #93c5fd; max-height: 90px; overflow-y: auto; margin-top: 4px;">
            ${codeFiles.map(f => `• ${escapeHtml(f.replace('2_CODIGO_FONTE_RECONSTRUIDO/', ''))}`).join('<br>')}
          </div>
        </div>

        <div class="export-folder-box">
          <h5>🧬 3_BIBLIOTECAS_E_RECURSOS_EXTRAIDOS (${libFiles.length} arquivos)</h5>
          <p>
            Bibliotecas nativas <code>.so</code> extraídas, bytecode <code>classes.dex</code>, bancos SoundFont <code>.sf2</code>, presets JSON e dossiê técnico.
          </p>
          <div style="font-family: var(--font-mono); font-size: 10.5px; color: #c4b5fd; max-height: 90px; overflow-y: auto; margin-top: 4px;">
            ${libFiles.slice(0, 15).map(f => `• ${escapeHtml(f.replace('3_BIBLIOTECAS_E_RECURSOS_EXTRAIDOS/', ''))}`).join('<br>')}
            ${libFiles.length > 15 ? `<br>... (+${libFiles.length - 15} arquivos)` : ''}
          </div>
        </div>
      </div>

      <details style="background: rgba(9, 13, 22, 0.75); border: 1px solid rgba(56, 189, 248, 0.25); border-radius: 8px; padding: 8px 12px;">
        <summary style="cursor: pointer; font-size: 12px; font-weight: 700; color: #38bdf8;">
          📖 Visualizar Explicação Completa de Como Funciona (COMO_FUNCIONA_E_ARQUITETURA.md)
        </summary>
        <pre class="gemini-prompt-code" style="margin-top: 8px; max-height: 260px; overflow-y: auto;">${escapeHtml(data.how_it_works_markdown || '')}</pre>
      </details>
    `;

    elements.reaExportCopyDrawer.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  window.dispatchExportedFolderToGemini = async function () {
    const exp = state.lastExportedCopy;
    if (!exp) return;
    const promptMsg = [
      `# 📦 Projeto Reconstruído & Cópia Pronta Gerados em Documentos`,
      `A engenharia reversa e a reconstrução completa da ferramenta **${exp.project_name}** foram salvas em:`,
      `- **Pasta Principal:** \`${exp.project_dir}\``,
      exp.merged_apk_path ? `- **APK Universal Unificado Pronto:** \`${exp.merged_apk_path}\`` : '',
      `- **Documentação de Arquitetura:** \`${exp.readme_path}\``,
      `- **Total de Arquivos Gerados:** ${exp.total_files_created} (${exp.classes_reconstructed_count} classes reconstruídas, ${exp.jni_functions_extracted_count} funções JNI extraídas)`,
      ``,
      exp.how_it_works_markdown || '',
    ].filter(Boolean).join('\n');

    try {
      const res = await fetch('/api/rea/dispatch-prompt', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          prompt: promptMsg,
          title: `Cópia Reconstruída: ${exp.project_name}`,
        }),
      });
      const d = await res.json();
      if (d.success) {
        showToast('✅ Caminho e arquitetura da cópia enviados ao VS Code Gemini!', 'success');
      } else {
        showToast('⚠️ ' + (d.error || 'Falha ao enviar'), 'error');
      }
    } catch (e) {
      showToast('Erro ao enviar: ' + e.message, 'error');
    }
  };

  // ==========================================================================
  // ARTEX-CC PENTEST & TRAFFIC RECORDER CONTROLLER
  // ==========================================================================

  const artexState = {
    status: null,
    tools: [],
    activeCategory: 'all',
    searchQuery: '',
    selectedTool: null,
    agyConversationId: null,
  };

  function initArtexView() {
    if (!elements.viewArtex) return;

    if (elements.btnArtexRefresh) {
      elements.btnArtexRefresh.addEventListener('click', () => loadArtexStatusAndTools(true));
    }
    if (elements.btnArtexStart) {
      elements.btnArtexStart.addEventListener('click', async () => {
        showToast('▶️ Iniciando PostgreSQL 16 + ARTEX-CC Web UI & Proxy...', 'info');
        try {
          const res = await fetch('/api/artex/start', { method: 'POST' });
          const data = await res.json();
          if (data.running) {
            showToast('✅ ARTEX-CC Web UI (:9400) e Proxy MITM (:8788) online!', 'success');
          } else {
            showToast('⚠️ ' + (data.error || 'Falha ao iniciar ARTEX-CC'), 'error');
          }
          if (data.status) renderArtexStatus(data.status);
        } catch (e) {
          showToast('Erro ao iniciar ARTEX-CC: ' + e.message, 'error');
        }
      });
    }
    if (elements.btnArtexStop) {
      elements.btnArtexStop.addEventListener('click', async () => {
        try {
          const res = await fetch('/api/artex/stop', { method: 'POST' });
          const data = await res.json();
          if (data.status) renderArtexStatus(data.status);
          showToast('⏹️ Servidor ARTEX-CC Web UI parado.', 'info');
        } catch (e) {
          showToast('Erro ao parar ARTEX-CC: ' + e.message, 'error');
        }
      });
    }
    if (elements.btnArtexCopyMcp) {
      elements.btnArtexCopyMcp.addEventListener('click', () => {
        if (!elements.artexMcpSnippetBox) return;
        const isHidden = elements.artexMcpSnippetBox.style.display === 'none';
        elements.artexMcpSnippetBox.style.display = isHidden ? 'block' : 'none';
        if (artexState.status && artexState.status.mcp_configs) {
          const txt = JSON.stringify(artexState.status.mcp_configs, null, 2);
          if (elements.artexMcpSnippetPre) elements.artexMcpSnippetPre.textContent = txt;
          navigator.clipboard.writeText(JSON.stringify(artexState.status.mcp_configs.stdio, null, 2)).catch(() => {});
          showToast('📋 Configuração MCP copiada para a área de transferência!', 'success');
        }
      });
    }
    if (elements.artexEngagementForm) {
      elements.artexEngagementForm.addEventListener('submit', (e) => {
        e.preventDefault();
        submitArtexEngagement('create');
      });
    }
    if (elements.btnArtexUpdateEng) {
      elements.btnArtexUpdateEng.addEventListener('click', () => submitArtexEngagement('update'));
    }
    if (elements.artexToolSearch) {
      elements.artexToolSearch.addEventListener('input', (e) => {
        artexState.searchQuery = e.target.value.toLowerCase().trim();
        renderArtexToolsList();
      });
    }
    if (elements.btnArtexRunTool) {
      elements.btnArtexRunTool.addEventListener('click', executeSelectedArtexTool);
    }
    document.querySelectorAll('.artex-agy-preset').forEach(btn => {
      btn.addEventListener('click', () => {
        if (elements.artexAgyPromptInput) {
          elements.artexAgyPromptInput.value = btn.getAttribute('data-prompt') || '';
        }
      });
    });
    if (elements.btnArtexAgyRun) {
      elements.btnArtexAgyRun.addEventListener('click', () => runArtexAntigravity('cli'));
    }
    if (elements.btnArtexAgyIde) {
      elements.btnArtexAgyIde.addEventListener('click', () => runArtexAntigravity('ide'));
    }
    if (elements.btnArtexAgyReset) {
      elements.btnArtexAgyReset.addEventListener('click', () => {
        artexState.agyConversationId = null;
        if (elements.artexAgyConvBadge) elements.artexAgyConvBadge.style.display = 'none';
        if (elements.artexAgyMeta) elements.artexAgyMeta.textContent = 'Nova sessão pronta';
        showToast('🔄 Sessão Antigravity reiniciada.', 'info');
      });
    }
  }

  async function loadArtexStatusAndTools(forceNotify = false) {
    try {
      const [statusRes, toolsRes] = await Promise.all([
        fetch('/api/artex/status').then(r => r.json()),
        artexState.tools.length === 0 ? fetch('/api/artex/tools').then(r => r.json()) : Promise.resolve(null),
      ]);
      renderArtexStatus(statusRes);
      if (toolsRes && Array.isArray(toolsRes.tools)) {
        artexState.tools = toolsRes.tools;
        renderArtexCategories(toolsRes.categories || {});
        renderArtexToolsList();
        const defaultTool = artexState.tools.find(t => t.name === 'graph_overview') || artexState.tools[0];
        if (defaultTool && !artexState.selectedTool) {
          selectArtexTool(defaultTool);
        }
      }
      if (forceNotify) showToast('🔄 Grafo e status do ARTEX-CC atualizados.', 'success');
    } catch (e) {
      if (elements.artexOverviewJson) elements.artexOverviewJson.textContent = 'Erro ao carregar ARTEX-CC: ' + e.message;
    }
  }

  function renderArtexStatus(st) {
    artexState.status = st;
    if (elements.artexVersionBadge) {
      elements.artexVersionBadge.textContent = `ARTEX-CC v${st.version || '0.9.0'}`;
    }
    if (elements.artexPgPill) {
      elements.artexPgPill.className = `artex-status-pill ${st.postgres_running ? 'online' : 'offline'}`;
      elements.artexPgPill.textContent = `🐘 PG16 :${st.postgres_port || 5433} ${st.postgres_running ? 'ON' : 'OFF'}`;
    }
    if (elements.artexWebPill) {
      elements.artexWebPill.className = `artex-status-pill ${st.web_running ? 'online' : 'offline'}`;
      elements.artexWebPill.textContent = `🌐 Web :9400 ${st.web_running ? 'ON' : 'OFF'}`;
    }
    if (elements.artexProxyPill) {
      elements.artexProxyPill.className = `artex-status-pill ${st.proxy_running ? 'online' : 'offline'}`;
      elements.artexProxyPill.textContent = `🔀 Proxy :8788 ${st.proxy_running ? 'ON' : 'OFF'}`;
    }
    if (elements.artexMcpPill) {
      elements.artexMcpPill.className = `artex-status-pill ${st.installed ? 'online' : 'offline'}`;
      elements.artexMcpPill.textContent = `🧩 ${st.total_tools || 69} MCP Tools`;
    }
    if (elements.artexAgyPill) {
      elements.artexAgyPill.className = `artex-status-pill ${st.antigravity_connected ? 'online' : 'offline'}`;
      elements.artexAgyPill.textContent = st.antigravity_connected
        ? `🤖 Antigravity (${st.antigravity_models_count || 27} Modelos)`
        : '🤖 Antigravity OFF';
    }
    if (elements.artexAgyModelSelect && Array.isArray(st.antigravity_models) && st.antigravity_models.length > 0 && elements.artexAgyModelSelect.options.length <= 1) {
      const grouped = {};
      st.antigravity_models.forEach(m => {
        const grp = m.group || 'Antigravity';
        if (!grouped[grp]) grouped[grp] = [];
        grouped[grp].push(m);
      });
      const currentDefault = (st.antigravity_llm_config && st.antigravity_llm_config.default_model) || 'gemini-4-hydrogen-high';
      elements.artexAgyModelSelect.innerHTML = Object.entries(grouped).map(([grp, items]) => `
        <optgroup label="${escapeHtml(grp)}">
          ${items.map(m => `<option value="${escapeHtml(m.id)}" ${m.id === currentDefault ? 'selected' : ''}>${escapeHtml(m.label)} [${escapeHtml(m.id)}]</option>`).join('')}
        </optgroup>
      `).join('');
    }

    const ov = st.overview || {};
    const task = ov.task || {};
    if (elements.artexKpiGoal) elements.artexKpiGoal.textContent = task.goal || (st.artex_meta && st.artex_meta.goal) || 'Pentest engagement';
    if (elements.artexKpiStatus) elements.artexKpiStatus.textContent = task.status || 'open';
    if (elements.artexKpiFacts) elements.artexKpiFacts.textContent = ov.facts ?? 0;
    if (elements.artexKpiFindings) elements.artexKpiFindings.textContent = ov.findings_total ?? 0;
    if (elements.artexKpiIntents) elements.artexKpiIntents.textContent = ov.frontier_open ?? 0;
    if (elements.artexKpiGaps) elements.artexKpiGaps.textContent = (ov.coverage && ov.coverage.gaps) ?? 0;
    if (elements.artexOverviewJson) {
      elements.artexOverviewJson.textContent = JSON.stringify(ov && Object.keys(ov).length ? ov : { status: 'Inicie o serviço ARTEX-CC para consultar graph_overview ao vivo.' }, null, 2);
    }
    if (st.mcp_configs && elements.artexMcpSnippetPre) {
      elements.artexMcpSnippetPre.textContent = JSON.stringify(st.mcp_configs, null, 2);
    }
  }

  async function submitArtexEngagement(mode) {
    const goal = elements.artexEngGoal ? elements.artexEngGoal.value.trim() : '';
    const target = elements.artexEngTarget ? elements.artexEngTarget.value.trim() : '';
    if (!goal) {
      showToast('Informe um objetivo para o engagement.', 'error');
      return;
    }
    try {
      const res = await fetch('/api/artex/engagement', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ goal, target, mode }),
      });
      const data = await res.json();
      if (data.status) renderArtexStatus(data.status);
      showToast(mode === 'create' ? '🎯 Novo engagement criado no ARTEX-CC!' : '✏️ Objetivo atualizado no ARTEX-CC!', 'success');
    } catch (e) {
      showToast('Erro ao configurar engagement: ' + e.message, 'error');
    }
  }

  function renderArtexCategories(categories) {
    if (!elements.artexCatPills) return;
    const total = Object.values(categories).reduce((a, b) => a + b, 0);
    let html = `<button type="button" class="artex-cat-pill ${artexState.activeCategory === 'all' ? 'active' : ''}" data-cat="all">Todas (${total})</button>`;
    Object.entries(categories).forEach(([cat, count]) => {
      html += `<button type="button" class="artex-cat-pill ${artexState.activeCategory === cat ? 'active' : ''}" data-cat="${escapeHtml(cat)}">${escapeHtml(cat)} (${count})</button>`;
    });
    elements.artexCatPills.innerHTML = html;
    elements.artexCatPills.querySelectorAll('.artex-cat-pill').forEach(btn => {
      btn.addEventListener('click', () => {
        artexState.activeCategory = btn.getAttribute('data-cat');
        renderArtexCategories(categories);
        renderArtexToolsList();
      });
    });
  }

  function renderArtexToolsList() {
    if (!elements.artexToolsList) return;
    const q = artexState.searchQuery;
    const cat = artexState.activeCategory;
    const filtered = artexState.tools.filter(t => {
      const matchCat = cat === 'all' || t.category === cat;
      const matchQ = !q || t.name.toLowerCase().includes(q) || (t.description || '').toLowerCase().includes(q);
      return matchCat && matchQ;
    });
    if (filtered.length === 0) {
      elements.artexToolsList.innerHTML = '<div class="loading-placeholder">Nenhuma tool encontrada.</div>';
      return;
    }
    elements.artexToolsList.innerHTML = filtered.map(t => {
      const active = artexState.selectedTool && artexState.selectedTool.name === t.name ? 'active' : '';
      return `
        <div class="artex-tool-item ${active}" data-tool-name="${escapeHtml(t.name)}">
          <div class="artex-tool-item-top">
            <span class="artex-tool-item-name">${escapeHtml(t.name)}</span>
            <span class="artex-tool-item-cat">${escapeHtml(t.category || '')}</span>
          </div>
          <div class="artex-tool-item-desc">${escapeHtml(t.description || '')}</div>
        </div>
      `;
    }).join('');
    elements.artexToolsList.querySelectorAll('.artex-tool-item').forEach(el => {
      el.addEventListener('click', () => {
        const name = el.getAttribute('data-tool-name');
        const found = artexState.tools.find(t => t.name === name);
        if (found) selectArtexTool(found);
      });
    });
  }

  function selectArtexTool(tool) {
    artexState.selectedTool = tool;
    renderArtexToolsList();
    if (elements.artexSelectedCat) elements.artexSelectedCat.textContent = tool.category || 'ARTEX-CC';
    if (elements.artexSelectedName) elements.artexSelectedName.textContent = tool.name;
    if (elements.artexSelectedDesc) elements.artexSelectedDesc.textContent = tool.description || '';

    const schema = tool.inputSchema || {};
    const props = schema.properties || {};
    const required = new Set(schema.required || []);
    const sample = {};
    Object.entries(props).forEach(([k, v]) => {
      if (required.has(k)) {
        if (v.type === 'array') sample[k] = [];
        else if (v.type === 'integer' || v.type === 'number') sample[k] = 0;
        else if (v.type === 'boolean') sample[k] = false;
        else if (v.type === 'object') sample[k] = {};
        else sample[k] = '';
      }
    });
    if (elements.artexToolArgsJson) {
      elements.artexToolArgsJson.value = JSON.stringify(sample, null, 2);
    }
    if (elements.artexSchemaHint) {
      const entries = Object.entries(props);
      elements.artexSchemaHint.innerHTML = entries.length === 0
        ? '<em>Esta tool não exige parâmetros.</em>'
        : '<strong>Parâmetros do Schema:</strong><br>' + entries.map(([k, v]) =>
            `<code>${escapeHtml(k)}</code>${required.has(k) ? ' <span style="color:#f87171;">*</span>' : ''} (${escapeHtml(v.type || 'any')}): ${escapeHtml(v.description || '')}`
          ).join('<br>');
    }
  }

  async function executeSelectedArtexTool() {
    if (!artexState.selectedTool) return;
    const toolName = artexState.selectedTool.name;
    let args = {};
    try {
      const raw = elements.artexToolArgsJson ? elements.artexToolArgsJson.value.trim() : '{}';
      args = raw ? JSON.parse(raw) : {};
    } catch (e) {
      showToast('JSON de argumentos inválido: ' + e.message, 'error');
      return;
    }
    if (elements.artexExecMeta) elements.artexExecMeta.textContent = `Executando ${toolName}...`;
    try {
      const res = await fetch(`/api/artex/tools/${encodeURIComponent(toolName)}/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ arguments: args }),
      });
      const data = await res.json();
      if (elements.artexExecMeta) {
        elements.artexExecMeta.textContent = data.success
          ? `✅ Sucesso (${data.duration_ms || 0} ms)`
          : `⚠️ Erro (${data.duration_ms || 0} ms)`;
      }
      if (elements.artexToolOutput) {
        const display = data.data !== undefined ? data.data : data;
        elements.artexToolOutput.textContent = typeof display === 'string' ? display : JSON.stringify(display, null, 2);
      }
      if (toolName !== 'graph_overview') {
        loadArtexStatusAndTools(false);
      }
    } catch (e) {
      if (elements.artexExecMeta) elements.artexExecMeta.textContent = 'Erro de conexão';
      if (elements.artexToolOutput) elements.artexToolOutput.textContent = e.message;
    }
  }

  async function runArtexAntigravity(mode) {
    const prompt = elements.artexAgyPromptInput ? elements.artexAgyPromptInput.value.trim() : '';
    const model = elements.artexAgyModelSelect ? elements.artexAgyModelSelect.value : 'gemini-4-hydrogen-high';
    if (!prompt) {
      showToast('Digite ou escolha um prompt antes de executar.', 'error');
      return;
    }

    if (elements.artexAgyMeta) elements.artexAgyMeta.textContent = `⏳ Executando em ${model} (${mode.toUpperCase()})...`;
    if (elements.artexAgyOutput) elements.artexAgyOutput.textContent = `Enviando instrução para ${model}...`;
    if (elements.btnArtexAgyRun) elements.btnArtexAgyRun.disabled = true;
    if (elements.btnArtexAgyIde) elements.btnArtexAgyIde.disabled = true;

    try {
      const res = await fetch('/api/artex/antigravity/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          prompt,
          model,
          mode,
          conversation_id: mode === 'cli' ? artexState.agyConversationId : null,
        }),
      });
      const data = await res.json();
      if (data.error && !data.success) {
        if (elements.artexAgyMeta) elements.artexAgyMeta.textContent = '⚠️ Falha';
        if (elements.artexAgyOutput) elements.artexAgyOutput.textContent = data.error;
        showToast('⚠️ ' + data.error, 'error');
        return;
      }

      if (mode === 'cli' && data.conversation_id) {
        artexState.agyConversationId = data.conversation_id;
        if (elements.artexAgyConvBadge) {
          elements.artexAgyConvBadge.style.display = 'inline-flex';
          elements.artexAgyConvBadge.textContent = `Sessão ${data.conversation_id.substring(0, 8)}...`;
        }
      }
      if (elements.artexAgyMeta) {
        elements.artexAgyMeta.textContent = `✅ ${model} (${data.duration_ms || 0} ms)`;
      }
      if (elements.artexAgyOutput) {
        elements.artexAgyOutput.textContent = data.response || JSON.stringify(data, null, 2);
      }
      showToast(`🤖 Resposta recebida de ${model}!`, 'success');
      loadArtexStatusAndTools(false);
    } catch (e) {
      if (elements.artexAgyMeta) elements.artexAgyMeta.textContent = 'Erro de rede';
      if (elements.artexAgyOutput) elements.artexAgyOutput.textContent = e.message;
    } finally {
      if (elements.btnArtexAgyRun) elements.btnArtexAgyRun.disabled = false;
      if (elements.btnArtexAgyIde) elements.btnArtexAgyIde.disabled = false;
    }
  }

  // Boot
  document.addEventListener('DOMContentLoaded', init);
})();
