(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const ui = {
    platform: $('platform-label'), statusDot: $('status-indicator'), statusTitle: $('status-title'),
    statusDetail: $('status-detail'), error: $('global-error'), configState: $('config-state'),
    file: $('yaml-file'), fileName: $('file-name'), yaml: $('yaml-input'), importButton: $('import-button'),
    core: $('core-path'), saveCore: $('save-core-button'), nodeCards: $('node-cards'),
    testNodes: $('test-nodes-button'), speedtestNodes: $('speedtest-nodes-button'),
    captureMode: $('capture-mode'), captureModeDetail: $('capture-mode-detail'),
    nodeHint: $('node-hint'), proxy: $('proxy-address'), ports: $('port-summary'), version: $('version-label'),
    footerVersion: $('footer-version'), start: $('start-button'), stop: $('stop-button'), apps: $('apps-list'),
    launchAll: $('launch-all-button'), appLabel: $('app-label'), appPath: $('app-path'),
    appAdapter: $('app-adapter'), appArgs: $('app-args'), addApp: $('add-app-button'), availablePaths: $('available-app-paths'),
    appSearch: $('app-search'), refreshApps: $('refresh-apps-button'), availableApps: $('available-apps-list'),
    availableAppsCount: $('available-apps-count'), storeAppsNote: $('store-apps-note'), webAppsNote: $('web-apps-note'),
    protectionCard: $('protection-card'), protectionBadge: $('protection-badge'), protectionDetail: $('protection-detail'),
    protectionBackend: $('protection-backend'), protectionLimitations: $('protection-limitations'),
    processPermissionNote: $('process-permission-note'),
    coreSettings: $('core-path-settings'), relatedField: $('related-paths-field'), relatedPaths: $('app-related-paths'),
    hostedNote: $('hosted-note'), filesNote: $('files-note'), configNotes: $('config-notes'), configWarnings: $('config-warnings'),
    autostartRow: $('autostart-row'), autostart: $('autostart-toggle'), autostartDetail: $('autostart-detail'), quit: $('quit-button'),
    networkSave: $('save-windows-network'), dnsProxy: $('dns-proxy-toggle'), dnsServer: $('dns-server-override'),
    ipv6: $('ipv6-policy'), excludes: $('direct-excludes'), networkFeedback: $('network-feedback'),
    appGuardRow: $('app-guard-row'), appGuard: $('app-guard-toggle'),
    localIpcRow: $('local-ipc-row'), localIpcSummary: $('local-ipc-summary'),
    advancedNetwork: $('advanced-network-settings'), advancedNetworkSummary: $('advanced-network-summary'),
    themeToggle: $('theme-toggle'), activeNodePill: $('active-node-pill'), copyProxy: $('copy-proxy-button'),
    protectionToggle: $('protection-toggle'), protectionDrawer: $('protection-drawer'),
    nodeCountBadge: $('node-count-badge'), appsCountBadge: $('apps-count-badge'),
    nodeProgressWrap: $('node-progress-wrap'), nodeProgressLabel: $('node-progress-label'),
    nodeProgressCount: $('node-progress-count'), nodeProgressBar: $('node-progress-bar'),
    configDrawer: $('config-drawer'), discoveryDrawer: $('discovery-drawer'), yamlDropzone: $('yaml-dropzone'),
  };
  const AUTOSTART_TEXT = '登录系统后自动启动面板，不打开窗口，也不启动核心；从快捷方式或面板启动应用时再启动核心。';
  const AUTOSTART_STALE_TEXT = '已有的自动启动设置指向别的位置或端口（例如移动过文件夹）。打开开关即可改为当前面板。';
  let state = null;
  let busy = false;
  // Set once the panel was quit from this page: nothing is left to talk to.
  let stopped = false;
  let lastAppsSignature = '';
  let lastAvailableSignature = '';
  let refreshingApps = false;
  const nodeResults = new Map();
  const testingNodes = new Set();
  const nodeSpeedResults = new Map();
  const speedtestingNodes = new Set();
  let lastNodeSignature = '';
  let testingAllNodes = false;
  let speedtestingAllNodes = false;
  let cancelSpeedtestAll = false;
  let batchProgress = { active: false, label: '', done: 0, total: 0 };
  let initializedDrawers = false;
  let userTouchedProtectionDrawer = false;
  let copyResetTimer = 0;
  const isWindows = () => /windows|win32|win64/i.test(String(state && state.platform || ''));
  const isLinux = () => /linux/i.test(String(state && state.platform || ''));
  const isGlobal = () => state?.capture_mode === 'global';

  function localIpcSummary(value) {
    const status = value?.protection?.status || {};
    const ipc = status.local_ipc;
    if (ipc?.state === 'failed' || ipc?.error) {
      // Never echo backend errors containing paths, credentials or markup.
      return '本机通信核验出现故障。请停止核心，待清理完成后重新启动；原出站限制保留。';
    }
    if (status.app_guard?.state === 'failed' || status.app_guard?.state === 'unavailable' || status.app_guard?.error) {
      return '出站守卫状态异常，本机通信例外尚未确认。请停止核心并重试清理。';
    }
    if (status.app_guard?.state === 'unknown') return '出站守卫状态待确认，本机通信例外也尚未确认。';
    if (status.app_guard?.active !== true) {
      if (value?.windows_app_guard === true && value?.running) return '出站守卫尚未确认生效；本机通信例外也尚未确认。';
      return value?.windows_app_guard === true
        ? '已配置自动处理，启动核心和应用后核验本机通信，无需勾选。'
        : '未启用出站守卫，无需额外放行；启用守卫后会自动核验应用本机通信。';
    }
    if (!ipc || ipc.supported !== true || ipc.state === 'unsupported') return '当前组件尚不支持自动本机通信，请更新 Windows 组件；未开放额外端口。';
    const waiting = Number.isSafeInteger(ipc.waiting_restart_count) && ipc.waiting_restart_count > 0
      ? ' 检测到启动前已有的监听进程，请退出原应用后从这里重新启动。' : '';
    if (ipc.enabled === true && ipc.state === 'active' && ipc.active === true
        && Number.isSafeInteger(ipc.endpoint_count) && ipc.endpoint_count > 0) {
      return `已自动核验 ${ipc.endpoint_count} 个同应用本机端口；这不代表应用联网成功。${waiting}`;
    }
    if (waiting) return `自动处理已就绪，尚未确认本机通信例外生效。${waiting}`;
    if (ipc.enabled === true && ipc.state === 'watching') return '自动处理已就绪，等待所选应用监听本机端口。';
    return '本机通信组件状态待确认，尚未确认额外端口生效。';
  }

  function guardSummary(value) {
    const guard = value?.protection?.status?.app_guard;
    if (guard?.state === 'failed' || guard?.state === 'unavailable' || guard?.error) return '出站守卫状态异常';
    if (guard?.state === 'unknown') return '出站守卫状态待确认';
    if (guard?.active === true && !value?.running) return '核心已停，出站守卫仍保留；请重试清理';
    if (guard?.active === true) return '出站守卫实际生效中';
    return value?.windows_app_guard === true ? '出站守卫已配置，尚未确认生效' : '出站守卫未开启';
  }

  function networkSummary(value, sample = value?.protection?.status?.sample) {
    const status = value?.protection?.status;
    const labels = [];
    if (sample?.state === 'restore_failed') labels.push('采样恢复未确认');
    else if (sample?.active) labels.push('Debug 采样中');
    if (value?.windows_network?.dns?.mode === 'Proxy') {
      labels.push(status?.running && status.dns_mode === 'Proxy' ? '全机 DNS 代理已启用' : '已配置全机 DNS 代理');
    }
    labels.push(guardSummary(value));
    return labels.join(' · ');
  }

  function needsRecovery(value) {
    const status = value?.protection?.status || {};
    const guard = status.app_guard || {}, ipc = status.local_ipc || {};
    return !!value && (value.global_fault === true
      || (value.apps || []).some((app) => app.cleanup_pending)
      || status.cleanup_pending === true || status.error?.code === 'cleanup_incomplete'
      || ipc.state === 'failed' || !!ipc.error
      || guard.state === 'failed' || guard.state === 'unavailable' || guard.state === 'unknown' || !!guard.error
      || (!value.running && guard.active === true));
  }

  function showError(message, source = 'local') {
    if (message) {
      ui.error.className = 'notice error-notice';
      ui.error.dataset.source = source;
    } else {
      delete ui.error.dataset.source;
    }
    ui.error.textContent = message || '';
    ui.error.hidden = !message;
  }

  function setBusy(value) {
    busy = value;
    renderControls();
    if (routePanel && !stopped) diagnosticControls(state?.protection?.status?.sample);
  }

  function renderControls() {
    if (stopped) {
      document.querySelectorAll('button, input, select, textarea').forEach((control) => { control.disabled = true; });
      return;
    }
    const ready = !!state;
    const imported = ready && !!state.imported;
    const running = ready && !!state.running;
    const recoveryPending = needsRecovery(state);
    const protectedBackend = ready && !!state.protection && !!state.protection.supported;
    ui.importButton.disabled = busy || !ready;
    ui.core.disabled = busy || !ready || running;
    ui.saveCore.disabled = busy || !ready || running;
    const speedtestingAll = typeof speedtestingAllNodes !== 'undefined' && speedtestingAllNodes;
    const cancellingSpeedtest = typeof cancelSpeedtestAll !== 'undefined' && cancelSpeedtestAll;
    const speedtestingActive = typeof speedtestingNodes !== 'undefined' ? speedtestingNodes : new Set();
    ui.testNodes.disabled = busy || !running || testingAllNodes || speedtestingAll || !((state && state.nodes) || []).length;
    ui.testNodes.textContent = testingAllNodes ? '正在测试…' : '测试全部延迟';
    if (ui.speedtestNodes) {
      ui.speedtestNodes.disabled = busy || !running || testingAllNodes || !((state && state.nodes) || []).length || (speedtestingAll && cancellingSpeedtest);
      ui.speedtestNodes.textContent = speedtestingAll ? (cancellingSpeedtest ? '正在停止…' : '停止测速') : '一键测速';
      ui.speedtestNodes.classList?.toggle('is-running-action', speedtestingAll);
    }
    if (ui.copyProxy) ui.copyProxy.disabled = !ready || !state.proxy_url;
    ui.nodeCards.querySelectorAll('.node-card-select').forEach((control) => { control.disabled = busy || !imported; });
    ui.nodeCards.querySelectorAll('.node-card-test').forEach((control) => {
      control.disabled = busy || !running || testingAllNodes || speedtestingAll || testingNodes.has(control.dataset.node) || speedtestingActive.has(control.dataset.node);
    });
    ui.nodeCards.querySelectorAll('.node-card-speedtest').forEach((control) => {
      control.disabled = busy || !running || testingAllNodes || speedtestingAll || speedtestingActive.size > 0;
    });
    const canStop = running || recoveryPending || (state?.apps || []).some((app) => app.active);
    ui.start.hidden = canStop;
    ui.stop.hidden = !canStop;
    ui.start.disabled = busy || !imported || canStop || ((isGlobal() || isWindows()) && !protectedBackend);
    ui.stop.disabled = busy || !ready || !canStop;
    if (ui.captureMode) ui.captureMode.disabled = busy || !ready || running || recoveryPending
      || (state?.apps || []).some((app) => app.active || app.cleanup_pending || app.profile_preparing);
    ui.addApp.disabled = busy || !ready;
    ui.refreshApps.disabled = busy || refreshingApps || !ready;
    ui.refreshApps.textContent = refreshingApps ? '正在扫描…' : '重新扫描';
    ui.launchAll.disabled = busy || !running || recoveryPending || !protectedBackend || (state.apps || []).some((app) => app.profile_preparing)
      || !(state.apps || []).some((app) => app.enabled && !app.active && !app.cleanup_pending);
    ui.autostart.disabled = busy || !ready;
    ui.appGuard.disabled = busy || !ready;
    if (ui.networkSave) ui.networkSave.disabled = busy || !ready;
    ui.quit.disabled = busy || !ready;
    ui.apps.querySelectorAll('.app-toggle input, .remove-app, .app-shortcut, .route-scope-select, .route-reset').forEach((control) => {
      const app = (state.apps || []).find((item) => String(item.id) === control.dataset.appId);
      control.disabled = busy || !!app?.profile_preparing;
    });
    ui.availableApps.querySelectorAll('.discovery-add').forEach((control) => { control.disabled = busy || control.dataset.added === 'true' || control.dataset.unavailable === 'true'; });
    ui.apps.querySelectorAll('.app-profile-option input').forEach((control) => {
      const app = (state.apps || []).find((item) => String(item.id) === control.dataset.appId);
      control.disabled = busy || !app || !!app.active || !!app.cleanup_pending || !!app.profile_preparing;
    });
    ui.apps.querySelectorAll('.app-new-window').forEach((control) => {
      const app = (state.apps || []).find((item) => String(item.id) === control.dataset.appId);
      const canLaunch = !!(app && app.enabled && running && protectedBackend && !recoveryPending);
      control.disabled = busy || !app || !!app.profile_preparing || !!app.cleanup_pending || !canLaunch;
      control.title = app?.profile_preparing ? '正在检查应用资料，请稍候'
        : (app?.cleanup_pending ? '请先关闭守卫并等待清理完成'
        : (!app?.enabled ? '请先启用此应用'
        : (!running ? '请先启动核心'
        : (!protectedBackend ? '本机代理能力不可用'
        : '为此 Web 应用额外打开一个独立窗口（可同时开多个窗口）'))));
    });
    ui.apps.querySelectorAll('.app-action').forEach((control) => {
      const app = (state.apps || []).find((item) => String(item.id) === control.dataset.appId);
      const canLaunch = app && app.enabled && running && protectedBackend && !recoveryPending;
      control.disabled = busy || !!app?.profile_preparing || (!(app?.active || app?.cleanup_pending) && !canLaunch);
      control.title = app?.profile_preparing ? '正在检查应用资料，请稍候' : (app?.active
        ? (isWindows() && app.web_app && app.use_original_data === true
          ? '关闭本工具启动的浏览器实例，共用该实例的窗口会一起关闭' : '关闭此工具启动的实例')
        : (!running ? '请先启动核心' : (!protectedBackend ? '本机代理能力不可用' : '启动此应用')));
    });
  }

  function textElement(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = text;
    return element;
  }

  const scopeNames = { exact: '仅主程序', directory: '主程序及安装目录内辅助程序', children: '主程序及全部子进程' };
  const expandedScopes = new Set();
  function scopeEditor(app) {
    const details = textElement('details', 'route-scope');
    details.open = expandedScopes.has(app.id);
    details.addEventListener('toggle', () => {
      if (details.open) expandedScopes.add(app.id);
      else expandedScopes.delete(app.id);
    });
    const auto = !app.windows_scope && !app.shared_scope;
    const summary = textElement('summary', '', '接管范围 · ' +
      (app.shared_scope ? '共享程序设置' : auto ? '智能推荐' : scopeNames[app.effective_scope]));
    const select = textElement('select', 'text-input route-scope-select');
    select.setAttribute('aria-label', (app.label || '应用') + ' 的接管范围');
    select.dataset.appId = app.id;
    select.dataset.appControl = app.id + ':scope';
    // A smart child rule includes the installation directory. Keep a
    // distinct placeholder so users can pick children-only in a single step.
    const combined = auto && app.effective_scope === 'children';
    if (combined) {
      const smart = textElement('option', '', '智能推荐（安装目录及子进程）');
      smart.value = 'smart';
      smart.disabled = true;
      smart.hidden = true;
      select.append(smart);
    }
    for (const [key, label] of Object.entries(scopeNames)) {
      const option = textElement('option', '', label + (key === app.recommended_scope ? '（推荐）' : ''));
      option.value = key;
      select.append(option);
    }
    select.value = combined ? 'smart' : app.effective_scope;
    const reset = textElement('button', 'button button-secondary route-reset', '恢复智能推荐');
    reset.type = 'button';
    reset.dataset.appId = app.id;
    reset.hidden = !app.windows_scope;
    async function change(scope) {
      const saved = await mutate('/api/apps/' + encodeURIComponent(app.id) + '/scope', { body: { scope } });
      if (!saved) select.value = combined ? 'smart' : app.effective_scope;
    }
    select.addEventListener('change', () => change(select.value));
    reset.addEventListener('click', () => change(null));
    const hint = app.shared_scope ? '同一 EXE 共用接管范围。如需调整，请先把另一条记录恢复为智能推荐。'
      : combined ? '智能推荐同时覆盖安装目录和更新版本。手选子进程仅跟随启动链。'
      : '目录包含所有子目录。子进程跟随 ETW 启动链，可跨目录。';
    details.append(summary, select, textElement('p', '', hint + ' 已填的相关程序单独保留。更改规则会短暂重启引擎。'), reset);
    return details;
  }

  function renderApps() {
    const apps = state && Array.isArray(state.apps) ? state.apps : [];
    const signature = JSON.stringify([state?.platform, state?.capture_mode, apps]);
    if (signature === lastAppsSignature) return;
    lastAppsSignature = signature;
    const active = document.activeElement;
    const activeId = active && active.dataset ? active.dataset.appControl : '';
    ui.apps.replaceChildren();
    if (!apps.length) {
      const empty = textElement('div', 'empty-state');
      empty.append(textElement('span', 'empty-symbol', '＋'), textElement('strong', '', '还没有添加应用'), textElement('span', '', '从已安装应用中选择，或展开手动添加。'));
      ui.apps.append(empty);
      return;
    }
    for (const app of apps) {
      const row = textElement('article', `app-row${app.active ? ' is-active' : ''}`);
      const enabledLabel = textElement('label', 'app-toggle');
      const enabled = document.createElement('input');
      enabled.type = 'checkbox';
      enabled.checked = !!app.enabled;
      enabled.disabled = busy || !!app.profile_preparing;
      enabled.setAttribute('aria-label', `将 ${app.label || '应用'}加入启动清单`);
      enabled.dataset.appId = String(app.id);
      enabled.dataset.appControl = `${app.id}:enabled`;
      enabled.addEventListener('change', () => {
        if (busy || app.profile_preparing) {
          enabled.checked = !!app.enabled;
          return;
        }
        const requested = enabled.checked;
        mutate(`/api/apps/${encodeURIComponent(app.id)}`, { method: 'POST', body: { enabled: requested } }).then((result) => {
          if (!result) enabled.checked = !!app.enabled;
        });
      });
      const toggleMark = textElement('span', 'toggle-mark');
      enabledLabel.append(enabled, toggleMark);

      const statusText = app.profile_preparing ? '检查应用资料…' : (app.cleanup_pending ? '清理待完成' : (app.active ? (isGlobal() ? '全局代理中运行' : (isWindows() ? '已启动 · 规则已启用' : '隔离中运行')) : (app.routed ? (isGlobal() ? '全局接管已启用' : '路径代理已启用') : (app.enabled ? '待启动' : '未启用'))));
      const statusClass = (app.profile_preparing || app.cleanup_pending) ? 'is-pending' : (app.active ? 'is-active' : (app.enabled ? 'is-enabled' : ''));
      const originalWebApp = (isWindows() || isLinux()) && app.web_app && app.use_original_data === true;
      const sharedWebApp = isWindows() && originalWebApp;
      const adapter = app.web_app ? `Web 应用 · ${originalWebApp ? '原所属 Profile' : '独立资料'}` : friendlyAdapter(app.adapter, app.use_original_data === true);

      const cardHead = textElement('div', 'app-card-head');
      const headTitle = textElement('div', 'app-head-title');
      const nameEl = textElement('strong', 'app-name', app.label || '未命名应用');
      nameEl.title = app.label || '未命名应用';
      const status = textElement('span', `app-status ${statusClass}`, statusText);
      headTitle.append(nameEl, status);
      const remove = textElement('button', 'icon-button remove-app', '×');
      remove.type = 'button';
      remove.setAttribute('aria-label', `移除 ${app.label || '应用'}`);
      remove.title = '移除应用';
      remove.dataset.appId = String(app.id);
      remove.disabled = busy || !!app.profile_preparing;
      remove.addEventListener('click', () => removeApp(app));
      cardHead.append(enabledLabel, headTitle, remove);

      const appInfo = textElement('div', 'app-info');
      const appMeta = textElement('div', 'app-meta');
      const badge = textElement('span', 'app-adapter', adapter);
      if (app.web_app) {
        const info = textElement('details', 'app-data-details');
        const summary = textElement('summary');
        summary.append(badge);
        info.append(summary, textElement('span', 'app-web-note', webAppDataNote(app)));
        appMeta.append(info);
      } else appMeta.append(badge);
      appMeta.append(textElement('span', 'app-inline-status ' + statusClass, statusText));
      appInfo.append(appMeta);
      const appPath = textElement('span', 'app-path', app.path || '未设置路径');
      appPath.title = app.path || '未设置路径';
      appInfo.append(appPath);
      if (app.store_binding && !app.windows_scope) appInfo.append(textElement('span', 'app-path', '自动跟随当前商店软件包版本；包含包内全部辅助程序。'));
      if (app.related_paths?.length) {
        const relatedText = `相关程序：${app.related_paths.join('；')}`;
        const relatedEl = textElement('span', 'app-path', relatedText);
        relatedEl.title = relatedText;
        appInfo.append(relatedEl);
      }

      if (isWindows() && !isGlobal() && app.effective_scope) appInfo.append(scopeEditor(app));

      const launch = textElement('button', 'button button-launch app-action', app.profile_preparing ? '检查应用资料…' : (app.cleanup_pending ? '关闭守卫' : (app.active ? (sharedWebApp ? '关闭共享实例' : '关闭实例') : (isWindows() || isGlobal() ? '启动应用 ↗' : '启动隔离实例 ↗'))));
      launch.type = 'button';
      launch.dataset.appId = String(app.id);
      launch.disabled = busy || !!app.profile_preparing || ((app.active || app.cleanup_pending) ? false : !(app.enabled && state.running && state.protection && state.protection.supported));
      launch.title = app.active ? (sharedWebApp ? '关闭本工具启动的浏览器实例，共用该实例的窗口会一起关闭' : '关闭此工具启动的实例') : '启动此应用';
      launch.addEventListener('click', () => (app.active || app.cleanup_pending) ? stopApp(app) : launchApp(app));

      const cardFooter = textElement('div', 'app-card-footer');
      cardFooter.append(launch, appTools(app));
      row.append(cardHead, appInfo, cardFooter);
      ui.apps.append(row);
    }
    if (activeId) {
      const restored = ui.apps.querySelector(`[data-app-control="${CSS.escape(activeId)}"]`);
      if (restored) restored.focus({ preventScroll: true });
    }
  }

  function webAppDataNote(app) {
    if (isLinux()) {
      const original = app.use_original_data === true;
      const profile = original
        ? `使用原所属 Profile（${app.web_app.profile_directory}）的登录资料；共享经核验的原浏览器资料根，修改互通，不复制数据库。`
        : '独立资料，首次需重新登录；可开启“使用原应用数据”使用原所属 Profile。';
      const scope = isGlobal() ? '全局模式使用系统代理，不附带按应用命名空间隔离。'
        : (original ? '按应用模式保留网络与进程命名空间隔离；原资料根通过受限绑定开放，密钥服务使用受限通道。'
                    : '按应用模式使用网络与进程命名空间隔离。');
      return `Web 应用 · ${profile}开启或启动原资料模式前，请完全退出占用原资料根的浏览器（含后台进程）。开关下次启动生效。${scope}`;
    }
    if (!isWindows()) return 'Web 应用 · 独立资料，首次需重新登录。';
    const profile = app.use_original_data === true
      ? `使用原所属 Profile（${app.web_app.profile_directory}）的登录资料；共享原浏览器配置，资料修改互通。关闭本工具启动的共享实例时，同实例的窗口会一起关闭；已有浏览器接力实例不纳入关闭范围。`
      : '独立资料，首次需重新登录；可开启“使用原应用数据”共享原所属 Profile。';
    return `Web 应用 · ${profile}开关下次启动生效；同浏览器的其他窗口也可能受路径代理影响。`;
  }

  function profileSwitchHint(app) {
    if (app.profile_preparing) return '正在检查应用资料，请等待检查结束；切换前请先关闭本工具启动的实例。';
    if (app.cleanup_pending) return '请先关闭本工具启动的实例，并等待清理完成后再切换资料选项。';
    if (app.active) return '请先关闭本工具启动的实例，再切换资料选项。';
    return '';
  }

  function appTools(app) {
    const tools = textElement('div', 'app-tools');
    if (canOpenNewWindow(app)) {
      const openWindow = textElement('button', 'button button-secondary app-new-window', '新开窗口 ↗');
      openWindow.type = 'button';
      const canLaunch = !!(app.enabled && state?.running && state?.protection?.supported && !needsRecovery(state));
      openWindow.disabled = busy || !!app.profile_preparing || !!app.cleanup_pending || !canLaunch;
      openWindow.title = !app.enabled ? '请先启用此应用'
        : (!state?.running ? '请先启动核心'
        : (!state?.protection?.supported ? '本机代理能力不可用'
        : '为此 Web 应用额外打开一个独立窗口（可同时开多个窗口）'));
      openWindow.dataset.appId = String(app.id);
      openWindow.dataset.appControl = `${app.id}:new-window`;
      openWindow.addEventListener('click', () => launchNewWindow(app));
      tools.append(openWindow);
    }
    const shortcut = textElement('button', 'button button-secondary app-shortcut', '创建快捷方式');
    shortcut.type = 'button';
    shortcut.title = '生成系统启动入口，不打开面板也能启动这个应用';
    shortcut.disabled = busy || !!app.profile_preparing;
    shortcut.dataset.appId = String(app.id);
    shortcut.dataset.appControl = `${app.id}:shortcut`;
    shortcut.addEventListener('click', () => createShortcut(app));
    tools.append(shortcut);
    if (isBrowserAdapter(app.adapter) && (!app.web_app || isWindows() || isLinux())) {
      const profileLabel = textElement('label', 'app-profile-option');
      const label = '使用原应用数据';
      const blockedHint = profileSwitchHint(app);
      profileLabel.title = (app.web_app
        ? (isLinux()
          ? '共享此 Web 应用原所属 Profile 的登录资料和经核验的原浏览器资料根，修改互通，不复制数据库；开启或启动前请完全退出占用该资料根的浏览器（含后台进程）。'
          : '共享此 Web 应用原所属 Profile 的登录资料与浏览器配置，修改互通；已有浏览器进程可能接力打开，不纳入本工具关闭范围。')
        : '直接使用原应用资料，书签、历史和设置的修改会同步到原应用；请先关闭原应用后再使用。')
        + '开关下次启动生效。' + blockedHint;
      const profile = document.createElement('input');
      profile.type = 'checkbox';
      profile.title = profileLabel.title;
      profile.checked = app.use_original_data === true;
      profile.disabled = busy || !!app.active || !!app.cleanup_pending || !!app.profile_preparing;
      profile.dataset.appId = String(app.id);
      profile.dataset.appControl = `${app.id}:profile`;
      profile.setAttribute('aria-label', `${app.label || '应用'}：${label}`);
      profile.addEventListener('change', () => {
        if (busy || app.active || app.cleanup_pending || app.profile_preparing) {
          profile.checked = app.use_original_data === true;
          return;
        }
        const useOriginalData = profile.checked === true;
        const hadFocus = document.activeElement === profile;
        // Keep the PWA checkmark and its data-mode description consistent until
        // the service confirms the saved choice; do not mutate the app record.
        if (app.web_app) profile.checked = app.use_original_data === true;
        mutate(`/api/apps/${encodeURIComponent(app.id)}/profile`, {
          body: { use_original_data: useOriginalData },
        }).then(async (result) => {
          if (!result) {
            profile.checked = app.use_original_data === true;
            const failureMessage = ui.error.textContent;
            const failureSource = ui.error.dataset.source || 'local';
            await readState({ quiet: true });
            if (failureMessage) showError(failureMessage, failureSource);
          }
          if (hadFocus && (!document.activeElement || document.activeElement === document.body || document.activeElement === profile)) {
            const current = ui.apps.querySelector(`[data-app-control="${CSS.escape(`${app.id}:profile`)}"]`);
            if (current && !current.disabled) current.focus({ preventScroll: true });
          }
        });
      });
      profileLabel.append(profile, textElement('span', '', label));
      tools.append(profileLabel);
      if (blockedHint) tools.append(textElement('span', 'app-profile-hint app-web-note', blockedHint));
    }
    return tools;
  }

  function createShortcut(app) {
    mutate(`/api/apps/${encodeURIComponent(app.id)}/shortcut`, { body: {} }, {
      notice: (result) => `快捷方式已创建：${((result && result.created) || []).join('；')}。`,
    });
  }

  function isChromiumAdapter(adapter) {
    return ['chrome', 'chromium', 'edge', 'brave'].includes(adapter);
  }

  function canOpenNewWindow(app) {
    return !!app && !!app.web_app && isChromiumAdapter(app.adapter) && (isWindows() || isLinux() || isGlobal());
  }

  function isBrowserAdapter(adapter) {
    return ['chrome', 'chromium', 'edge', 'brave', 'firefox'].includes(adapter);
  }

  function friendlyAdapter(adapter, useOriginalData = false) {
    if (isWindows() && (adapter === 'environment' || adapter === 'env')) return '普通应用';
    const profile = useOriginalData ? '原应用数据' : '独立配置';
    const browser = `浏览器 / Electron · ${profile}`;
    const names = { chrome: browser, chromium: browser, edge: browser, brave: browser, firefox: `Firefox · ${profile}`, env: '代理环境变量启动', environment: '代理环境变量启动' };
    return names[adapter] || (adapter ? String(adapter) : '应用启动');
  }

  function compatibilityHint(adapter) {
    if (isWindows()) return '按应用设置接管范围，可展开选择安装目录或子进程。';
    if (adapter === 'chromium' || adapter === 'chrome' || adapter === 'edge' || adapter === 'brave') return '使用独立配置；已有窗口不会自动接管。';
    if (adapter === 'firefox') return '使用独立 Firefox 配置；已有窗口不会接管。';
    if (adapter === 'environment' || adapter === 'env') return '应用若不遵循代理设置，其联网请求会被阻断。';
    return '需通过本机隔离能力检查后才能启动。';
  }

  function sameAppPath(left, right) {
    const normalize = (value) => {
      const text = String(value || '');
      return isWindows() ? text.replaceAll('\\', '/').replace(/\/$/, '').toLocaleLowerCase() : text;
    };
    return normalize(left) === normalize(right);
  }

  function sameApp(left, right) {
    if (!sameAppPath(left.path, right.path)) return false;
    if (!left.web_app || !right.web_app) return !left.web_app && !right.web_app;
    const a = left.web_app, b = right.web_app;
    const profile = (value) => isWindows() ? String(value).toLowerCase() : String(value);
    return profile(a.profile_directory) === profile(b.profile_directory)
      && (a.app_id || a.start_url) === (b.app_id || b.start_url);
  }

  function renderAvailableApps() {
    const available = state && Array.isArray(state.available_apps) ? state.available_apps : [];
    const saved = state && Array.isArray(state.apps) ? state.apps : [];
    const scanning = !!(state && state.apps_scanning);
    const query = ui.appSearch.value.trim().toLocaleLowerCase();
    const expandedLimit = Number(ui.availableApps.dataset.limit);
    const limit = ui.availableApps.dataset.query === ui.appSearch.value && Number.isSafeInteger(expandedLimit) && expandedLimit > 0
      ? expandedLimit : (query ? 60 : 24);
    const signature = JSON.stringify({ platform: state?.platform, available, scanning, limit, saved: saved.map((app) => [app.path, app.web_app, app.enabled, app.active]) });
    if (signature === lastAvailableSignature && ui.availableApps.dataset.query === ui.appSearch.value) return;
    lastAvailableSignature = signature;
    ui.availableApps.dataset.query = ui.appSearch.value;
    ui.availableApps.dataset.limit = String(limit);
    ui.availableApps.replaceChildren();
    const matches = available.filter((app) => `${app.label || ''} ${app.path || ''} ${app.web_app ? 'Web 应用 PWA ' + app.web_app.browser + ' ' + app.web_app.profile_directory : friendlyAdapter(app.adapter)}`.toLocaleLowerCase().includes(query));
    const visible = matches.slice(0, limit);
    ui.availableAppsCount.textContent = available.length
      ? (query ? `找到 ${matches.length} 项` : `发现 ${available.length} 项`)
      : (scanning ? '正在读取应用清单…' : '未发现可添加的应用');
    if (!visible.length) {
      const empty = textElement('div', 'discovery-empty', query ? '没有找到匹配的应用。' : (scanning ? '正在读取应用清单…' : '系统暂未发现可添加的应用。'));
      ui.availableApps.append(empty);
      return;
    }
    for (const app of visible) {
      const row = textElement('article', 'available-app-row');
      const info = textElement('div', 'available-app-info');
      info.append(textElement('strong', 'available-app-name', app.label || '未命名应用'));
      const kind = textElement('span', 'available-app-kind', app.web_app ? `${app.web_app.browser} · ${app.web_app.profile_directory}` : friendlyAdapter(app.adapter));
      if (app.source === 'windows-store') {
        kind.append(textElement('span', 'available-app-source', '商店应用'));
      }
      if (app.web_app) kind.append(textElement('span', 'available-app-source', 'Web 应用'));
      info.append(kind);
      if (app.source === 'windows-store') {
        const path = textElement('span', 'available-app-path', app.path || '未设置路径');
        path.title = app.path || '未设置路径';
        info.append(path);
      }
      info.append(textElement('span', 'available-app-hint', app.launchable === false ? app.unavailable_reason
        : (app.web_app ? (isWindows()
          ? '默认独立窗口与资料，首次需重新登录；添加后可开启“使用原应用数据”共享原所属 Profile。同浏览器其他窗口也可能走代理。'
          : (isLinux() ? '默认独立窗口与资料，首次需重新登录；添加后可开启“使用原应用数据”，开启或启动前请完全退出占用原资料根的浏览器。'
                       : '独立窗口与资料，首次需重新登录。')) : compatibilityHint(app.adapter))));
      const button = textElement('button', 'button button-secondary discovery-add');
      button.type = 'button';
      const alreadyAdded = saved.some((savedApp) => sameApp(savedApp, app));
      button.dataset.added = String(alreadyAdded);
      button.dataset.unavailable = String(app.launchable === false);
      button.disabled = busy || alreadyAdded || app.launchable === false;
      button.textContent = alreadyAdded ? '已添加' : (app.launchable === false ? '暂不可用' : '添加');
      if (app.launchable === false) button.title = app.unavailable_reason || '尚未解析到应用启动网址，请关闭浏览器后重新扫描。';
      button.setAttribute('aria-label', `${alreadyAdded ? '已添加' : '添加'} ${app.label || '应用'}`);
      button.addEventListener('click', () => addDiscoveredApp(app));
      row.append(info, button);
      ui.availableApps.append(row);
    }
    if (matches.length > visible.length) {
      const controls = textElement('div', 'discovery-more');
      controls.append(textElement('span', '', `已显示 ${visible.length} / ${matches.length} 项`));
      const more = textElement('button', 'button button-secondary discovery-expand', `显示更多（${Math.min(24, matches.length - visible.length)} 项）`);
      more.type = 'button';
      more.addEventListener('click', () => {
        ui.availableApps.dataset.limit = String(limit + 24);
        renderAvailableApps();
      });
      const all = textElement('button', 'button button-secondary discovery-expand', `显示全部（${matches.length} 项）`);
      all.type = 'button';
      all.addEventListener('click', () => {
        ui.availableApps.dataset.limit = String(Number.MAX_SAFE_INTEGER);
        renderAvailableApps();
      });
      controls.append(more, all);
      ui.availableApps.append(controls);
    }
  }

  async function addDiscoveredApp(app) {
    if (busy || !app || !app.path || !app.adapter || app.launchable === false) return;
    const label = String(app.label || app.path);
    const args = Array.isArray(app.args) ? app.args : [];
    await mutate('/api/apps', { body: { label, path: app.path, adapter: app.adapter, args, enabled: true,
      ...(app.store_binding ? { store_binding: app.store_binding } : {}),
      ...(app.web_app ? { web_app: app.web_app, use_original_data: false } : {}) } });
  }

  function formatMbps(value) {
    return typeof value === 'number' && Number.isFinite(value) && value > 0 ? `${value.toFixed(1)} Mbps` : '失败';
  }

  function latencyTone(value) {
    if (value === null) return ' is-failed';
    if (!Number.isInteger(value)) return '';
    if (value <= 150) return ' is-fast';
    if (value <= 400) return ' is-medium';
    return ' is-slow';
  }

  function renderBatchProgress() {
    if (!ui.nodeProgressWrap) return;
    ui.nodeProgressWrap.hidden = !batchProgress.active;
    if (!batchProgress.active) return;
    if (ui.nodeProgressLabel) ui.nodeProgressLabel.textContent = batchProgress.label || '正在测试…';
    if (ui.nodeProgressCount) ui.nodeProgressCount.textContent = `${batchProgress.done} / ${batchProgress.total}`;
    if (ui.nodeProgressBar) {
      ui.nodeProgressBar.max = Math.max(1, batchProgress.total);
      ui.nodeProgressBar.value = Math.min(batchProgress.done, Math.max(1, batchProgress.total));
    }
  }

  let draggedNode = null;
  async function moveNode(name, target) {
    const order = sortedNodes().map(nodeName);
    const index = order.indexOf(name);
    if (index < 0 || target < 0 || target >= order.length || index === target) return;
    order.splice(index, 1);
    order.splice(target, 0, name);
    if (await mutate('/api/node-order', { body: {order} })) {
      $('node-sort').value = 'custom';
      renderNodes();
      setNotice('已保存自定义顺序。');
    }
  }

  let measurementEpoch = 0;
  function clearMeasurements() {
    measurementEpoch++;
    nodeResults.clear();
    nodeSpeedResults.clear();
    cancelSpeedtestAll = true;
  }
  for (const event of ['offline', 'online']) window.addEventListener?.(event, () => {
    clearMeasurements();
    renderNodes();
  });
  if (typeof navigator !== 'undefined') navigator.connection?.addEventListener?.('change', () => {
    clearMeasurements();
    renderNodes();
  });

  const nodeName = node => typeof node === 'string' ? node : node.name;
  function sortedNodes() {
    const sort = $('node-sort')?.value;
    const order = new Map((state?.node_order || []).map((key, i) => [key, i]));
    const rank = node => {
      const name = nodeName(node);
      if (sort === 'delay') return nodeResults.get(name) ?? Infinity;
      if (sort === 'download' || sort === 'upload') {
        return -(nodeSpeedResults.get(name)?.[sort + '_peak_mbps'] ?? -Infinity);
      }
      return order.get(name) ?? Infinity;
    };
    return [...(state?.nodes || [])].sort((a, b) => rank(a) - rank(b));
  }

  function renderNodes() {
    const nodes = sortedNodes();
    const signature = JSON.stringify([nodes, state?.selected_node, state?.running,
      Array.from(nodeResults), Array.from(testingNodes), testingAllNodes,
      Array.from(nodeSpeedResults), Array.from(speedtestingNodes), speedtestingAllNodes]);
    if (signature === lastNodeSignature) return;
    lastNodeSignature = signature;
    ui.nodeCards.replaceChildren();
    if (!nodes.length) {
      ui.nodeCards.append(textElement('div', 'field-hint', state?.imported ? '配置中没有可选择的节点' : '请展开下方“配置导入”导入 YAML 配置'));
      return;
    }
    for (const node of nodes) {
      const name = typeof node === 'string' ? node : node.name;
      const type = typeof node === 'string' ? '' : node.type;
      const selected = name === state.selected_node;
      const card = textElement('div', `node-card${selected ? ' is-selected' : ''}`);
      const select = textElement('button', 'node-card-select');
      select.type = 'button';
      select.setAttribute('aria-pressed', String(selected));
      select.append(textElement('strong', '', name), textElement('span', 'node-card-sub', selected ? `${type || '节点'} · 当前使用` : (type || '点击选择')));
      const speed = nodeSpeedResults.get(name);
      if (speedtestingNodes.has(name)) {
        select.append(textElement('span', 'node-card-metrics', '正在测速（下载/上传峰值）…'));
      } else if (speed) {
        const failed = !speed.reachable || (speed.download_peak_mbps == null && speed.upload_peak_mbps == null);
        const text = failed
          ? '峰值测速失败'
          : `↓ ${formatMbps(speed.download_peak_mbps)} · ↑ ${formatMbps(speed.upload_peak_mbps)}`;
        const metricsEl = textElement('span', `node-card-metrics${failed ? ' is-failed' : ''}`, text);
        if (!failed && (speed.download_avg_mbps != null || speed.upload_avg_mbps != null)) {
          metricsEl.title = `均值：下载 ${formatMbps(speed.download_avg_mbps)} · 上传 ${formatMbps(speed.upload_avg_mbps)}`;
        }
        select.append(metricsEl);
      }
      select.addEventListener('click', () => { if (!selected) mutate('/api/node', { body: { name } }); });
      card.draggable = true;
      card.addEventListener('dragstart', event => {
        draggedNode = name;
        event.dataTransfer.setData('application/x-ruleproxy-node', 'move');
      });
      card.addEventListener('dragover', event => { if (draggedNode) event.preventDefault(); });
      card.addEventListener('drop', event => {
        if (!draggedNode) return;
        event.preventDefault();
        moveNode(draggedNode, nodes.indexOf(node));
        draggedNode = null;
      });
      card.addEventListener('dragend', () => { draggedNode = null; });
      select.addEventListener('keydown', event => {
        if (!event.altKey || !['ArrowUp','ArrowDown'].includes(event.key)) return;
        event.preventDefault();
        moveNode(name, nodes.indexOf(node) + (event.key === 'ArrowUp' ? -1 : 1));
      });
      const actions = textElement('div', 'node-card-actions');
      const result = nodeResults.get(name);
      const label = testingNodes.has(name) ? '测试中…' : result === null ? '失败' : Number.isInteger(result) ? `${result} ms` : '延迟';
      const test = textElement('button', `node-card-test${latencyTone(result)}`, label);
      test.type = 'button';
      test.dataset.node = name;
      test.title = `测试 ${name} 到 Google 204 页面的延迟`;
      test.addEventListener('click', () => testNode(name));
      const speedFailed = !!speed && (!speed.reachable || (speed.download_peak_mbps == null && speed.upload_peak_mbps == null));
      const speedLabel = speedtestingNodes.has(name) ? '测速中…' : (speedFailed ? '失败' : (speed ? '重测' : '测速'));
      const speedButton = textElement('button', `node-card-speedtest${speedFailed ? ' is-failed' : ''}`, speedLabel);
      speedButton.type = 'button';
      speedButton.dataset.node = name;
      speedButton.title = `通过本机独立测速通道测试 ${name} 的下载与上传峰值速度，不影响当前使用的节点`;
      speedButton.addEventListener('click', () => speedtestNode(name));
      actions.append(test, speedButton);
      card.append(select, actions);
      ui.nodeCards.append(card);
    }
  }

  async function testNode(name) {
    if (!state?.running || testingNodes.has(name) || speedtestingNodes.has(name) || !state.token) return;
    const epoch = measurementEpoch;
    testingNodes.add(name);
    renderNodes();
    renderControls();
    try {
      const response = await fetch('/api/node-test', { method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-RuleProxy-Token': state.token },
        body: JSON.stringify({ name }) });
      const result = await response.json();
      if (epoch !== measurementEpoch) return;
      if (!response.ok) throw new Error(result.error || '节点测试失败');
      nodeResults.set(name, result.reachable ? result.delay : null);
    } catch (error) {
      if (epoch !== measurementEpoch) return;
      nodeResults.set(name, null);
      showError(error.message || '节点测试失败');
    } finally {
      testingNodes.delete(name);
      renderNodes();
      renderControls();
    }
  }

  async function speedtestNode(name) {
    if (!state?.running || speedtestingNodes.size > 0 || !state.token) return;
    const epoch = measurementEpoch;
    speedtestingNodes.add(name);
    renderNodes();
    renderControls();
    try {
      const response = await fetch('/api/node-speedtest', { method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-RuleProxy-Token': state.token },
        body: JSON.stringify({ name }) });
      const result = await response.json();
      if (epoch !== measurementEpoch) return;
      if (!response.ok) throw new Error(result.error || '节点峰值测速失败');
      if (Number.isInteger(result.delay)) nodeResults.set(name, result.delay);
      else if (result.reachable === false) nodeResults.set(name, null);
      nodeSpeedResults.set(name, result);
    } catch (error) {
      if (epoch !== measurementEpoch) return;
      nodeSpeedResults.set(name, { reachable: false, download_peak_mbps: null, upload_peak_mbps: null });
      showError(error.message || '节点峰值测速失败');
    } finally {
      speedtestingNodes.delete(name);
      renderNodes();
      renderControls();
    }
  }

  async function testAllNodes() {
    if (!state?.running || testingAllNodes || speedtestingAllNodes) return;
    const names = (state.nodes || []).map((node) => typeof node === 'string' ? node : node.name);
    const epoch = measurementEpoch;
    testingAllNodes = true;
    batchProgress = { active: names.length > 0, label: '正在并发测试全部节点延迟…', done: 0, total: names.length };
    renderBatchProgress();
    renderControls();
    let next = 0;
    try {
      await Promise.all(Array.from({ length: Math.min(8, names.length) }, async () => {
        while (next < names.length && state?.running && epoch === measurementEpoch) {
          const target = names[next++];
          await testNode(target);
          batchProgress.done += 1;
          renderBatchProgress();
        }
      }));
    } finally {
      testingAllNodes = false;
      batchProgress = { active: false, label: '', done: 0, total: 0 };
      renderBatchProgress();
      renderNodes();
      renderControls();
    }
  }

  async function speedtestAllNodes() {
    if (speedtestingAllNodes) {
      cancelSpeedtestAll = true;
      batchProgress.label = '正在等待当前节点结束后停止…';
      renderBatchProgress();
      renderControls();
      return;
    }
    if (!state?.running || testingAllNodes || speedtestingNodes.size > 0) return;
    const names = (state.nodes || []).map((node) => typeof node === 'string' ? node : node.name);
    speedtestingAllNodes = true;
    cancelSpeedtestAll = false;
    batchProgress = { active: names.length > 0, label: '正在初始化一键测速…', done: 0, total: names.length };
    renderBatchProgress();
    renderControls();
    try {
      for (const name of names) {
        if (cancelSpeedtestAll || !state?.running) break;
        batchProgress.label = `正在测速：${name}`;
        renderBatchProgress();
        await speedtestNode(name);
        batchProgress.done += 1;
        renderBatchProgress();
      }
    } finally {
      speedtestingAllNodes = false;
      cancelSpeedtestAll = false;
      batchProgress = { active: false, label: '', done: 0, total: 0 };
      renderBatchProgress();
      renderNodes();
      renderControls();
    }
  }

  let syncing = false;
  let editingDav = false;
  const davActions = ['save', 'check', 'pull', 'push', 'merge', 'forget'];
  const davFields = ['url', 'user', 'password'];

  function renderDav(next) {
    const sync = next?.webdav;
    if (!sync || !$('dav-status')) return;
    const configured = sync.configured;
    const account = !configured || editingDav;
    $('dav-account').hidden = !account;
    $('dav-cancel').hidden = !configured;
    $('dav-first').hidden = configured;
    $('dav-connected').hidden = account;
    if (!syncing) {
      $('dav-status').textContent = sync.status==='尚未同步' && !configured ? '尚未配置' : sync.status;
      $('dav-status').classList.toggle('is-error', !!sync.failed);
      $('dav-selection').checked = sync.selection;
      $('dav-dns').checked = sync.dns;
    }
    for (const action of [...davActions, ...davFields, 'edit', 'cancel', 'selection', 'dns']) {
      $('dav-' + action).disabled = syncing || !next.token;
    }
    $('dav-push').disabled ||= !next.imported;
    $('dav-pull').disabled ||= next.running;
    $('dav-merge').disabled ||= next.running;
    const hint = next.running ? '停止核心后可拉取或合并。' : (!next.imported ? '本机还没有配置，可先拉取。导入配置后才能上传。' : '');
    $('dav-hint').textContent = hint;
    $('dav-hint').hidden = !hint;
  }

  function render(stateValue) {
    if (state?.measurement_id !== stateValue?.measurement_id || state?.running !== stateValue?.running) clearMeasurements();
    if (stateValue?.webdav) renderDav(stateValue);
    state = stateValue;
    if (!state) return;
    const linux = /linux/i.test(String(state.platform || ''));
    ui.platform.textContent = state.platform || '本机服务';
    ui.storeAppsNote.hidden = !isWindows();
    ui.webAppsNote.hidden = !isWindows() && !linux;
    ui.webAppsNote.textContent = isWindows()
      ? '支持从 Chrome、Edge 等浏览器安装的 Web 应用。默认使用独立资料，首次需重新登录；添加后可选择“使用原应用数据”，共享原所属 Profile 的登录资料与浏览器配置，资料修改互通。开关下次启动生效；同一浏览器程序的其他窗口也可能受 Windows 路径代理影响。'
      : (linux ? '支持已识别的 Chromium 系 Web 应用。默认使用独立资料，首次需重新登录；添加后可选择“使用原应用数据”，精确使用原所属 Profile，资料修改互通。开启或启动前请完全退出占用原资料根的浏览器（含后台进程）；开关下次启动生效，已有快捷方式跟随保存的选择。' : '');
    ui.statusDot.className = `status-indicator ${state.running ? 'is-running' : ''}`;
    ui.statusTitle.textContent = state.running ? '核心正在运行' : (state.imported ? '配置已就绪' : '等待导入配置');
    const scope = isGlobal() ? '全局系统代理' : '选中应用';
    ui.statusDetail.textContent = state.imported ? scope + '  ·  通过当前节点转发，保留拒绝规则' : '从「配置」导入 YAML 或通过「同步」拉取配置';
    if (ui.activeNodePill) {
      ui.activeNodePill.hidden = !state.selected_node;
      ui.activeNodePill.textContent = state.selected_node ? `当前节点：${state.selected_node}` : '';
      ui.activeNodePill.title = state.selected_node || '';
    }
    const nodeCount = Array.isArray(state.nodes) ? state.nodes.length : 0;
    if (ui.nodeCountBadge) ui.nodeCountBadge.textContent = `${nodeCount} 个节点`;
    const appsList = Array.isArray(state.apps) ? state.apps : [];
    const activeAppCount = appsList.filter((app) => app.active).length;
    if (ui.appsCountBadge) {
      ui.appsCountBadge.textContent = activeAppCount > 0 ? `${appsList.length} 个应用 · ${activeAppCount} 个运行中` : `${appsList.length} 个应用`;
    }
    if (typeof initializedDrawers !== 'undefined' && !initializedDrawers) {
      if (ui.configDrawer) ui.configDrawer.open = !state.imported;
      if (ui.discoveryDrawer) ui.discoveryDrawer.open = appsList.length === 0 && !isGlobal();
      initializedDrawers = true;
    }
    ui.configState.textContent = state.imported ? '已导入' : '尚未导入';
    ui.configState.className = `pill ${state.imported ? 'pill-ready' : ''}`;
    if (document.activeElement !== ui.core) ui.core.value = state.core_path || '';
    renderNodes();
    ui.nodeHint.textContent = '拖动节点或按 Alt + ↑ ↓ 调整顺序。' + (state.running ? '点击卡片切换节点；延迟测 Google 204，测速经本机独立测速通道测下载/上传峰值（Mbps），不切换当前正在使用的节点。' : '点击卡片选择节点；启动核心后可测试延迟与下载/上传峰值速度。');
    ui.proxy.textContent = state.proxy_url || '等待配置';
    const ports = state.ports || {};
    const portParts = [];
    if (ports.mixed && !state.proxy_url) portParts.push(`混合端口 ${ports.mixed}`);
    if (ports.panel) portParts.push(`面板 ${ports.panel}`);
    ui.ports.textContent = portParts.length ? portParts.join(' · ') : '端口：—';
    ui.version.textContent = state.version ? `版本：${state.version}` : '版本：—';
    ui.footerVersion.textContent = state.version ? `· ${state.version}` : '';
    const warnings = Array.isArray(state.warnings) ? state.warnings : [];
    ui.configWarnings.replaceChildren(...warnings.map((warning) => textElement('li', '', warning)));
    ui.configNotes.hidden = warnings.length === 0;
    ui.hostedNote.hidden = !state.hosted;
    ui.filesNote.hidden = !state.files_dir;
    ui.filesNote.textContent = state.files_dir
      ? `隔离应用可以读写下载文件夹 ${state.files_dir}：下载的文件保存在这里，要上传的文件也请先放到这里。家目录里的其他文件对隔离应用不可见。`
      : '';
    const protection = state.protection || {};
    const supported = !!protection.supported;
    if (ui.captureMode) ui.captureMode.value = state.capture_mode || 'applications';
    if (ui.captureModeDetail) ui.captureModeDetail.textContent = isGlobal()
      ? '全局只接管遵循系统代理的应用。停止后自动恢复原系统代理。'
      : (isWindows() ? '按所选程序及辅助路径接管。同一路径的其他窗口也可能受影响。'
                      : '从面板启动的应用进入独立隔离，其他应用继续使用原网络。');
    ui.stop.textContent = needsRecovery(state) ? '重试恢复网络与清理'
      : (isGlobal() ? '停止并恢复系统代理' : (isWindows() ? '关闭本工具启动的应用并停止' : '关闭受保护应用并停止'));
    ui.protectionCard.className = `protection-card ${supported ? 'is-supported' : 'is-unsupported'}`;
    if (ui.protectionToggle) ui.protectionToggle.classList?.toggle('is-unsupported', !supported);
    if (ui.protectionDrawer && typeof userTouchedProtectionDrawer !== 'undefined' && !userTouchedProtectionDrawer) {
      ui.protectionDrawer.open = !supported;
      ui.protectionToggle?.setAttribute?.('aria-expanded', String(!supported));
      const chevron = ui.protectionToggle?.querySelector?.('.health-chevron');
      if (chevron) chevron.textContent = supported ? '详情 ▾' : '收起 ▴';
    }
    ui.protectionBadge.textContent = !supported ? '不可用，启动受阻'
      : (isGlobal() ? '全局系统代理可用' : (isWindows() ? '应用代理可用' : '隔离能力可用'));
    ui.protectionDetail.textContent = (protection.detail || (supported ? '本机后端可用，应用状态见下方。' : '本机未报告可用代理或隔离能力，应用启动已阻断。'));
    ui.protectionBackend.textContent = protection.backend ? `运行后端：${protection.backend}` : '';
    const elevated = isWindows() && state.process_elevated === true;
    ui.processPermissionNote.hidden = !elevated;
    ui.processPermissionNote.textContent = elevated ? '当前以管理员权限运行；从面板启动的应用将继承该权限。' : '';
    ui.protectionLimitations.replaceChildren();
    const limitations = Array.isArray(protection.limitations) ? protection.limitations : [];
    ui.protectionLimitations.hidden = limitations.length === 0;
    for (const limitation of limitations) ui.protectionLimitations.append(textElement('li', '', limitation));
    const autostart = state.autostart || 'unsupported';
    ui.autostartRow.hidden = autostart === 'unsupported';
    ui.autostartRow.classList.toggle('is-stale', autostart === 'stale');
    ui.autostart.checked = autostart === 'on';
    ui.autostartDetail.textContent = autostart === 'stale' ? AUTOSTART_STALE_TEXT : AUTOSTART_TEXT;
    ui.appGuardRow.hidden = !isWindows() || isGlobal();
    ui.appGuard.checked = state.windows_app_guard === true;
    ui.localIpcRow.hidden = !isWindows() || isGlobal();
    ui.localIpcSummary.textContent = localIpcSummary(state);
    ui.localIpcRow.classList.toggle('is-stale', !!protection.status?.local_ipc?.error || protection.status?.local_ipc?.state === 'failed');
    ui.advancedNetwork.hidden = !isWindows() || isGlobal();
    ui.advancedNetworkSummary.textContent = networkSummary(state);
    if (isWindows() && !isGlobal() && state.windows_network) renderNetwork(state);
    const systemOption = ui.captureMode?.querySelector?.('option[value="global"]');
    if (systemOption) systemOption.textContent = isWindows() ? '全局系统代理（WinINet）' : '全局（系统代理）';
    ui.coreSettings.hidden = isWindows();
    ui.relatedField.hidden = !isWindows();
    const ordinaryOption = ui.appAdapter.querySelector('option[value="environment"]');
    if (ordinaryOption) ordinaryOption.textContent = isWindows() ? '普通应用（使用所选联网模式）' : '遵循代理环境变量的应用（不兼容即阻断）';
    if (isGlobal()) {
      $('connection-intro').textContent = '启动后把系统代理指向本机核心，遵循系统代理的程序都会经过规则。';
      $('protection-note').textContent = '不读取系统代理的程序仍会直连。切换模式前请先停止。';
      $('apps-intro').textContent = '全局模式下，从面板启动的应用额外继承代理环境变量；其余程序按系统代理设置联网。';
      $('compatibility-note').textContent = '全局模式不安装 TUN、不改防火墙和 DNS；恢复系统代理失败时请按提示重试，指向不可用端口期间可能暂时无法联网。';
    } else if (isWindows()) {
      $('connection-intro').textContent = '启动核心后，应用条目的程序路径交给 ProxiFyre 转发。';
      $('protection-note').textContent = '兼容模式下，同一路径的所有实例都会受规则影响。已有连接需重启应用；关闭单个实例不会取消路径规则，关闭对应开关或停止核心才会取消。';
      $('apps-intro').textContent = '开启应用开关即加入接管清单。可展开条目设置范围；实际出口请查看高级网络设置中的实时联网诊断。';
      $('compatibility-note').textContent = 'DNS 默认直连。IPv6 分片或引擎停止时可能直连。规则状态只代表配置已应用，不能确认每条连接的出口。';
    } else {
      $('connection-intro').textContent = '应用从面板启动并进入独立隔离后使用代理。';
      $('protection-note').textContent = '仅面板或快捷方式启动的隔离实例受保护；其他已有实例保持原网络。';
      $('apps-intro').textContent = '已添加的应用显示待启动；启动后进入独立网络隔离。';
      $('compatibility-note').textContent = 'Linux 按应用模式继续使用独立命名空间；不支持的流量阻断。';
    }
    ui.availablePaths.replaceChildren();
    for (const app of (Array.isArray(state.available_apps) ? state.available_apps : [])) {
      const option = document.createElement('option');
      option.value = app.path || '';
      option.label = app.label || '';
      ui.availablePaths.append(option);
    }
    renderAvailableApps();
    renderApps();
    renderControls();
  }

  // While the app list is being scanned in the background, check back soon instead of
  // waiting for the next regular refresh.
  let scanTimer = 0;
  function followScan(scanning) {
    if (!scanning || scanTimer) return;
    scanTimer = window.setTimeout(() => {
      scanTimer = 0;
      readState({ quiet: true });
    }, 1500);
  }

  async function readState({ quiet = false, refreshApps = false } = {}) {
    if (stopped) return;
    try {
      const response = await fetch(refreshApps ? '/api/state?refresh_apps=1' : '/api/state', { cache: 'no-store' });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || '无法读取本机服务状态。');
      render(result);
      followScan(result.apps_scanning);
      if (result.error) showError(result.error, 'state');
      else if (!quiet || ui.error.dataset.source === 'state') showError('');
    } catch (error) {
      if (!quiet || !state) showError(error.message || '无法连接本机服务。请确认 RuleProxy 服务正在运行。');
      if (!state) {
        ui.statusTitle.textContent = '无法连接本机服务';
        ui.statusDetail.textContent = '请确认 RuleProxy 服务正在运行';
      }
    }
  }

  async function mutate(url, { method = 'POST', body = {} } = {}, options = {}) {
    if (busy) return null;
    setBusy(true);
    showError('');
    try {
      if (!state || !state.token) throw new Error('本机安全令牌尚未就绪，请稍后重试。');
      const response = await fetch(url, {
        method,
        headers: { 'Content-Type': 'application/json', 'X-RuleProxy-Token': state.token },
        body: method === 'DELETE' ? undefined : JSON.stringify(body),
      });
      const result = response.status === 204 ? {} : await response.json();
      if (!response.ok) throw new Error(result.error || '操作未完成，请检查输入后重试。');
      if (options.launch) {
        const detail = result.detail ? ` ${result.detail}` : '';
        showError('');
        setNotice(`${options.launch}${options.newWindow || result.new_window ? '已请求新开窗口' : '已启动'}。${detail}`);
        await readState({ quiet: true });
      } else if (options.stopped) {
        showError('');
        setNotice(`${options.stopped}的${isWindows() || isGlobal() ? '实例' : '隔离实例'}已关闭。`);
        await readState({ quiet: true });
      } else if (options.stoppingCore) {
        showError('');
        if (result && result.token) render(result);
        else await readState({ quiet: true });
        setNotice('本工具启动的应用实例已关闭，本机核心已停止。');
      } else if (options.launchAll) {
        showLaunchResults(result.results || []);
        await readState({ quiet: true });
      } else if (options.quit) {
        // The panel is shutting down; there is no state left to read.
      } else if (options.notice) {
        showError('');
        if (result && result.token) render(result);
        else await readState({ quiet: true });
        setNotice(typeof options.notice === 'function' ? options.notice(result) : options.notice);
      } else {
        if (result && result.token) render(result);
        else await readState({ quiet: true });
      }
      return result;
    } catch (error) {
      showError(error.message || '操作未完成，请重试。');
      return null;
    } finally {
      setBusy(false);
    }
  }

  function setNotice(message) {
    delete ui.error.dataset.source;
    ui.error.className = 'notice success-notice';
    ui.error.textContent = message;
    ui.error.hidden = false;
    window.setTimeout(() => {
      if (stopped) return;  // keep the final "panel has quit" message
      if (ui.error.classList.contains('success-notice')) ui.error.hidden = true;
      ui.error.className = 'notice error-notice';
    }, 5000);
  }

  function showLaunchResults(results) {
    const alreadyRunning = results.filter((item) => item.error && /已经在隔离中运行/.test(item.error));
    const failures = results.filter((item) => item.error && !/已经在隔离中运行/.test(item.error));
    if (!failures.length) {
      setNotice(`已处理 ${results.length} 个应用${alreadyRunning.length ? `，其中 ${alreadyRunning.length} 个${isWindows() || isGlobal() ? '已在运行' : '已在隔离中运行'}` : ''}。`);
      return;
    }
    const summary = failures.map((item) => `${item.label || '应用'}：${item.error}`).join('；');
    showError(`部分应用未能启动：${summary}`);
  }

  function launchApp(app) {
    if (!state || !state.running || !state.protection || !state.protection.supported || !app.enabled || app.active || app.cleanup_pending || app.profile_preparing) return;
    mutate(`/api/apps/${encodeURIComponent(app.id)}/launch`, {}, { launch: app.label || '应用' });
  }

  function launchNewWindow(app) {
    if (!state || !state.running || !state.protection || !state.protection.supported
        || needsRecovery(state) || !app.enabled || app.cleanup_pending || app.profile_preparing) return;
    mutate(`/api/apps/${encodeURIComponent(app.id)}/launch`, { body: { new_window: true } }, {
      launch: app.label || '应用',
      newWindow: true,
    });
  }

  function stopApp(app) {
    if (!app.active && !app.cleanup_pending) return;
    mutate(`/api/apps/${encodeURIComponent(app.id)}/stop`, {}, { stopped: app.label || '应用' });
  }

  function removeApp(app) {
    if (app.profile_preparing) return;
    mutate(`/api/apps/${encodeURIComponent(app.id)}`, { method: 'DELETE' });
  }

  ui.file.addEventListener('change', async () => {
    const file = ui.file.files && ui.file.files[0];
    if (!file) return;
    ui.fileName.textContent = file.name;
    try {
      ui.yaml.value = await file.text();
      showError('');
    } catch (_) {
      showError('无法读取这个配置文件，请重试。');
    }
  });

  ui.importButton.addEventListener('click', async () => {
    const yaml = ui.yaml.value.trim();
    if (!yaml) {
      showError('请选择配置文件，或先粘贴 YAML 内容。');
      ui.yaml.focus();
      return;
    }
    const result = await mutate('/api/import', { body: { yaml } });
    if (result) {
      nodeResults.clear();
      nodeSpeedResults.clear();
      renderNodes();
      renderControls();
      if (ui.yaml.value.trim() === yaml) {
        ui.yaml.value = '';
        ui.file.value = '';
        ui.fileName.textContent = '支持 .yaml / .yml';
        if (ui.configDrawer) ui.configDrawer.open = false;
        setNotice('配置已导入。核心仍处于停止状态；需要时再手动启动。');
      } else {
        setNotice('配置已导入；导入期间修改的内容仍保留在编辑框中。');
      }
    }
  });

  function settingsBody() {
    const body = { core_path: ui.core.value.trim() };
    return body;
  }

  ui.saveCore.addEventListener('click', () => mutate('/api/settings', { body: settingsBody() }));
  $('node-sort')?.addEventListener('change', () => { renderNodes(); renderControls(); });
  $('save-order')?.addEventListener('click', async () => {
    const order = sortedNodes().map(nodeName);
    if (await mutate('/api/node-order', {body: {order}})) {
      $('node-sort').value = 'custom';
      renderNodes();
      setNotice('已保存节点顺序。');
    }
  });

  function editDav(editing) {
    editingDav = editing;
    for (const field of davFields) $('dav-' + field).value = '';
    renderDav(state);
    $(editing ? 'dav-url' : 'dav-edit').focus();
  }

  async function syncDav(action) {
    if (syncing || !state?.token) return;
    const warning = {push: '用本机配置覆盖云端？', pull: state.imported ? '用云端配置替换当前配置？' : '拉取云端配置？',
      forget: '清除本机凭据和合并记录？'}[action];
    if (warning && !window.confirm(warning)) return;
    const body = {action};
    if (action === 'save') Object.assign(body, {
      url: $('dav-url').value.trim(), user: $('dav-user').value.trim(), password: $('dav-password').value,
    });
    if (action==='options' || action==='save') Object.assign(body, {
      dns: $('dav-dns').checked, selection: $('dav-selection').checked,
    });
    syncing = true;
    renderDav(state);
    $('dav-status').classList.remove('is-error');
    $('dav-status').textContent = {check:'正在测试连接…',options:'正在保存范围…',save:'正在保存设置…'}[action] || '正在同步…';
    try {
      const response = await fetch('/api/webdav', {
        method: 'POST', headers: {'Content-Type': 'application/json', 'X-RuleProxy-Token': state.token},
        body: JSON.stringify(body)
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error);
      if (action==='save' || action==='forget') {
        editingDav = false;
        for (const field of davFields) $('dav-' + field).value = '';
      }
      syncing = false;
      render(result);
    } catch (error) {
      syncing = false;
      renderDav(state);
      $('dav-status').textContent = error.message || 'WebDAV 不可用';
      $('dav-status').classList.add('is-error');
    }
  }
  for (const action of davActions) $('dav-' + action)?.addEventListener('click', () => syncDav(action));
  for (const field of ['dns', 'selection']) $('dav-' + field)?.addEventListener('change', () => syncDav('options'));
  $('dav-edit')?.addEventListener('click', () => editDav(true));
  $('dav-cancel')?.addEventListener('click', () => editDav(false));
  for (const key of ['sync', 'config']) {
    $('open-' + key)?.addEventListener('click', () => { $(key + '-drawer').open = true; });
  }

  ui.testNodes.addEventListener('click', testAllNodes);
  ui.speedtestNodes?.addEventListener('click', speedtestAllNodes);
  ui.start.addEventListener('click', () => mutate('/api/start'));
  ui.captureMode?.addEventListener('change', async () => {
    const result = await mutate('/api/mode', { body: { capture_mode: ui.captureMode.value } });
    if (!result && state) render(state);
    else if (result?.capture_mode === 'global' && ui.discoveryDrawer) ui.discoveryDrawer.open = false;
  });
  ui.stop.addEventListener('click', () => mutate('/api/stop', {}, { stoppingCore: true }));
  ui.launchAll.addEventListener('click', () => {
    if (!state || !state.running || !state.protection || !state.protection.supported) return;
    mutate('/api/launch-enabled', {}, { launchAll: true });
  });

  ui.autostart.addEventListener('change', async () => {
    const enabled = ui.autostart.checked;
    const result = await mutate('/api/autostart', { body: { enabled } }, {
      notice: enabled ? '已开启：登录后会在后台自动启动面板。' : '已关闭登录后自动启动。',
    });
    if (!result && state) render(state);  // put the switch back when the change failed
  });

  const routePanel = $('route-diagnostics');
  let inspecting = false, observedPolicy = '';
  function routeIdentity(current) {
    const service = current?.protection?.status;
    return JSON.stringify([current?.running, current?.capture_mode, current?.selected_node,
      service?.generation, service?.running, current?.windows_network,
      current?.apps?.filter(app => app.enabled).map(app => [app.id, app.path, app.effective_scope])]);
  }
  function diagnosticControls(sample) {
    const ready = !inspecting && !busy && !!state?.running && isWindows() && !isGlobal()
      && !!state?.apps?.some(app => app.enabled);
    $('inspect-routes').disabled = !ready;
    $('start-sample').disabled = !ready;
    $('start-sample').hidden = !!sample?.active;
    $('cancel-sample').hidden = !sample?.active;
    $('cancel-sample').disabled = !ready;
  }
  function renderDiagnostics(value) {
    const sample = value.sample;
    ui.advancedNetworkSummary.textContent = networkSummary(state, sample);
    const phase = sample.state === 'restore_failed' ? '采样恢复未确认' : sample.active ? '深度采样中，剩余 ' + sample.remaining + ' 秒'
      : ({ completed: '采样完成', cancelled: '已取消采样',
           failed: '采样失败' }[sample.state] || '常规检查');
    const session = { off: '未请求', running: '已启动', missing: '未启动', unknown: '无法确认' };
    const stats = ['已走代理 ' + value.counts.proxied, '存在直连外联 ' + value.counts.direct,
      '被阻断 ' + value.counts.blocked, '无法确认 ' + value.counts.unknown];
    $('diagnostic-summary').textContent = [phase, sample.log_level, value.running ? '引擎运行中' : '引擎未运行',
      'ETW ' + session[value.etw.state], value.controller_available ? '已读取 Mihomo' : 'Mihomo 未确认',
      ...stats, new Date(value.captured_at * 1000).toLocaleTimeString()].join(' · ');
    $('diagnostic-warnings').replaceChildren(...value.warnings.map(line => textElement('li', '', line)));
    const rows = value.rows.map(item => {
      const line = textElement('div', 'route-observation');
      const target = item.remote ? ' → ' + item.remote + ' / ' + item.remote_port : '';
      const title = item.pid ? item.process + ' · PID ' + item.pid + (item.depth ? ' · 子进程' : '') : '引擎报告';
      line.append(textElement('strong', 'route-' + item.state, item.label),
        textElement('span', '', title + ' · ' + item.protocol + (item.port ? ' / ' + item.port : '') + target),
        textElement('small', '', item.reason));
      return line;
    });
    if (!rows.length) rows.push(textElement('p', '', '无法确认 · 本次未找到可归属的活跃连接，请在应用内发起一次联网操作。'));
    $('diagnostic-rows').replaceChildren(...rows);
    $('diagnostic-decisions').hidden = !value.decisions.length;
    $('diagnostic-events').replaceChildren(...value.decisions.map(item => textElement('li', '',
      item.network.toUpperCase() + ' / ' + item.local_port + ' → ' + (item.dns ? 'DNS' : item.remote + ' / ' + item.remote_port))));
  }
  async function inspectRoutes(action = 'inspect') {
    if (busy || inspecting || stopped || !state?.token || !isWindows() || isGlobal()) return;
    if (!state.running || !state.apps.some(app => app.enabled)) return;
    const body = { action };
    if (action === 'start') {
      if (!window.confirm('开启 20 秒深度采样？开始与结束会短暂重启 ProxiFyre 服务，可能影响现有连接及已退出父进程的在跑子进程继承链。临时抓包可能包含全机报文内容。结束或取消后清除本次临时文件并自动恢复 Info。')) return;
      body.confirmed = true;
    }
    const requestPolicy = routeIdentity(state);
    let sample = state.protection?.status?.sample;
    inspecting = true;
    diagnosticControls(sample);
    try {
      const response = await fetch('/api/windows/diagnostics', { method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-RuleProxy-Token': state.token },
        body: JSON.stringify(body) });
      const value = await response.json();
      if (requestPolicy !== routeIdentity(state)) return;
      if (!response.ok) throw new Error(value.error || '无法确认联网状态。');
      sample = value.sample;
      renderDiagnostics(value);
    } catch (error) {
      if (requestPolicy === routeIdentity(state)) clearDiagnostics(error.message);
    } finally {
      inspecting = false;
      diagnosticControls(requestPolicy === routeIdentity(state) ? sample : state?.protection?.status?.sample);
    }
  }
  function clearDiagnostics(message) {
    $('diagnostic-summary').textContent = message;
    $('diagnostic-rows').replaceChildren();
    $('diagnostic-warnings').replaceChildren();
    $('diagnostic-events').replaceChildren();
    $('diagnostic-decisions').hidden = true;
  }
  routePanel?.addEventListener('toggle', () => { if (routePanel.open) inspectRoutes(); });
  $('inspect-routes')?.addEventListener('click', () => inspectRoutes());
  $('start-sample')?.addEventListener('click', () => inspectRoutes('start'));
  $('cancel-sample')?.addEventListener('click', () => inspectRoutes('cancel'));

  let savedNetwork = '';
  function renderNetwork(next) {
    if (routePanel) {
      diagnosticControls(next.protection?.status?.sample);
      const policy = routeIdentity(next);
      if (!next.running || !next.apps?.some(app => app.enabled)) clearDiagnostics('请先启动核心，并启用至少一个应用。');
      else if (observedPolicy && policy !== observedPolicy) clearDiagnostics('应用、节点或策略已变化，请重新检查连接。');
      observedPolicy = policy;
    }
    const network = next.windows_network;
    const signature = JSON.stringify(network);
    if (signature !== savedNetwork) {
      savedNetwork = signature;
      ui.dnsProxy.checked = network.dns.mode === 'Proxy';
      ui.dnsServer.value = network.dns.serverOverride || '';
      ui.dnsServer.disabled = !ui.dnsProxy.checked;
      ui.ipv6.value = network.ipv6;
      ui.excludes.value = network.excludes.join('\n');
    }
    const result = next.ipv6_available == null ? '待启动检测' : (next.ipv6_available ? '允许双栈' : '仅 IPv4');
    $('ipv6-probe').textContent = '自动模式检查本机路由，并通过当前节点访问 Cloudflare IPv6 测试地址。无法确认时仅用 IPv4。'
      + (network.ipv6 === 'auto' ? ' 当前：' + result + '。' : '') + 'IPv6 分片可能直连。';
  }

  ui.dnsProxy?.addEventListener('change', () => { ui.dnsServer.disabled = !ui.dnsProxy.checked; });
  ui.networkSave?.addEventListener('click', async () => {
    const dns = { mode: ui.dnsProxy.checked ? 'Proxy' : 'Direct' };
    if (ui.dnsProxy.checked && ui.dnsServer.value.trim()) dns.serverOverride = ui.dnsServer.value.trim();
    const excludes = ui.excludes.value.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
    const body = { dns, excludes, ipv6: ui.ipv6.value };
    ui.networkFeedback.textContent = '正在核对设置…';
    savedNetwork = '';
    const result = await mutate('/api/windows/network', { body });
    ui.networkFeedback.textContent = result ? '已保存。策略变化后请重新建立连接。' : '未保存，请查看错误提示。';
    if (!result && state) renderNetwork(state);
  });

  ui.appGuard.addEventListener('change', async () => {
    const enabled = ui.appGuard.checked;
    const result = await mutate('/api/app-guard', { body: { enabled } }, {
      notice: enabled ? '基础出站守卫已配置；本机通信将自动核验，以组件实际状态为准。' : '出站守卫已关闭。',
    });
    if (!result && state) render(state);  // put the switch back when the change failed
  });

  ui.quit.addEventListener('click', async () => {
    if (busy || !state) return;
    if (!window.confirm('退出面板会关闭此工具启动的应用，并停止核心。确定退出吗？')) return;
    const isWindows = /windows|win32|win64/i.test(String(state.platform || ''));
    if (!await mutate('/api/quit', {}, { quit: true })) return;
    stopped = true;
    ui.statusDot.className = 'status-indicator';
    ui.statusTitle.textContent = '面板已退出';
    ui.statusDetail.textContent = '可以关闭此页面';
    ui.error.className = 'notice success-notice';
    ui.error.textContent = isWindows
      ? '面板已退出，本工具启动的应用已关闭，核心已停止。需要时双击 Start-Windows.cmd 或应用的快捷方式即可重新打开。'
      : '面板已退出，受保护应用已关闭，核心已停止。需要时运行 sh start-linux.sh 或点应用的快捷方式即可重新打开。';
    ui.error.hidden = false;
    renderControls();
  });

  ui.appSearch.addEventListener('input', renderAvailableApps);
  ui.refreshApps.addEventListener('click', async () => {
    if (busy || refreshingApps) return;
    refreshingApps = true;
    renderControls();
    try {
      await readState({ refreshApps: true });
    } finally {
      refreshingApps = false;
      renderControls();
    }
  });

  ui.addApp.addEventListener('click', () => {
    const label = ui.appLabel.value.trim();
    const path = ui.appPath.value.trim();
    if (!label || !path) {
      showError('请填写应用名称和程序路径。');
      (!label ? ui.appLabel : ui.appPath).focus();
      return;
    }
    const args = ui.appArgs.value.split(/\r?\n/).map((arg) => arg.trim()).filter(Boolean);
    const related_paths = isWindows() ? ui.relatedPaths.value.split(/\r?\n/).map((value) => value.trim()).filter(Boolean) : [];
    mutate('/api/apps', { body: { label, path, adapter: ui.appAdapter.value, args, related_paths, enabled: true } }).then((result) => {
      if (!result) return;
      ui.appLabel.value = '';
      ui.appPath.value = '';
      ui.appArgs.value = '';
      ui.relatedPaths.value = '';
      ui.appLabel.focus();
    });
  });

  ui.appPath.addEventListener('change', () => {
    const match = (state && state.available_apps || []).find((app) => app.path === ui.appPath.value);
    if (!match) return;
    if (!ui.appLabel.value.trim()) ui.appLabel.value = match.label || '';
    if (Array.from(ui.appAdapter.options).some((option) => option.value === match.adapter)) ui.appAdapter.value = match.adapter;
  });

  // Theme switcher (auto / light / dark), persisted safely in localStorage.
  const THEME_ORDER = ['auto', 'light', 'dark'];
  const THEME_LABELS = { auto: '外观：自动', light: '外观：浅色', dark: '外观：深色' };
  function applyTheme(mode) {
    const next = THEME_ORDER.includes(mode) ? mode : 'auto';
    if (typeof document !== 'undefined' && document.documentElement) {
      if (next === 'auto') document.documentElement.removeAttribute('data-theme');
      else document.documentElement.setAttribute('data-theme', next);
    }
    if (ui.themeToggle) {
      ui.themeToggle.textContent = THEME_LABELS[next];
      ui.themeToggle.dataset.theme = next;
    }
    try { window.localStorage?.setItem('ruleproxy_theme', next); } catch (_) {}
  }
  let initialTheme = 'auto';
  try { initialTheme = window.localStorage?.getItem('ruleproxy_theme') || 'auto'; } catch (_) {}
  applyTheme(initialTheme);
  ui.themeToggle?.addEventListener('click', () => {
    const current = ui.themeToggle.dataset.theme || 'auto';
    applyTheme(THEME_ORDER[(THEME_ORDER.indexOf(current) + 1) % THEME_ORDER.length]);
  });

  // Copy local proxy URL button
  ui.copyProxy?.addEventListener('click', async () => {
    const text = state?.proxy_url;
    if (!text) return;
    let copied = false;
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        copied = true;
      }
    } catch (_) {}
    if (!copied && typeof document !== 'undefined' && typeof document.execCommand === 'function') {
      const ghost = document.createElement('textarea');
      ghost.value = text;
      ghost.setAttribute('readonly', '');
      document.body.append(ghost);
      ghost.select?.();
      try { copied = document.execCommand('copy'); } catch (_) {}
      ghost.remove?.();
    }
    if (copied && ui.copyProxy) {
      ui.copyProxy.textContent = '已复制 ✓';
      if (copyResetTimer) window.clearTimeout?.(copyResetTimer);
      copyResetTimer = window.setTimeout(() => {
        copyResetTimer = 0;
        if (ui.copyProxy) ui.copyProxy.textContent = '复制';
      }, 1600);
    }
  });

  // Backend health details drawer toggle
  ui.protectionToggle?.addEventListener('click', () => {
    if (!ui.protectionDrawer) return;
    userTouchedProtectionDrawer = true;
    ui.protectionDrawer.open = !ui.protectionDrawer.open;
    ui.protectionToggle.setAttribute('aria-expanded', String(!!ui.protectionDrawer.open));
    const chevron = ui.protectionToggle.querySelector?.('.health-chevron');
    if (chevron) chevron.textContent = ui.protectionDrawer.open ? '收起 ▴' : '详情 ▾';
  });

  // Drag-and-drop YAML onto file picker
  if (ui.yamlDropzone) {
    ui.yamlDropzone.addEventListener('dragover', (event) => {
      event.preventDefault?.();
      ui.yamlDropzone.classList?.toggle('is-dragover', true);
    });
    ui.yamlDropzone.addEventListener('dragleave', () => {
      ui.yamlDropzone.classList?.toggle('is-dragover', false);
    });
    ui.yamlDropzone.addEventListener('drop', async (event) => {
      event.preventDefault?.();
      ui.yamlDropzone.classList?.toggle('is-dragover', false);
      const file = event.dataTransfer?.files?.[0];
      if (!file) return;
      ui.fileName.textContent = file.name;
      try {
        ui.yaml.value = await file.text();
        showError('');
      } catch (_) {
        showError('无法读取这个配置文件，请重试。');
      }
    });
  }

  readState();
  // Refresh every 5 seconds while visible. A background tab still checks in about
  // twice a minute, which also keeps a panel started by a shortcut from exiting.
  let hiddenTicks = 0;
  window.setInterval(() => {
    if (stopped || busy || refreshingApps) return;
    if (document.hidden && ++hiddenTicks < 6) return;
    hiddenTicks = 0;
    readState({ quiet: true });
    if (routePanel?.open && ui.advancedNetwork.open && !document.hidden) inspectRoutes();
  }, 5000);
})();
