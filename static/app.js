(() => {
  'use strict';

  let currentAppTitle = 'Remote Gateway';
  let authMode = 'none';
  let accountsEnabled = false;
  let cfAccessEnabled = false;
  let cfOnlyMode = false;
  let schedHasPassphrase = false;
  let currentUser = null;
  let connections = [];
  const sessions = new Map();
  let activeSessionKey = null;
  let sessionSeq = 0;
  let sharedKeyboard = null;
  let sharedCtrlHeld = false;
  let suppressingVKeyup = false;
  let sessionResizeObserver = null;
  let activeResizeTimer = null;
  let mobileKbdOpen = false;
  let lastBrowserClipboardText = null;

  function sanitizePlainText(text) {
    const str = String(text || '');
    let out = '';
    for (let i = 0; i < str.length; i++) {
      const code = str.charCodeAt(i);
      if (code >= 0xd800 && code <= 0xdbff) {
        const next = i + 1 < str.length ? str.charCodeAt(i + 1) : 0;
        if (next >= 0xdc00 && next <= 0xdfff) {
          out += str[i] + str[i + 1];
          i++;
        }
      } else if (code >= 0xdc00 && code <= 0xdfff) {
        // Strip lone low surrogate to avoid invalid UTF-8 in Guacamole.StringWriter
      } else {
        out += str[i];
      }
    }
    return out;
  }

  // Shared multi-tab Notepad state (persists across connection tab switches)
  let notes = [];
  let notesLoaded = false;
  let activeNoteId = null;
  let notepadOpen = false;
  let noteSaveTimer = null;
  let renamingNoteId = null;
  const dirtyNoteIds = new Set();

  const PERM_KEYS = [
    'can_manage_ui',
    'can_manage_connections',
    'can_manage_accounts',
    'can_manage_security',
    'can_backup_own',
    'can_backup_all',
    'can_restore',
  ];

  const PERM_SHORT = {
    can_manage_ui: 'UI',
    can_manage_connections: 'Connections',
    can_manage_accounts: 'Accounts',
    can_manage_security: 'Security',
    can_backup_own: 'Backup own',
    can_backup_all: 'Backup all',
    can_restore: 'Restore',
  };

  const $ = (id) => document.getElementById(id);

  function hasPerm(name) {
    return Boolean(currentUser && currentUser.permissions && currentUser.permissions[name]);
  }

  function enforceFixedTitle() {
    if (document.title !== currentAppTitle) {
      document.title = currentAppTitle;
    }
  }

  function applyBranding(title, bustCache = false) {
    if (title && title.trim()) {
      currentAppTitle = title.trim();
    }
    enforceFixedTitle();
    const headerTitle = $('header-app-title');
    if (headerTitle) {
      headerTitle.textContent = currentAppTitle;
    }
    if (bustCache) {
      const ts = Date.now();
      const logoUrl = `/branding/logo?v=${ts}`;
      const faviconUrl = `/branding/favicon?v=${ts}`;
      document.querySelectorAll('.brand-logo').forEach((img) => {
        img.src = logoUrl;
      });
      const logoPreview = $('settings-logo-preview');
      if (logoPreview) logoPreview.src = logoUrl;
      const faviconPreview = $('settings-favicon-preview');
      if (faviconPreview) faviconPreview.src = faviconUrl;
      const favLink = $('app-favicon');
      if (favLink) favLink.href = faviconUrl;
    }
  }

  function showView(viewId) {
    ['view-loading', 'view-setup', 'view-login', 'view-forbidden', 'view-dashboard'].forEach((id) => {
      $(id).classList.toggle('hidden', id !== viewId);
    });
    enforceFixedTitle();
  }

  function showMessage(elId, message) {
    const el = $(elId);
    if (!el) return;
    if (!message) {
      el.classList.add('hidden');
      el.textContent = '';
      return;
    }
    el.textContent = message;
    el.classList.remove('hidden');
  }

  function showError(elId, message) {
    showMessage(elId, message);
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      },
      ...options,
    });
    let data = null;
    try {
      data = await res.json();
    } catch (_) {
      data = null;
    }
    if (!res.ok) {
      const msg = (data && data.error) || `Error (${res.status})`;
      const err = new Error(msg);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  async function apiUpload(path, file) {
    const formData = new FormData();
    formData.append('file', file);
    const res = await fetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      body: formData,
    });
    let data = null;
    try {
      data = await res.json();
    } catch (_) {
      data = null;
    }
    if (!res.ok) {
      const msg = (data && data.error) || `Upload failed (${res.status})`;
      throw new Error(msg);
    }
    return data;
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function protocolBadgeClass(proto) {
    if (proto === 'rdp') return 'badge badge-rdp';
    if (proto === 'ssh') return 'badge badge-ssh';
    if (proto === 'vnc') return 'badge badge-vnc';
    return 'badge';
  }

  function getFirstAllowedSubtab() {
    if (hasPerm('can_manage_ui')) return 'ui';
    if (hasPerm('can_backup_all') || hasPerm('can_backup_own') || hasPerm('can_restore')) return 'backup';
    if (hasPerm('can_manage_accounts')) return 'accounts';
    if (hasPerm('can_manage_security')) return 'security';
    return null;
  }

  function switchSubtab(name) {
    document.querySelectorAll('.subtab-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.subtab === name);
    });
    ['ui', 'backup', 'accounts', 'security'].forEach((s) => {
      const panel = $(`subtab-${s}`);
      if (panel) panel.classList.toggle('hidden', s !== name);
    });
    if (name === 'ui') loadSettings();
    if (name === 'backup') {
      loadSettings();
      if (hasPerm('can_backup_all')) loadSchedule();
    }
    if (name === 'accounts') loadAccounts();
    if (name === 'security') loadSecurity();
  }

  function switchTab(tabName) {
    document.querySelectorAll('.tab-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.tab === tabName);
    });
    ['connections', 'manage', 'settings'].forEach((name) => {
      const panel = $(`tab-${name}`);
      if (panel) panel.classList.toggle('hidden', name !== tabName);
    });
    if (tabName === 'settings') {
      const activeBtn = document.querySelector('.subtab-btn.active:not(.hidden)');
      const target = activeBtn ? activeBtn.dataset.subtab : getFirstAllowedSubtab();
      if (target) switchSubtab(target);
    }
  }

  function renderHeaderState() {
    const showUser = accountsEnabled && currentUser && currentUser.username !== 'local-admin';
    const userEl = $('header-username');
    userEl.textContent = showUser ? currentUser.username : '';
    userEl.classList.toggle('hidden', !showUser);

    const showLogout = accountsEnabled || cfAccessEnabled;
    $('btn-logout').classList.toggle('hidden', !showLogout);
  }

  function applyPermissionVisibility() {
    const canManage = hasPerm('can_manage_connections');
    const canUI = hasPerm('can_manage_ui');
    const canBackup = hasPerm('can_backup_all') || hasPerm('can_backup_own') || hasPerm('can_restore');
    const canAccounts = hasPerm('can_manage_accounts');
    const canSecurity = hasPerm('can_manage_security');
    const anySettings = canUI || canBackup || canAccounts || canSecurity;

    document.querySelectorAll('.perm-manage').forEach((el) => el.classList.toggle('hidden', !canManage));
    document.querySelectorAll('.perm-settings').forEach((el) => el.classList.toggle('hidden', !anySettings));

    $('subtab-btn-ui').classList.toggle('hidden', !canUI);
    $('subtab-btn-backup').classList.toggle('hidden', !canBackup);
    $('subtab-btn-accounts').classList.toggle('hidden', !canAccounts);
    $('subtab-btn-security').classList.toggle('hidden', !canSecurity);

    // Backup cards
    $('card-backup-dir').classList.toggle('hidden', !hasPerm('can_backup_all'));
    $('card-backup-schedule').classList.toggle('hidden', !hasPerm('can_backup_all'));
    $('card-backup-manual').classList.toggle('hidden', !(hasPerm('can_backup_all') || hasPerm('can_backup_own')));
    $('card-backup-import').classList.toggle('hidden', !hasPerm('can_restore'));

    const fullBackup = hasPerm('can_backup_all');
    document.querySelectorAll('.backup-full-only').forEach((el) => {
      el.classList.toggle('hidden', !fullBackup);
    });
    $('manual-backup-desc').textContent = fullBackup
      ? 'Select categories to encrypt into a .guacvault file.'
      : 'Encrypt your own connections into a .guacvault file.';

    renderHeaderState();
  }

  function renderConnections() {
    const query = ($('search-connections').value || '').trim().toLowerCase();
    const filtered = connections.filter((c) => {
      if (!query) return true;
      return (
        c.display_name.toLowerCase().includes(query) ||
        c.protocol.toLowerCase().includes(query) ||
        (c.description || '').toLowerCase().includes(query)
      );
    });

    const grid = $('connections-grid');
    const empty = $('connections-empty');
    if (filtered.length === 0) {
      grid.innerHTML = '';
      empty.classList.remove('hidden');
    } else {
      empty.classList.add('hidden');
      grid.innerHTML = filtered
        .map(
          (c) => `
          <button type="button" class="conn-card" data-conn-id="${c.id}">
            <div class="conn-card-top">
              <h3 class="conn-card-title">${escapeHtml(c.display_name)}</h3>
              <span class="${protocolBadgeClass(c.protocol)}">${escapeHtml(c.protocol)}</span>
            </div>
            <p class="conn-card-desc">${escapeHtml(c.description || '')}</p>
            <div class="conn-card-footer">Open connection &rarr;</div>
          </button>`
        )
        .join('');

      grid.querySelectorAll('.conn-card').forEach((card) => {
        card.addEventListener('click', () => {
          const id = Number(card.dataset.connId);
          const conn = connections.find((c) => c.id === id);
          if (conn) openSession(conn);
        });
      });
    }

    const tbody = $('manage-connections-tbody');
    if (tbody) {
      tbody.innerHTML =
        connections.length === 0
          ? `<tr><td colspan="4" class="muted">No connections configured yet.</td></tr>`
          : connections
              .map(
                (c) => `
                <tr>
                  <td><strong>${escapeHtml(c.display_name)}</strong></td>
                  <td><span class="${protocolBadgeClass(c.protocol)}">${escapeHtml(c.protocol)}</span></td>
                  <td class="muted">${escapeHtml(c.description || '—')}</td>
                  <td class="col-actions">
                    <div class="row-actions">
                      <button type="button" class="btn btn-ghost btn-sm" data-edit-conn="${c.id}">Edit</button>
                      <button type="button" class="btn btn-danger btn-sm" data-del-conn="${c.id}">Delete</button>
                    </div>
                  </td>
                </tr>`
              )
              .join('');

      tbody.querySelectorAll('[data-edit-conn]').forEach((btn) => {
        btn.addEventListener('click', () => editConnection(Number(btn.dataset.editConn)));
      });
      tbody.querySelectorAll('[data-del-conn]').forEach((btn) => {
        btn.addEventListener('click', () => deleteConnection(Number(btn.dataset.delConn)));
      });
    }
  }

  async function loadConnections() {
    connections = await api('/api/connections');
    renderConnections();
  }

  // Settings / Branding
  function renderSettingsState(data, bustCache = false) {
    $('settings-app-title').value = data.app_title || 'Remote Gateway';
    const sourceLabel = {
      database: 'saved in database',
      env: 'from environment',
      default: 'default',
    };
    $('settings-title-source').textContent = sourceLabel[data.app_title_source] || data.app_title_source;
    $('settings-backup-dir').value = data.backup_dir || '/data/backups';
    $('settings-backup-dir-source').textContent =
      sourceLabel[data.backup_dir_source] || data.backup_dir_source || 'default';
    $('settings-logo-status').textContent = data.has_custom_logo ? 'custom' : 'placeholder';
    $('settings-favicon-status').textContent = data.has_custom_favicon
      ? 'custom'
      : data.use_logo_as_favicon && data.has_custom_logo
        ? 'from logo'
        : 'placeholder';
    $('settings-use-logo-favicon').checked = Boolean(data.use_logo_as_favicon);
    applyBranding(data.app_title, bustCache);
  }

  function syncScheduleFrequencyFields() {
    const freq = $('sched-frequency').value;
    $('sched-dow-wrap').classList.toggle('hidden', freq !== 'weekly');
    $('sched-dom-wrap').classList.toggle('hidden', freq !== 'monthly');
  }

  function renderScheduleState(s) {
    schedHasPassphrase = Boolean(s.has_passphrase);
    $('sched-enabled').checked = Boolean(s.enabled);
    $('sched-frequency').value = s.frequency || 'daily';
    $('sched-day-of-week').value = String(s.day_of_week ?? 0);
    $('sched-day-of-month').value = String(s.day_of_month ?? 1);
    $('sched-time').value = s.schedule_time || '02:00';
    $('sched-include-branding').checked = s.include_branding !== false;
    $('sched-status-badge').textContent = s.enabled ? 'active' : 'disabled';
    $('sched-passphrase').placeholder = schedHasPassphrase
      ? 'Saved (leave blank to keep)'
      : 'At least 8 characters';
    $('sched-passphrase-label').textContent = schedHasPassphrase
      ? 'New Passphrase (optional)'
      : 'Encryption Passphrase';

    let meta = s.last_run_at ? `Last run: ${s.last_run_at}` : 'Last run: never';
    if (s.last_file) meta += ` — ${s.last_file}`;
    if (s.last_error) meta += ` (Error: ${s.last_error})`;
    $('sched-last-run').textContent = meta;
    syncScheduleFrequencyFields();
  }

  async function loadSchedule() {
    if (!hasPerm('can_backup_all')) return;
    try {
      const s = await api('/api/backup/schedule');
      renderScheduleState(s);
    } catch (err) {
      showMessage('backup-error', err.message);
    }
  }

  async function loadSettings() {
    showMessage('settings-error', '');
    showMessage('settings-success', '');
    try {
      const data = await api('/api/settings');
      renderSettingsState(data, false);
    } catch (err) {
      showMessage('settings-error', err.message);
    }
  }

  // Accounts
  function renderAccounts(users) {
    const tbody = $('accounts-tbody');
    tbody.innerHTML = users
      .map((u) => {
        const pills = PERM_KEYS.filter((k) => u.permissions && u.permissions[k])
          .map((k) => `<span class="perm-pill">${escapeHtml(PERM_SHORT[k])}</span>`)
          .join('');
        return `
          <tr>
            <td><strong>${escapeHtml(u.username)}</strong></td>
            <td><span class="badge">${u.has_local_password ? 'local' : 'sso / auto'}</span></td>
            <td><div class="perm-pills">${pills || '<span class="muted">None</span>'}</div></td>
            <td class="col-actions">
              <div class="row-actions">
                <button type="button" class="btn btn-ghost btn-sm" data-edit-account="${u.id}">Edit</button>
                ${
                  u.id !== currentUser.id
                    ? `<button type="button" class="btn btn-danger btn-sm" data-del-account="${u.id}">Delete</button>`
                    : ''
                }
              </div>
            </td>
          </tr>`;
      })
      .join('');

    tbody.querySelectorAll('[data-edit-account]').forEach((btn) => {
      const id = Number(btn.dataset.editAccount);
      const user = users.find((u) => u.id === id);
      if (user) btn.addEventListener('click', () => openAccountModal(user));
    });
    tbody.querySelectorAll('[data-del-account]').forEach((btn) => {
      btn.addEventListener('click', () => deleteAccount(Number(btn.dataset.delAccount)));
    });
  }

  async function loadAccounts() {
    if (!hasPerm('can_manage_accounts')) return;
    showMessage('accounts-error', '');
    showMessage('accounts-success', '');
    try {
      const cfg = await api('/api/accounts/config');
      accountsEnabled = Boolean(cfg.accounts_enabled);
      $('toggle-accounts-enabled').checked = accountsEnabled;
      $('accounts-mode-badge').textContent = accountsEnabled ? 'enabled' : 'disabled';
      renderHeaderState();

      const users = await api('/api/users');
      renderAccounts(users);
    } catch (err) {
      showMessage('accounts-error', err.message);
    }
  }

  function permInputId(key) {
    return `perm-${key.replace(/_/g, '-')}`;
  }

  function openAccountModal(user = null) {
    showMessage('account-form-error', '');
    $('account-clear-password').checked = false;
    $('account-password').disabled = false;
    if (user) {
      $('modal-account-title').textContent = `Edit Account: ${user.username}`;
      $('account-id').value = String(user.id);
      $('account-username').value = user.username;
      $('account-username').disabled = true;
      $('account-password').value = '';
      $('account-password').required = false;
      $('account-password').placeholder = user.has_local_password
        ? 'Leave blank to keep current password'
        : 'Set a local password (optional)';
      $('account-password-label').textContent = 'New Password (optional)';
      $('account-clear-password-wrap').classList.toggle('hidden', !user.has_local_password);
      PERM_KEYS.forEach((k) => {
        $(permInputId(k)).checked = Boolean(user.permissions && user.permissions[k]);
      });
    } else {
      $('modal-account-title').textContent = 'New Account';
      $('account-id').value = '';
      $('account-username').value = '';
      $('account-username').disabled = false;
      $('account-password').value = '';
      $('account-password').required = true;
      $('account-password').placeholder = 'At least 8 characters';
      $('account-password-label').textContent = 'Password *';
      $('account-clear-password-wrap').classList.add('hidden');
      PERM_KEYS.forEach((k) => {
        $(permInputId(k)).checked = false;
      });
      $('perm-can-backup-own').checked = true;
    }
    openModal('modal-account');
  }

  async function deleteAccount(id) {
    if (!confirm('Are you sure you want to delete this account?')) return;
    showMessage('accounts-error', '');
    showMessage('accounts-success', '');
    try {
      await api(`/api/users/${id}`, { method: 'DELETE' });
      showMessage('accounts-success', 'Account deleted.');
      await loadAccounts();
    } catch (err) {
      showMessage('accounts-error', err.message);
    }
  }

  // Security (Cloudflare Access)
  async function loadSecurity() {
    if (!hasPerm('can_manage_security')) return;
    showMessage('security-error', '');
    showMessage('security-success', '');
    try {
      const s = await api('/api/security');
      cfAccessEnabled = Boolean(s.cf_access_enabled);
      cfOnlyMode = Boolean(s.cf_only_mode);
      $('sec-cf-enabled').checked = cfAccessEnabled;
      $('sec-cf-only').checked = cfOnlyMode;
      $('sec-cf-domain').value = s.cf_access_team_domain || '';
      $('sec-cf-aud').value = s.cf_access_aud || '';
      $('sec-domain-source').textContent =
        s.cf_access_team_domain_source !== 'unset' ? `(${s.cf_access_team_domain_source})` : '';
      $('sec-aud-source').textContent =
        s.cf_access_aud_source !== 'unset' ? `(${s.cf_access_aud_source})` : '';
      $('sec-cf-badge').textContent = s.cf_only_mode
        ? 'cf-only'
        : s.cf_access_enabled
          ? 'enabled'
          : 'disabled';
      renderHeaderState();
    } catch (err) {
      showMessage('security-error', err.message);
    }
  }

  function enterDashboard(user) {
    currentUser = user;
    applyPermissionVisibility();
    showView('view-dashboard');
    switchTab('connections');
    loadConnections();
  }

  // Modals
  function openModal(id) {
    $(id).classList.remove('hidden');
  }

  function closeModal(id) {
    $(id).classList.add('hidden');
  }

  function syncProtocolFields() {
    const proto = $('conn-protocol').value;
    document.querySelectorAll('.rdp-only').forEach((el) => {
      el.classList.toggle('hidden', proto !== 'rdp');
    });
    if (!$('conn-id').value) {
      const defaults = { rdp: 3389, ssh: 22, vnc: 5900 };
      $('conn-port').value = defaults[proto] || 3389;
    }
  }

  function openNewConnectionModal() {
    showError('conn-form-error', '');
    $('modal-conn-title').textContent = 'New Connection';
    $('conn-id').value = '';
    $('conn-display-name').value = '';
    $('conn-protocol').value = 'rdp';
    $('conn-hostname').value = '';
    $('conn-port').value = '3389';
    $('conn-username').value = '';
    $('conn-password').value = '';
    $('conn-password').placeholder = 'Optional';
    $('conn-domain').value = '';
    $('conn-security').value = 'any';
    $('conn-ignore-cert').checked = true;
    $('conn-disable-audio').checked = false;
    $('conn-disable-copy').checked = false;
    $('conn-disable-paste').checked = false;
    $('conn-description').value = '';
    $('conn-extra-params').value = '{}';
    syncProtocolFields();
    openModal('modal-connection');
  }

  async function editConnection(id) {
    try {
      const c = await api(`/api/connections/${id}`);
      showError('conn-form-error', '');
      $('modal-conn-title').textContent = 'Edit Connection';
      $('conn-id').value = String(c.id);
      $('conn-display-name').value = c.display_name;
      $('conn-protocol').value = c.protocol;
      $('conn-hostname').value = c.hostname;
      $('conn-port').value = String(c.port);
      $('conn-username').value = c.username || '';
      $('conn-password').value = '';
      $('conn-password').placeholder = c.has_password
        ? 'Saved (leave blank to keep)'
        : 'Optional';
      $('conn-domain').value = c.domain || '';
      $('conn-security').value = c.security || 'any';
      $('conn-ignore-cert').checked = Boolean(c.ignore_cert);
      $('conn-disable-audio').checked = Boolean(c.disable_audio);
      $('conn-disable-copy').checked = Boolean(c.disable_copy);
      $('conn-disable-paste').checked = Boolean(c.disable_paste);
      $('conn-description').value = c.description || '';
      $('conn-extra-params').value = c.extra_params || '{}';
      syncProtocolFields();
      openModal('modal-connection');
    } catch (err) {
      alert(err.message);
    }
  }

  async function deleteConnection(id) {
    if (!confirm('Are you sure you want to delete this connection?')) return;
    try {
      await api(`/api/connections/${id}`, { method: 'DELETE' });
      await loadConnections();
    } catch (err) {
      alert(err.message);
    }
  }

  // Multi-Session Guacamole Viewer
  function getActiveSession() {
    if (!activeSessionKey) return null;
    return sessions.get(activeSessionKey) || null;
  }

  function isSessionViewVisible() {
    return !$('view-session').classList.contains('hidden');
  }

  function updateResumeSessionsButton() {
    const btn = $('btn-resume-sessions');
    if (!btn) return;
    const count = sessions.size;
    if (count > 0) {
      btn.textContent = count === 1 ? 'Active Session (1)' : `Active Sessions (${count})`;
      btn.classList.remove('hidden');
    } else {
      btn.classList.add('hidden');
    }
  }

  function renderSessionTabs() {
    const tabsEl = $('session-tabs');
    if (!tabsEl) return;
    tabsEl.innerHTML = '';
    sessions.forEach((session) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.role = 'tab';
      btn.className = 'session-tab' + (session.key === activeSessionKey ? ' active' : '');
      btn.setAttribute('aria-selected', String(session.key === activeSessionKey));
      btn.title = session.conn.display_name;
      btn.innerHTML =
        `<span class="session-tab-proto">${escapeHtml(session.conn.protocol)}</span>` +
        `<span class="session-tab-label">${escapeHtml(session.conn.display_name)}</span>` +
        `<span class="session-tab-close" role="button" aria-label="Close session" title="Close session">&times;</span>`;
      btn.addEventListener('click', (e) => {
        if (e.target.closest('.session-tab-close')) {
          e.stopPropagation();
          closeSession(session.key);
          return;
        }
        activateSession(session.key);
      });
      tabsEl.appendChild(btn);
    });
    updateResumeSessionsButton();
  }

  function getTargetSessionDimensions() {
    const wrap = $('session-display-wrap');
    const availW = (wrap && wrap.clientWidth) || window.innerWidth;
    const availH = (wrap && wrap.clientHeight) || (window.innerHeight - 46);
    const isMobileViewport = Math.min(window.innerWidth, window.innerHeight) <= 768;
    let targetW = availW;
    let targetH = availH;
    if (isMobileViewport) {
      const dpr = Math.min(window.devicePixelRatio || 1, 3);
      targetW = availW * dpr;
      targetH = availH * dpr;
      const longEdge = Math.max(targetW, targetH);
      if (longEdge > 1920) {
        const r = 1920 / longEdge;
        targetW *= r;
        targetH *= r;
      } else if (longEdge > 0 && longEdge < 1080) {
        const r = 1080 / longEdge;
        targetW *= r;
        targetH *= r;
      }
    }
    const width = Math.max(320, Math.floor(targetW / 4) * 4);
    const height = Math.max(240, Math.floor(targetH / 2) * 2);
    const dpi = isMobileViewport ? 120 : 96;
    return { width, height, dpi };
  }

  function applySessionTransform(session) {
    const zoomBtn = $('btn-session-zoom-reset');
    if (!session || !session.paneEl) {
      if (zoomBtn) zoomBtn.classList.add('hidden');
      return;
    }
    const z = session.userZoom || 1;
    if (z > 1.01) {
      session.paneEl.style.transform = `translate3d(${session.panX || 0}px, ${session.panY || 0}px, 0) scale(${z})`;
      if (zoomBtn) {
        zoomBtn.textContent = `${z.toFixed(1)}×`;
        zoomBtn.classList.remove('hidden');
      }
    } else {
      session.userZoom = 1;
      session.panX = 0;
      session.panY = 0;
      session.paneEl.style.transform = '';
      if (zoomBtn) zoomBtn.classList.add('hidden');
    }
  }

  function syncSessionChrome() {
    const session = getActiveSession();
    const statusEl = $('session-status');
    const banner = $('session-error-banner');
    const errorTextEl = $('session-error-text');
    const toolbarReconnectBtn = $('btn-session-toolbar-reconnect');
    if (!session) {
      if (statusEl) statusEl.textContent = '';
      if (errorTextEl) errorTextEl.textContent = '';
      if (banner) banner.classList.add('hidden');
      if (toolbarReconnectBtn) toolbarReconnectBtn.classList.add('hidden');
      applySessionTransform(null);
      return;
    }
    applySessionTransform(session);
    if (statusEl) statusEl.textContent = session.statusText || '';
    const hasError = Boolean(session.errorText) || Boolean(session.disconnectedUnexpectedly);
    if (banner && errorTextEl) {
      if (hasError) {
        errorTextEl.textContent = session.errorText || 'Connection lost.';
        banner.classList.remove('hidden');
      } else {
        errorTextEl.textContent = '';
        banner.classList.add('hidden');
      }
    }
    if (toolbarReconnectBtn) {
      toolbarReconnectBtn.classList.toggle('hidden', !hasError);
    }
  }

  function scaleSession(session) {
    if (!session || !session.display) return;
    const wrap = $('session-display-wrap');
    if (!wrap) return;
    const availW = wrap.clientWidth;
    const availH = wrap.clientHeight;
    const w = session.display.getWidth();
    const h = session.display.getHeight();
    if (availW <= 0 || availH <= 0 || w <= 0 || h <= 0) return;
    const scale = Math.min(1, availW / w, availH / h);
    session.display.scale(scale > 0.05 ? scale : 0.05);
  }

  function scaleActiveSession() {
    const session = getActiveSession();
    if (!session || !isSessionViewVisible()) return;
    requestAnimationFrame(() => scaleSession(session));
  }

  function sendSizeForActiveSession() {
    const session = getActiveSession();
    if (!session || !isSessionViewVisible() || mobileKbdOpen) return;
    const wrap = $('session-display-wrap');
    if (!wrap || wrap.clientWidth <= 0 || wrap.clientHeight <= 0) return;
    const { width: w, height: h } = getTargetSessionDimensions();
    if (
      Math.abs(w - (session.lastSentW || 0)) < 32 &&
      Math.abs(h - (session.lastSentH || 0)) < 32
    ) {
      return;
    }
    session.lastSentW = w;
    session.lastSentH = h;
    try {
      session.client.sendSize(w, h);
    } catch (_) {}
  }

  function handleSessionResize(fromVisualViewport = false) {
    scaleActiveSession();
    if (fromVisualViewport === true || mobileKbdOpen) return;
    clearTimeout(activeResizeTimer);
    activeResizeTimer = setTimeout(() => {
      scaleActiveSession();
      sendSizeForActiveSession();
    }, 350);
  }

  function handleVisualViewportResize() {
    handleSessionResize(true);
  }

  function resetSharedKeyboard() {
    sharedCtrlHeld = false;
    suppressingVKeyup = false;
    if (sharedKeyboard && typeof sharedKeyboard.reset === 'function') {
      try {
        sharedKeyboard.reset();
      } catch (_) {}
    }
  }

  function handleWindowBlur() {
    resetSharedKeyboard();
  }

  function handleVisibilityChange() {
    if (document.visibilityState === 'hidden') {
      resetSharedKeyboard();
      return;
    }
    if (document.visibilityState === 'visible' && isSessionViewVisible()) {
      scaleActiveSession();
      setTimeout(() => scaleActiveSession(), 120);
      const session = getActiveSession();
      if (session && session.connected && $('modal-clipboard').classList.contains('hidden')) {
        syncLocalClipboardToSession(session);
      }
    }
  }

  function handleWindowFocus() {
    if (!isSessionViewVisible()) return;
    if (!$('modal-clipboard').classList.contains('hidden')) return;
    const session = getActiveSession();
    if (session && session.connected) {
      syncLocalClipboardToSession(session);
    }
  }

  function ensureSharedKeyboard() {
    if (sharedKeyboard) return;
    sharedKeyboard = new Guacamole.Keyboard(document);
    sharedKeyboard.onkeydown = (keysym) => {
      const session = getActiveSession();
      if (!session || !isSessionViewVisible()) return true;
      if (!$('modal-clipboard').classList.contains('hidden')) return true;
      if (
        document.activeElement &&
        ['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement.tagName)
      ) {
        return true;
      }
      if (keysym === 0xffe3 || keysym === 0xffe4) {
        sharedCtrlHeld = true;
      }
      if (
        sharedCtrlHeld &&
        (keysym === 0x0076 || keysym === 0x0056) &&
        session.connected &&
        navigator.clipboard &&
        typeof navigator.clipboard.readText === 'function'
      ) {
        suppressingVKeyup = true;
        const readWithTimeout = Promise.race([
          navigator.clipboard.readText(),
          new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), 400)),
        ]);
        readWithTimeout
          .then((text) => {
            if (!session.client || !session.connected) return;
            const clean = typeof text === 'string' ? sanitizePlainText(text) : '';
            if (clean.length > 0 && clean !== session.lastClipboardText) {
              pasteTextViaClipboardAndCtrlV(session, clean, 260);
            } else {
              sendCtrlVWithSpacing(session);
            }
          })
          .catch(() => {
            if (!session.client || !session.connected) return;
            sendCtrlVWithSpacing(session);
          });
        return false;
      }
      try {
        session.client.sendKeyEvent(1, keysym);
      } catch (_) {}
      return false;
    };
    sharedKeyboard.onkeyup = (keysym) => {
      if (keysym === 0xffe3 || keysym === 0xffe4) {
        sharedCtrlHeld = false;
      }
      if (suppressingVKeyup && (keysym === 0x0076 || keysym === 0x0056)) {
        suppressingVKeyup = false;
        return;
      }
      const session = getActiveSession();
      if (!session || !isSessionViewVisible()) return true;
      if (!$('modal-clipboard').classList.contains('hidden')) return true;
      if (
        document.activeElement &&
        ['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement.tagName)
      ) {
        return true;
      }
      try {
        session.client.sendKeyEvent(0, keysym);
      } catch (_) {}
    };
  }

  function ensureResizeObserver() {
    if (sessionResizeObserver || typeof ResizeObserver === 'undefined') return;
    const wrap = $('session-display-wrap');
    if (!wrap) return;
    sessionResizeObserver = new ResizeObserver(() => {
      if (isSessionViewVisible()) handleSessionResize();
    });
    sessionResizeObserver.observe(wrap);
  }

  let pinchAttached = false;
  let pinchState = null;

  function touchDistance(t1, t2) {
    const dx = t2.clientX - t1.clientX;
    const dy = t2.clientY - t1.clientY;
    return Math.hypot(dx, dy);
  }

  function touchMidpoint(t1, t2) {
    return {
      x: (t1.clientX + t2.clientX) / 2,
      y: (t1.clientY + t2.clientY) / 2,
    };
  }

  function ensurePinchZoom() {
    if (pinchAttached) return;
    const wrap = $('session-display-wrap');
    if (!wrap) return;
    pinchAttached = true;

    wrap.addEventListener(
      'touchstart',
      (e) => {
        const session = getActiveSession();
        if (!session || !isSessionViewVisible()) return;
        if (e.touches.length === 2) {
          const d = touchDistance(e.touches[0], e.touches[1]);
          const m = touchMidpoint(e.touches[0], e.touches[1]);
          pinchState = {
            startDist: d || 1,
            startZoom: session.userZoom || 1,
            startPanX: session.panX || 0,
            startPanY: session.panY || 0,
            startMidX: m.x,
            startMidY: m.y,
            lastMidY: m.y,
            scrollAccumY: 0,
            mode: 'pending',
          };
          session.isPinching = true;
          session.lastTouchAt = Date.now();
          e.preventDefault();
          e.stopPropagation();
        }
      },
      { passive: false, capture: true }
    );

    wrap.addEventListener(
      'touchmove',
      (e) => {
        const session = getActiveSession();
        if (!session || !pinchState || e.touches.length !== 2) return;
        e.preventDefault();
        e.stopPropagation();
        session.lastTouchAt = Date.now();
        const d = touchDistance(e.touches[0], e.touches[1]);
        const m = touchMidpoint(e.touches[0], e.touches[1]);
        const deltaDist = Math.abs(d - pinchState.startDist);
        const totalDy = Math.abs(m.y - pinchState.startMidY);

        if (pinchState.mode === 'pending' && Math.max(totalDy, deltaDist) >= 10) {
          if (totalDy > deltaDist * 1.2) {
            pinchState.mode = 'scroll';
          } else {
            pinchState.mode = 'pinch';
            pinchState.startDist = d || 1;
            pinchState.startMidX = m.x;
            pinchState.startMidY = m.y;
          }
        }

        if (pinchState.mode === 'pinch') {
          const nextZoom = Math.max(1, Math.min(4, pinchState.startZoom * (d / pinchState.startDist)));
          session.userZoom = nextZoom;
          if (nextZoom <= 1.01) {
            session.panX = 0;
            session.panY = 0;
          } else {
            const maxPanX = (wrap.clientWidth * (nextZoom - 1)) / 2;
            const maxPanY = (wrap.clientHeight * (nextZoom - 1)) / 2;
            const rawX = pinchState.startPanX + (m.x - pinchState.startMidX);
            const rawY = pinchState.startPanY + (m.y - pinchState.startMidY);
            session.panX = Math.max(-maxPanX, Math.min(maxPanX, rawX));
            session.panY = Math.max(-maxPanY, Math.min(maxPanY, rawY));
          }
          applySessionTransform(session);
        } else if (pinchState.mode === 'scroll' && session.client && session.display && session.connected) {
          pinchState.scrollAccumY += m.y - pinchState.lastMidY;
          const SCROLL_STEP = 26;
          while (Math.abs(pinchState.scrollAccumY) >= SCROLL_STEP) {
            const scrollUp = pinchState.scrollAccumY > 0;
            const scrollDown = !scrollUp;
            pinchState.scrollAccumY += scrollUp ? -SCROLL_STEP : SCROLL_STEP;
            const maxW = session.display.getWidth() || 0;
            const maxH = session.display.getHeight() || 0;
            let cx = session.lastCursorX !== null ? session.lastCursorX : Math.floor(maxW / 2);
            let cy = session.lastCursorY !== null ? session.lastCursorY : Math.floor(maxH / 2);
            if (maxW > 0) cx = Math.round(Math.max(0, Math.min(maxW - 1, cx)));
            if (maxH > 0) cy = Math.round(Math.max(0, Math.min(maxH - 1, cy)));
            try {
              session.client.sendMouseState(
                new Guacamole.Mouse.State(cx, cy, false, false, false, scrollUp, scrollDown)
              );
              session.client.sendMouseState(
                new Guacamole.Mouse.State(cx, cy, false, false, false, false, false)
              );
            } catch (_) {}
          }
        }
        pinchState.lastMidY = m.y;
      },
      { passive: false, capture: true }
    );

    const endPinch = (e) => {
      const session = getActiveSession();
      if (e.touches.length < 2 && pinchState) {
        pinchState = null;
        if (session) {
          session.lastTouchAt = Date.now();
          setTimeout(() => {
            session.isPinching = false;
          }, 120);
        }
      }
    };
    wrap.addEventListener('touchend', endPinch, { passive: true, capture: true });
    wrap.addEventListener('touchcancel', endPinch, { passive: true, capture: true });
  }

  function detachSessionListeners() {
    window.removeEventListener('resize', handleSessionResize);
    window.removeEventListener('orientationchange', handleSessionResize);
    window.removeEventListener('focus', handleWindowFocus);
    window.removeEventListener('blur', handleWindowBlur);
    document.removeEventListener('visibilitychange', handleVisibilityChange);
    document.removeEventListener('fullscreenchange', handleSessionResize);
    if (window.visualViewport) {
      window.visualViewport.removeEventListener('resize', handleVisualViewportResize);
    }
    if (sharedKeyboard) {
      resetSharedKeyboard();
      sharedKeyboard.onkeydown = null;
      sharedKeyboard.onkeyup = null;
      sharedKeyboard = null;
    }
  }

  function attachSessionListeners() {
    ensureSharedKeyboard();
    ensureResizeObserver();
    ensurePinchZoom();
    window.removeEventListener('resize', handleSessionResize);
    window.removeEventListener('orientationchange', handleSessionResize);
    window.removeEventListener('focus', handleWindowFocus);
    window.removeEventListener('blur', handleWindowBlur);
    document.removeEventListener('visibilitychange', handleVisibilityChange);
    document.removeEventListener('fullscreenchange', handleSessionResize);
    window.addEventListener('resize', handleSessionResize);
    window.addEventListener('orientationchange', handleSessionResize);
    window.addEventListener('focus', handleWindowFocus);
    window.addEventListener('blur', handleWindowBlur);
    document.addEventListener('visibilitychange', handleVisibilityChange);
    document.addEventListener('fullscreenchange', handleSessionResize);
    if (window.visualViewport) {
      window.visualViewport.removeEventListener('resize', handleVisualViewportResize);
      window.visualViewport.addEventListener('resize', handleVisualViewportResize);
    }
  }

  function minimizeSessionView() {
    resetSharedKeyboard();
    $('view-session').classList.add('hidden');
    closeModal('modal-clipboard');
    if (document.fullscreenElement) {
      document.exitFullscreen().catch(() => {});
    }
    updateResumeSessionsButton();
    enforceFixedTitle();
  }

  function resumeSessionsView() {
    if (sessions.size === 0) return;
    if (!activeSessionKey || !sessions.has(activeSessionKey)) {
      activeSessionKey = sessions.keys().next().value;
    }
    $('view-session').classList.remove('hidden');
    attachSessionListeners();
    activateSession(activeSessionKey);
  }

  function activateSession(key) {
    if (!sessions.has(key)) return;
    if (activeSessionKey !== key) {
      resetSharedKeyboard();
    }
    activeSessionKey = key;
    sessions.forEach((s) => {
      s.paneEl.classList.toggle('hidden', s.key !== key);
    });
    renderSessionTabs();
    syncSessionChrome();
    if (!$('modal-clipboard').classList.contains('hidden')) {
      const s = getActiveSession();
      $('clipboard-text').value = (s && s.lastClipboardText) || '';
    }
    scaleActiveSession();
    const active = getActiveSession();
    if (active && active.connected && $('modal-clipboard').classList.contains('hidden')) {
      syncLocalClipboardToSession(active);
    }
  }

  function teardownSessionClient(session) {
    if (!session) return;
    if (session.mouse) {
      session.mouse.onmousedown = null;
      session.mouse.onmouseup = null;
      session.mouse.onmousemove = null;
      session.mouse = null;
    }
    if (session.touchpad) {
      session.touchpad.onmousedown = null;
      session.touchpad.onmouseup = null;
      session.touchpad.onmousemove = null;
      session.touchpad = null;
    }
    if (session.client) {
      try {
        session.client.disconnect();
      } catch (_) {}
      session.client = null;
    }
    session.tunnel = null;
    session.display = null;
    session.connected = false;
    session.filesystem = null;
    session.filesystemName = '';
  }

  function closeSession(key = null) {
    const targetKey = key || activeSessionKey;
    if (!targetKey || !sessions.has(targetKey)) {
      minimizeSessionView();
      return;
    }
    const session = sessions.get(targetKey);
    session.closing = true;
    sessions.delete(targetKey);
    teardownSessionClient(session);
    if (session.paneEl && session.paneEl.parentNode) {
      session.paneEl.parentNode.removeChild(session.paneEl);
    }

    if (sessions.size === 0) {
      activeSessionKey = null;
      renderSessionTabs();
      syncSessionChrome();
      detachSessionListeners();
      $('view-session').classList.add('hidden');
      closeModal('modal-clipboard');
      if (document.fullscreenElement) {
        document.exitFullscreen().catch(() => {});
      }
      enforceFixedTitle();
      return;
    }

    if (activeSessionKey === targetKey) {
      const remainingKeys = Array.from(sessions.keys());
      activateSession(remainingKeys[remainingKeys.length - 1]);
    } else {
      renderSessionTabs();
    }
  }

  function closeAllSessions() {
    Array.from(sessions.keys()).forEach((key) => closeSession(key));
  }

  function writeTextToSession(session, text, opts = {}) {
    if (!session || !session.client || !session.connected) return false;
    // Only the currently active/visible session tab may send clipboard streams
    if (session.key !== activeSessionKey || !isSessionViewVisible()) return false;
    const clean = sanitizePlainText(String(text || ''));
    // Prevent echo/ping-pong loops when clipboard content is unchanged
    if (!opts.force && clean === session.lastClipboardText) return false;
    let stream = null;
    let writer = null;
    try {
      stream = session.client.createClipboardStream('text/plain');
      writer = new Guacamole.StringWriter(stream);
      const CHUNK_SIZE = 4096;
      for (let i = 0; i < clean.length; ) {
        let end = Math.min(i + CHUNK_SIZE, clean.length);
        // Never split a valid UTF-16 surrogate pair across chunks
        if (end < clean.length) {
          const prev = clean.charCodeAt(end - 1);
          if (prev >= 0xd800 && prev <= 0xdbff) {
            end += 1;
          }
        }
        writer.sendText(clean.slice(i, end));
        i = end;
      }
      session.lastClipboardText = clean;
      lastBrowserClipboardText = clean;
      return true;
    } catch (_) {
      return false;
    } finally {
      if (writer) {
        try {
          writer.sendEnd();
        } catch (_) {}
      }
    }
  }

  function sendCtrlVWithSpacing(session) {
    if (!session || !session.client || !session.connected) return;
    const sendKey = (pressed, keysym) => {
      if (!session || !session.client || !session.connected) return;
      try {
        session.client.sendKeyEvent(pressed, keysym);
      } catch (_) {}
    };
    sendKey(1, 0xffe3);
    setTimeout(() => sendKey(1, 0x0076), 30);
    setTimeout(() => sendKey(0, 0x0076), 60);
    setTimeout(() => {
      if (!sharedCtrlHeld) sendKey(0, 0xffe3);
    }, 90);
  }

  function pasteTextViaClipboardAndCtrlV(session, text, settleMs = 260) {
    if (!session || !session.client || !session.connected || !text) return;
    const sent = writeTextToSession(session, text);
    if (!sent) {
      // Already synced with the session; paste immediately without re-sending clipboard
      sendCtrlVWithSpacing(session);
      return;
    }
    setTimeout(() => {
      if (!session || !session.client || !session.connected) return;
      sendCtrlVWithSpacing(session);
    }, settleMs);
  }

  function bytesToBase64(bytes) {
    const chunkSize = 0x8000;
    let binary = '';
    for (let i = 0; i < bytes.length; i += chunkSize) {
      const sub = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
      binary += String.fromCharCode.apply(null, sub);
    }
    return btoa(binary);
  }

  function base64ToUint8Array(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  async function convertImageBlobToPng(blob) {
    if (!blob) return null;
    if (String(blob.type || '').toLowerCase() === 'image/png') {
      return blob;
    }
    if (typeof createImageBitmap === 'function') {
      const bitmap = await createImageBitmap(blob);
      try {
        const canvas = document.createElement('canvas');
        canvas.width = bitmap.width;
        canvas.height = bitmap.height;
        const ctx = canvas.getContext('2d');
        ctx.drawImage(bitmap, 0, 0);
        return await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
      } finally {
        if (typeof bitmap.close === 'function') bitmap.close();
      }
    }
    const url = URL.createObjectURL(blob);
    try {
      const img = await new Promise((resolve, reject) => {
        const el = new Image();
        el.onload = () => resolve(el);
        el.onerror = reject;
        el.src = url;
      });
      const canvas = document.createElement('canvas');
      canvas.width = img.naturalWidth || img.width;
      canvas.height = img.naturalHeight || img.height;
      const ctx = canvas.getContext('2d');
      ctx.drawImage(img, 0, 0);
      return await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
    } finally {
      URL.revokeObjectURL(url);
    }
  }

  function triggerBlobDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function readAckedStreamToBlob(stream, mimetype) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let done = false;
      stream.onblob = (b64) => {
        try {
          chunks.push(base64ToUint8Array(b64));
          stream.sendAck('OK', Guacamole.Status.Code.SUCCESS);
        } catch (err) {
          if (!done) {
            done = true;
            reject(err);
          }
        }
      };
      stream.onend = () => {
        if (done) return;
        done = true;
        resolve(new Blob(chunks, { type: mimetype || 'application/octet-stream' }));
      };
      try {
        stream.sendAck('OK', Guacamole.Status.Code.SUCCESS);
      } catch (err) {
        if (!done) {
          done = true;
          reject(err);
        }
      }
    });
  }

  function formatCompactTimestamp(date) {
    const pad = (n) => String(n).padStart(2, '0');
    return (
      `${date.getFullYear()}${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
      `${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}`
    );
  }

  let pendingDriveImage = null;

  function clearPendingDriveImage() {
    if (pendingDriveImage && pendingDriveImage.url) {
      URL.revokeObjectURL(pendingDriveImage.url);
    }
    pendingDriveImage = null;
    const wrap = $('drive-pending-wrap');
    const thumb = $('drive-pending-thumb');
    if (wrap) wrap.classList.add('hidden');
    if (thumb) thumb.removeAttribute('src');
    const nameEl = $('drive-pending-name');
    const metaEl = $('drive-pending-meta');
    if (nameEl) nameEl.textContent = '';
    if (metaEl) metaEl.textContent = '';
  }

  async function stagePendingDriveImage(blob) {
    try {
      const pngBlob = await convertImageBlobToPng(blob);
      if (!pngBlob || pngBlob.size === 0) {
        setDriveStatus('Could not read image data.');
        return;
      }
      clearPendingDriveImage();
      const pad = (n) => String(n).padStart(2, '0');
      const d = new Date();
      const filename =
        `clipboard-${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}` +
        `-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}.png`;
      const url = URL.createObjectURL(pngBlob);
      pendingDriveImage = { blob: pngBlob, filename, size: pngBlob.size, url };
      $('drive-pending-thumb').src = url;
      $('drive-pending-name').textContent = filename;
      $('drive-pending-meta').textContent = `${Math.max(1, Math.round(pngBlob.size / 1024))} KB PNG — ready to upload`;
      $('drive-pending-wrap').classList.remove('hidden');
      setDriveStatus('Image staged. Click Upload (or Send to Session) to place it in \\\\tsclient\\Clipboard\\');
    } catch (err) {
      setDriveStatus(`Failed to prepare image: ${err.message || err}`);
    }
  }

  function setDriveStatus(text) {
    const el = $('drive-status');
    if (el) el.textContent = text || '';
  }

  function refreshDriveFiles(session) {
    const listEl = $('drive-file-list');
    if (!listEl) return;
    if (!session || session.conn.protocol !== 'rdp') {
      listEl.innerHTML = '';
      setDriveStatus('');
      return;
    }
    if (!session.filesystem) {
      listEl.innerHTML = '';
      setDriveStatus('RDP drive channel connecting...');
      return;
    }
    setDriveStatus('Loading files...');
    session.filesystem.requestInputStream('/', async (stream, mimetype) => {
      try {
        const blob = await readAckedStreamToBlob(stream, mimetype);
        const text = await blob.text();
        const index = JSON.parse(text || '{}');
        const indexMime = Guacamole.Object.STREAM_INDEX_MIMETYPE;
        const entries = Object.entries(index)
          .filter(([, mime]) => mime !== indexMime)
          .sort(([a], [b]) => b.localeCompare(a));

        listEl.innerHTML = '';
        if (entries.length === 0) {
          setDriveStatus('No files in \\\\tsclient\\Clipboard\\ yet.');
          return;
        }
        setDriveStatus(`${entries.length} file${entries.length === 1 ? '' : 's'} in \\\\tsclient\\Clipboard\\`);
        entries.forEach(([path, mime]) => {
          const cleanName = path.replace(/^\/+/, '');
          const row = document.createElement('div');
          row.className = 'drive-file-row';
          const nameSpan = document.createElement('span');
          nameSpan.className = 'drive-file-name';
          nameSpan.title = cleanName;
          nameSpan.textContent = cleanName;
          row.appendChild(nameSpan);

          const actions = document.createElement('div');
          actions.className = 'drive-file-actions';
          if (String(mime || '').startsWith('image/')) {
            const copyBtn = document.createElement('button');
            copyBtn.type = 'button';
            copyBtn.className = 'btn btn-ghost btn-sm';
            copyBtn.textContent = 'Copy';
            copyBtn.addEventListener('click', () => downloadDriveFile(session, path, mime, true));
            actions.appendChild(copyBtn);
          }
          const dlBtn = document.createElement('button');
          dlBtn.type = 'button';
          dlBtn.className = 'btn btn-ghost btn-sm';
          dlBtn.textContent = 'Download';
          dlBtn.addEventListener('click', () => downloadDriveFile(session, path, mime, false));
          actions.appendChild(dlBtn);

          const delBtn = document.createElement('button');
          delBtn.type = 'button';
          delBtn.className = 'btn btn-ghost btn-sm drive-del-btn';
          delBtn.title = `Delete ${cleanName}`;
          delBtn.setAttribute('aria-label', `Delete ${cleanName}`);
          delBtn.innerHTML = '&times;';
          delBtn.addEventListener('click', () => deleteDriveFile(session, cleanName));
          actions.appendChild(delBtn);

          row.appendChild(actions);
          listEl.appendChild(row);
        });
      } catch (err) {
        setDriveStatus(`Failed to read drive: ${err.message || err}`);
      }
    });
  }

  function downloadDriveFile(session, path, mimetype, copyToClipboard) {
    if (!session || !session.filesystem) return;
    const cleanName = path.replace(/^\/+/, '') || 'download';
    setDriveStatus(copyToClipboard ? `Copying ${cleanName}...` : `Downloading ${cleanName}...`);
    session.filesystem.requestInputStream(path, async (stream, streamMime) => {
      try {
        const effectiveMime = streamMime || mimetype || 'application/octet-stream';
        const blob = await readAckedStreamToBlob(stream, effectiveMime);
        if (copyToClipboard) {
          if (
            navigator.clipboard &&
            typeof navigator.clipboard.write === 'function' &&
            typeof window.ClipboardItem === 'function'
          ) {
            const pngBlob = await convertImageBlobToPng(blob);
            await navigator.clipboard.write([new ClipboardItem({ 'image/png': pngBlob })]);
            setDriveStatus(`Copied ${cleanName} to local clipboard.`);
          } else {
            triggerBlobDownload(blob, cleanName);
            setDriveStatus(`Clipboard API unavailable — downloaded ${cleanName} instead.`);
          }
        } else {
          triggerBlobDownload(blob, cleanName);
          setDriveStatus(`Downloaded ${cleanName}.`);
        }
      } catch (err) {
        setDriveStatus(`Transfer failed: ${err.message || err}`);
      }
    });
  }

  async function deleteDriveFile(session, cleanName) {
    if (!session || !cleanName) return;
    setDriveStatus(`Deleting ${cleanName}...`);
    try {
      await api(
        `/api/connections/${session.conn.id}/drive/${encodeURIComponent(cleanName)}`,
        { method: 'DELETE' }
      );
      setDriveStatus(`Deleted ${cleanName}.`);
      refreshDriveFiles(session);
    } catch (err) {
      setDriveStatus(`Delete failed: ${err.message || err}`);
    }
  }

  async function uploadImageToDrive(session, blob, customFilename = null) {
    if (!session || session.conn.protocol !== 'rdp') {
      setDriveStatus('RDP drive is only available for RDP sessions.');
      return false;
    }
    if (!session.filesystem) {
      setDriveStatus('RDP drive channel is not connected yet. Wait a moment or reconnect.');
      return false;
    }
    try {
      const pngBlob = await convertImageBlobToPng(blob);
      if (!pngBlob || pngBlob.size === 0) {
        setDriveStatus('Could not read image data.');
        return false;
      }
      const bytes = new Uint8Array(await pngBlob.arrayBuffer());
      const pad = (n) => String(n).padStart(2, '0');
      const d = new Date();
      const filename =
        customFilename ||
        `clipboard-${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}` +
          `-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}.png`;
      setDriveStatus(`Uploading ${filename} (${Math.max(1, Math.round(bytes.length / 1024))} KB)...`);

      const stream = session.filesystem.createOutputStream('image/png', `/${filename}`);
      const RAW_CHUNK = 6048; // 8064 base64 chars per chunk
      let offset = 0;
      let finished = false;

      return await new Promise((resolve) => {
        const timeoutId = setTimeout(() => {
          if (!finished) {
            finished = true;
            setDriveStatus('Upload timed out waiting for guacd ack.');
            resolve(false);
          }
        }, 15000);

        const sendNextChunk = () => {
          if (finished) return;
          if (offset >= bytes.length) {
            finished = true;
            clearTimeout(timeoutId);
            stream.sendEnd();
            clearPendingDriveImage();
            setDriveStatus(`Uploaded ${filename} to \\\\tsclient\\Clipboard\\`);
            setTimeout(() => refreshDriveFiles(session), 350);
            resolve(true);
            return;
          }
          const chunk = bytes.subarray(offset, Math.min(offset + RAW_CHUNK, bytes.length));
          offset += chunk.length;
          stream.sendBlob(bytesToBase64(chunk));
        };

        stream.onack = (status) => {
          if (finished) return;
          if (status.code !== Guacamole.Status.Code.SUCCESS) {
            finished = true;
            clearTimeout(timeoutId);
            setDriveStatus(`Upload failed: ${status.message || `code ${status.code}`}`);
            resolve(false);
            return;
          }
          sendNextChunk();
        };
      });
    } catch (err) {
      setDriveStatus(`Upload failed: ${err.message || err}`);
      return false;
    }
  }

  function syncLocalClipboardToSession(session) {
    if (!session || !session.client || !session.connected) return;
    if (session.key !== activeSessionKey || !isSessionViewVisible()) return;
    // Disable automatic focus/connect clipboard pushes for RDP to avoid resetting
    // CLIPRDR format ownership in Windows rdpclip.exe. RDP still syncs on explicit
    // paste or via the Clipboard modal.
    if (session.conn && session.conn.protocol === 'rdp') return;
    if (!document.hasFocus()) return;
    if (!navigator.clipboard || typeof navigator.clipboard.readText !== 'function') return;
    const now = Date.now();
    if (now - (session.lastClipboardSyncAt || 0) < 3000) return;
    session.lastClipboardSyncAt = now;
    navigator.clipboard
      .readText()
      .then((text) => {
        if (session.key !== activeSessionKey || !isSessionViewVisible() || !document.hasFocus()) return;
        const clean = typeof text === 'string' ? sanitizePlainText(text) : '';
        if (
          clean.length > 0 &&
          clean !== session.lastClipboardText &&
          clean !== lastBrowserClipboardText
        ) {
          console.log('[clipboard] syncing local->remote:', {
            session: session.conn.display_name,
            length: clean.length,
          });
          writeTextToSession(session, clean);
        }
      })
      .catch(() => {});
  }

  function openSession(conn) {
    if (typeof window.Guacamole === 'undefined') {
      alert('Failed to load the Guacamole client library.');
      return;
    }

    enforceFixedTitle();
    $('view-session').classList.remove('hidden');
    attachSessionListeners();

    const key = `s-${++sessionSeq}`;
    const paneEl = document.createElement('div');
    paneEl.className = 'session-pane';
    paneEl.dataset.sessionKey = key;
    $('session-display').appendChild(paneEl);

    const session = {
      key,
      conn,
      tunnel: null,
      client: null,
      display: null,
      mouse: null,
      touchpad: null,
      lastTouchAt: 0,
      lastCursorX: null,
      lastCursorY: null,
      isPinching: false,
      userZoom: 1,
      panX: 0,
      panY: 0,
      lastSentW: 0,
      lastSentH: 0,
      paneEl,
      statusText: 'Connecting...',
      errorText: '',
      disconnectedUnexpectedly: false,
      closing: false,
      connected: false,
      lastClipboardText: '',
      lastClipboardSyncAt: 0,
      clipboardSeq: 0,
      filesystem: null,
      filesystemName: '',
    };
    sessions.set(key, session);
    activateSession(key);
    connectSessionClient(session);
  }

  function reconnectSession(key = null) {
    const targetKey = key || activeSessionKey;
    if (!targetKey || !sessions.has(targetKey)) return;
    const session = sessions.get(targetKey);
    resetSharedKeyboard();
    teardownSessionClient(session);
    session.paneEl.innerHTML = '';
    session.errorText = '';
    session.disconnectedUnexpectedly = false;
    session.closing = false;
    session.statusText = 'Reconnecting...';
    session.userZoom = 1;
    session.panX = 0;
    session.panY = 0;
    session.lastSentW = 0;
    session.lastSentH = 0;
    session.lastClipboardText = '';
    session.lastClipboardSyncAt = 0;
    if (activeSessionKey === session.key) {
      syncSessionChrome();
    }
    connectSessionClient(session);
  }

  function connectSessionClient(session) {
    const { key, conn, paneEl } = session;
    const { width, height, dpi } = getTargetSessionDimensions();
    session.lastSentW = width;
    session.lastSentH = height;
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'Europe/Amsterdam';

    const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const params = new URLSearchParams({
      id: String(conn.id),
      width: String(width),
      height: String(height),
      dpi: String(dpi),
      timezone: tz,
    });
    // Pass base URL without '?' because Guacamole.WebSocketTunnel appends '?' + connect(data)
    const wsUrl = `${wsProto}//${window.location.host}/api/ws/tunnel`;

    const tunnel = new Guacamole.WebSocketTunnel(wsUrl);
    const client = new Guacamole.Client(tunnel);
    const display = client.getDisplay();

    // Bypass Apache Guacamole 1.6.0's ImageDecoder path (lacks error handling and
    // can permanently stall display task.unblock(), leaving a black screen).
    display.drawStream = (layer, x, y, stream, mimetype) => {
      const reader = new Guacamole.DataURIReader(stream, mimetype);
      reader.onend = () => {
        display.draw(layer, x, y, reader.getURI());
      };
    };

    session.tunnel = tunnel;
    session.client = client;
    session.display = display;
    paneEl.appendChild(display.getElement());

    display.onresize = () => {
      if (activeSessionKey === key && isSessionViewVisible()) {
        scaleSession(session);
      }
    };

    const stateLabels = {
      0: 'Idle',
      1: 'Connecting...',
      2: 'Waiting for host...',
      3: 'Connected',
      4: 'Disconnecting...',
      5: 'Disconnected',
    };

    client.onstatechange = (state) => {
      if (session.client !== client) return;
      session.connected = state === 3;
      session.statusText = stateLabels[state] || '';
      if (state === 3) {
        session.errorText = '';
        session.disconnectedUnexpectedly = false;
      } else if (state === 5 && !session.closing) {
        session.disconnectedUnexpectedly = true;
      }
      if (activeSessionKey === key) syncSessionChrome();
      if (session.connected && activeSessionKey === key && isSessionViewVisible()) {
        syncLocalClipboardToSession(session);
      }
    };

    client.onerror = (status) => {
      if (session.client !== client) return;
      console.error('Guacamole client error:', status);
      session.errorText = status.message || `Session error (code ${status.code})`;
      session.disconnectedUnexpectedly = true;
      session.statusText = 'Error';
      if (activeSessionKey === key) syncSessionChrome();
    };

    tunnel.onerror = (status) => {
      if (session.client !== client) return;
      console.error('Guacamole tunnel error:', status);
      session.errorText = status.message || `Tunnel error (code ${status.code})`;
      session.disconnectedUnexpectedly = true;
      session.statusText = 'Disconnected';
      if (activeSessionKey === key) syncSessionChrome();
    };

    // RDP Virtual Drive channel (\\tsclient\Clipboard\)
    client.onfilesystem = (object, name) => {
      session.filesystem = object;
      session.filesystemName = name || 'Clipboard';
      if (activeSessionKey === key && !$('modal-clipboard').classList.contains('hidden')) {
        refreshDriveFiles(session);
      }
    };

    // Auto-download files dropped into \\tsclient\Clipboard\Download\
    client.onfile = (stream, mimetype, filename) => {
      readAckedStreamToBlob(stream, mimetype)
        .then((blob) => {
          triggerBlobDownload(blob, filename || 'download');
        })
        .catch(() => {});
    };

    // Strict text/plain two-way clipboard (guacd 1.6.0 RDP CLIPRDR only supports text)
    client.onclipboard = (stream, mimetype) => {
      console.log('[clipboard] incoming stream:', {
        session: conn.display_name,
        streamIndex: stream.index,
        mimetype,
      });
      const baseType = String(mimetype || '').split(';')[0].trim().toLowerCase();
      if (baseType !== 'text/plain') {
        try {
          stream.sendAck('Unsupported clipboard format', Guacamole.Status.Code.UNSUPPORTED);
          console.log('[clipboard] sendAck UNSUPPORTED:', {
            session: conn.display_name,
            streamIndex: stream.index,
            mimetype,
          });
        } catch (_) {}
        return;
      }

      const seq = ++session.clipboardSeq;
      const reader = new Guacamole.StringReader(stream);
      let buffer = '';
      let finalized = false;
      let fallbackTimer = null;

      const finalize = (reason) => {
        if (finalized) return;
        finalized = true;
        if (fallbackTimer) {
          clearTimeout(fallbackTimer);
          fallbackTimer = null;
        }
        console.log('[clipboard] finalized:', {
          session: conn.display_name,
          streamIndex: stream.index,
          reason,
          length: buffer.length,
          seq,
        });
        if (seq < session.clipboardSeq) return;
        const clean = sanitizePlainText(buffer);
        const changed = clean !== session.lastClipboardText;
        session.lastClipboardText = clean;
        // Background tabs must never touch the Clipboard modal or navigator.clipboard
        if (activeSessionKey !== key || !isSessionViewVisible()) return;
        if (!$('modal-clipboard').classList.contains('hidden')) {
          $('clipboard-text').value = clean;
          $('clipboard-status').textContent = 'Received plain text from remote session.';
        }
        // Prevent echo loops: only write to local clipboard when focused and content changed
        if (
          document.hasFocus() &&
          changed &&
          clean !== lastBrowserClipboardText &&
          navigator.clipboard &&
          typeof navigator.clipboard.writeText === 'function'
        ) {
          navigator.clipboard
            .writeText(clean)
            .then(() => {
              lastBrowserClipboardText = clean;
            })
            .catch((err) => {
              console.debug('[clipboard] auto-write skipped:', err && err.message ? err.message : err);
            });
        }
      };

      const resetFallbackTimer = () => {
        if (fallbackTimer) clearTimeout(fallbackTimer);
        fallbackTimer = setTimeout(() => finalize('timeout'), 1000);
      };

      reader.ontext = (chunk) => {
        buffer += chunk;
        console.log('[clipboard] ontext chunk:', {
          session: conn.display_name,
          streamIndex: stream.index,
          chunkLen: chunk.length,
          totalLen: buffer.length,
          seq,
        });
        if (!finalized) resetFallbackTimer();
      };

      reader.onend = () => {
        console.log('[clipboard] onend:', {
          session: conn.display_name,
          streamIndex: stream.index,
          length: buffer.length,
          seq,
        });
        finalize('onend');
      };

      resetFallbackTimer();
    };

    const displayEl = display.getElement();
    const markTouch = () => {
      session.lastTouchAt = Date.now();
    };
    displayEl.addEventListener('touchstart', markTouch, { passive: true });
    displayEl.addEventListener('touchmove', markTouch, { passive: true });
    displayEl.addEventListener('touchend', markTouch, { passive: true });

    const mouse = new Guacamole.Mouse(displayEl);
    mouse.onEach(['mousedown', 'mouseup', 'mousemove', 'mousewheel'], (e) => {
      if (activeSessionKey !== key || session.isPinching) return;
      // Ignore synthetic mouse events emitted by mobile browsers after touch gestures
      if (Date.now() - session.lastTouchAt < 600) return;
      const scale = display.getScale() || 1;
      const x = e.state.x / scale;
      const y = e.state.y / scale;
      session.lastCursorX = x;
      session.lastCursorY = y;
      const state = new Guacamole.Mouse.State(
        x,
        y,
        e.state.left,
        e.state.middle,
        e.state.right,
        e.state.up,
        e.state.down
      );
      client.sendMouseState(state);
    });
    session.mouse = mouse;

    if (typeof Guacamole.Mouse.Touchpad === 'function') {
      const touchpad = new Guacamole.Mouse.Touchpad(displayEl);
      touchpad.onEach(['mousedown', 'mouseup', 'mousemove', 'mousewheel'], (e) => {
        if (activeSessionKey !== key || session.isPinching) return;
        session.lastTouchAt = Date.now();
        const scale = display.getScale() || 1;
        const maxW = display.getWidth() || 0;
        const maxH = display.getHeight() || 0;
        let x = e.state.x / scale;
        let y = e.state.y / scale;
        if (maxW > 0) x = Math.max(0, Math.min(maxW - 1, x));
        if (maxH > 0) y = Math.max(0, Math.min(maxH - 1, y));
        session.lastCursorX = x;
        session.lastCursorY = y;
        const state = new Guacamole.Mouse.State(
          x,
          y,
          e.state.left,
          e.state.middle,
          e.state.right,
          e.state.up,
          e.state.down
        );
        client.sendMouseState(state);
      });
      session.touchpad = touchpad;
    }

    client.connect(params.toString());
  }

  function sendCtrlAltDel() {
    const session = getActiveSession();
    if (!session) return;
    const keys = [0xffe3, 0xffe9, 0xffff];
    keys.forEach((k) => session.client.sendKeyEvent(1, k));
    keys.slice().reverse().forEach((k) => session.client.sendKeyEvent(0, k));
  }

  async function sendClipboardText() {
    const session = getActiveSession();
    if (!session) return;
    const text = $('clipboard-text').value;
    if (text && text.length > 0) {
      writeTextToSession(session, text, { force: true });
      $('clipboard-status').textContent = 'Sent plain text to remote session.';
    }
    if (pendingDriveImage && session.conn.protocol === 'rdp') {
      await uploadImageToDrive(session, pendingDriveImage.blob, pendingDriveImage.filename);
      return;
    }
    closeModal('modal-clipboard');
  }

  function copyModalClipboardLocally() {
    const textarea = $('clipboard-text');
    const text = textarea.value;
    const fallbackCopy = () => {
      try {
        textarea.focus();
        textarea.select();
        textarea.setSelectionRange(0, text.length);
        const ok = document.execCommand('copy');
        $('clipboard-status').textContent = ok
          ? 'Copied to local clipboard.'
          : 'Copy failed. Select the text and press Ctrl+C.';
      } catch (_) {
        $('clipboard-status').textContent = 'Copy failed. Select the text and press Ctrl+C.';
      }
    };
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
      fallbackCopy();
      return;
    }
    navigator.clipboard
      .writeText(text)
      .then(() => {
        $('clipboard-status').textContent = 'Copied to local clipboard.';
      })
      .catch(() => {
        fallbackCopy();
      });
  }

  function formatTimestampForFilename(date) {
    const pad = (n) => String(n).padStart(2, '0');
    return (
      `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
      `_${pad(date.getHours())}-${pad(date.getMinutes())}-${pad(date.getSeconds())}`
    );
  }

  // Multi-Tab Notepad (shared across connection tabs, backed by SQLite)
  function getActiveNote() {
    if (activeNoteId === null) return null;
    return notes.find((n) => n.id === activeNoteId) || null;
  }

  function setNotepadStatus(text, state = 'saved') {
    const el = $('notepad-save-status');
    if (!el) return;
    el.textContent = text;
    el.classList.toggle('is-error', state === 'error');
    el.classList.toggle('is-saved', state === 'saved');
  }

  function updateNotepadCharCount(content) {
    const el = $('notepad-char-count');
    if (!el) return;
    const len = (content || '').length;
    el.textContent = len === 1 ? '1 char' : `${len} chars`;
  }

  function syncNotepadEditor() {
    const textarea = $('notepad-textarea');
    if (!textarea) return;
    const note = getActiveNote();
    if (!note) {
      textarea.value = '';
      textarea.disabled = true;
      textarea.placeholder = 'Click + to create a new note...';
      updateNotepadCharCount('');
      return;
    }
    textarea.disabled = false;
    textarea.placeholder = 'Write notes here...';
    if (textarea.value !== note.content) {
      textarea.value = note.content || '';
    }
    updateNotepadCharCount(note.content);
  }

  function renderNotepadTabs() {
    const tabsEl = $('notepad-tabs');
    if (!tabsEl) return;
    tabsEl.innerHTML = '';
    notes.forEach((note) => {
      const tab = document.createElement('div');
      tab.role = 'tab';
      tab.className = 'notepad-tab' + (note.id === activeNoteId ? ' active' : '');
      tab.setAttribute('aria-selected', String(note.id === activeNoteId));
      tab.title = `${note.title} (double-click to rename)`;

      if (renamingNoteId === note.id) {
        const input = document.createElement('input');
        input.type = 'text';
        input.className = 'notepad-tab-rename';
        input.maxLength = 80;
        input.value = note.title;
        let finished = false;
        const finishRename = async (save) => {
          if (finished) return;
          finished = true;
          renamingNoteId = null;
          const nextTitle = input.value.trim();
          if (save && nextTitle && nextTitle !== note.title) {
            setNotepadStatus('Saving...', 'saving');
            try {
              const updated = await api(`/api/notes/${note.id}`, {
                method: 'PUT',
                body: JSON.stringify({ title: nextTitle }),
              });
              note.title = updated.title;
              note.updated_at = updated.updated_at;
              setNotepadStatus('Saved', 'saved');
            } catch (err) {
              setNotepadStatus(err.message || 'Rename failed', 'error');
            }
          }
          renderNotepadTabs();
        };
        input.addEventListener('keydown', (e) => {
          e.stopPropagation();
          if (e.key === 'Enter') {
            e.preventDefault();
            finishRename(true);
          } else if (e.key === 'Escape') {
            e.preventDefault();
            finishRename(false);
          }
        });
        input.addEventListener('blur', () => finishRename(true));
        tab.appendChild(input);
        tabsEl.appendChild(tab);
        setTimeout(() => {
          input.focus();
          input.select();
        }, 0);
        return;
      }

      const label = document.createElement('span');
      label.className = 'notepad-tab-label';
      label.textContent = note.title;
      tab.appendChild(label);

      const renameBtn = document.createElement('button');
      renameBtn.type = 'button';
      renameBtn.className = 'notepad-tab-btn';
      renameBtn.title = 'Rename note';
      renameBtn.setAttribute('aria-label', 'Rename note');
      renameBtn.innerHTML = '&#9998;';
      renameBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        startRenameNoteTab(note.id);
      });
      tab.appendChild(renameBtn);

      const closeBtn = document.createElement('button');
      closeBtn.type = 'button';
      closeBtn.className = 'notepad-tab-btn notepad-tab-del';
      closeBtn.title = 'Delete note';
      closeBtn.setAttribute('aria-label', 'Delete note');
      closeBtn.innerHTML = '&times;';
      closeBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        deleteNoteTab(note.id);
      });
      tab.appendChild(closeBtn);

      tab.addEventListener('click', () => selectNoteTab(note.id));
      tab.addEventListener('dblclick', (e) => {
        if (e.target.closest('.notepad-tab-btn')) return;
        startRenameNoteTab(note.id);
      });
      tabsEl.appendChild(tab);
    });
  }

  async function saveNoteNow(note) {
    if (!note) return;
    dirtyNoteIds.delete(note.id);
    setNotepadStatus('Saving...', 'saving');
    try {
      const updated = await api(`/api/notes/${note.id}`, {
        method: 'PUT',
        body: JSON.stringify({ content: note.content }),
      });
      note.updated_at = updated.updated_at;
      if (dirtyNoteIds.size === 0) {
        setNotepadStatus('Saved', 'saved');
      }
    } catch (err) {
      dirtyNoteIds.add(note.id);
      setNotepadStatus(err.message || 'Save failed', 'error');
    }
  }

  function flushNoteSave(note = null) {
    if (noteSaveTimer) {
      clearTimeout(noteSaveTimer);
      noteSaveTimer = null;
    }
    if (note && dirtyNoteIds.has(note.id)) {
      return saveNoteNow(note);
    }
    const pending = Array.from(dirtyNoteIds)
      .map((id) => notes.find((n) => n.id === id))
      .filter(Boolean);
    return Promise.all(pending.map((n) => saveNoteNow(n)));
  }

  function scheduleNoteSave(note) {
    if (!note) return;
    dirtyNoteIds.add(note.id);
    setNotepadStatus('Unsaved...', 'saving');
    if (noteSaveTimer) clearTimeout(noteSaveTimer);
    noteSaveTimer = setTimeout(() => {
      noteSaveTimer = null;
      saveNoteNow(note);
    }, 500);
  }

  function selectNoteTab(id) {
    if (activeNoteId === id) return;
    const prev = getActiveNote();
    if (prev && dirtyNoteIds.has(prev.id)) {
      flushNoteSave(prev);
    }
    activeNoteId = id;
    renderNotepadTabs();
    syncNotepadEditor();
  }

  function startRenameNoteTab(id) {
    renamingNoteId = id;
    renderNotepadTabs();
  }

  async function createNoteTab() {
    const prev = getActiveNote();
    if (prev && dirtyNoteIds.has(prev.id)) {
      await flushNoteSave(prev);
    }
    setNotepadStatus('Creating...', 'saving');
    try {
      const created = await api('/api/notes', {
        method: 'POST',
        body: JSON.stringify({ content: '' }),
      });
      notes.push(created);
      activeNoteId = created.id;
      renderNotepadTabs();
      syncNotepadEditor();
      setNotepadStatus('Saved', 'saved');
      const textarea = $('notepad-textarea');
      if (textarea && notepadOpen) textarea.focus();
    } catch (err) {
      setNotepadStatus(err.message || 'Create failed', 'error');
    }
  }

  async function deleteNoteTab(id) {
    const note = notes.find((n) => n.id === id);
    if (!note) return;
    if (note.content && note.content.trim().length > 0) {
      if (!confirm(`Delete note "${note.title}"? This cannot be undone.`)) {
        return;
      }
    }
    if (dirtyNoteIds.has(id)) {
      dirtyNoteIds.delete(id);
      if (noteSaveTimer) {
        clearTimeout(noteSaveTimer);
        noteSaveTimer = null;
      }
    }
    try {
      await api(`/api/notes/${id}`, { method: 'DELETE' });
      if (renamingNoteId === id) renamingNoteId = null;
      const oldIdx = notes.findIndex((n) => n.id === id);
      notes = notes.filter((n) => n.id !== id);
      if (activeNoteId === id) {
        const next = notes[oldIdx] || notes[oldIdx - 1] || null;
        activeNoteId = next ? next.id : null;
      }
      renderNotepadTabs();
      syncNotepadEditor();
      setNotepadStatus('Saved', 'saved');
    } catch (err) {
      setNotepadStatus(err.message || 'Delete failed', 'error');
    }
  }

  async function loadNotes(autoCreateIfEmpty = false) {
    try {
      const loaded = await api('/api/notes');
      notes = Array.isArray(loaded) ? loaded : [];
      notesLoaded = true;
      if (notes.length === 0 && autoCreateIfEmpty) {
        await createNoteTab();
        return;
      }
      if (!notes.some((n) => n.id === activeNoteId)) {
        activeNoteId = notes.length > 0 ? notes[0].id : null;
      }
      renderNotepadTabs();
      syncNotepadEditor();
      setNotepadStatus('Saved', 'saved');
    } catch (err) {
      setNotepadStatus(err.message || 'Failed to load notes', 'error');
    }
  }

  function applyNotepadOpenState() {
    const drawer = $('notepad-drawer');
    const toggleBtn = $('btn-session-notepad');
    if (drawer) {
      drawer.classList.toggle('open', notepadOpen);
      drawer.setAttribute('aria-hidden', String(!notepadOpen));
    }
    if (toggleBtn) {
      toggleBtn.classList.toggle('active', notepadOpen);
      toggleBtn.setAttribute('aria-expanded', String(notepadOpen));
    }
  }

  async function toggleNotepad(forceOpen = null) {
    const next = forceOpen === null ? !notepadOpen : Boolean(forceOpen);
    notepadOpen = next;
    applyNotepadOpenState();
    if (notepadOpen) {
      resetSharedKeyboard();
      if (!notesLoaded) {
        await loadNotes(true);
      } else if (notes.length === 0) {
        await createNoteTab();
      } else {
        renderNotepadTabs();
        syncNotepadEditor();
      }
      const textarea = $('notepad-textarea');
      if (textarea && !textarea.disabled) {
        setTimeout(() => textarea.focus(), 60);
      }
    } else {
      flushNoteSave();
    }
  }

  function takeScreenshot() {
    const session = getActiveSession();
    if (!session || !session.display) return;
    const display = session.display;
    const w = display.getWidth();
    const h = display.getHeight();
    if (!w || !h) {
      alert('No remote display frame available to capture yet.');
      return;
    }

    let canvas = null;
    if (typeof display.flatten === 'function') {
      try {
        canvas = display.flatten();
      } catch (_) {
        canvas = null;
      }
    }
    if (!canvas) {
      canvas = document.createElement('canvas');
      canvas.width = w;
      canvas.height = h;
      const ctx = canvas.getContext('2d');
      ctx.fillStyle = '#000000';
      ctx.fillRect(0, 0, w, h);
      const displayEl = display.getElement();
      displayEl.querySelectorAll('canvas').forEach((layerCanvas) => {
        try {
          ctx.drawImage(layerCanvas, 0, 0);
        } catch (_) {}
      });
    }

    const safeName = (session.conn.display_name || 'session')
      .replace(/[^a-zA-Z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '') || 'session';
    const filename = `${safeName}-${formatTimestampForFilename(new Date())}.png`;

    const triggerDownload = (url, revoke) => {
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      if (revoke) setTimeout(() => URL.revokeObjectURL(url), 1000);
    };

    if (typeof canvas.toBlob === 'function') {
      canvas.toBlob((blob) => {
        if (!blob) return;
        triggerDownload(URL.createObjectURL(blob), true);
      }, 'image/png');
    } else {
      triggerDownload(canvas.toDataURL('image/png'), false);
    }
  }

  function bindEvents() {
    $('form-setup').addEventListener('submit', async (e) => {
      e.preventDefault();
      showError('setup-error', '');
      const username = $('setup-username').value.trim();
      const password = $('setup-password').value;
      const confirmPw = $('setup-password-confirm').value;
      if (username.length < 3 || username.length > 64) {
        showError('setup-error', 'Username must be between 3 and 64 characters.');
        return;
      }
      if (password.length < 8) {
        showError('setup-error', 'Password must be at least 8 characters.');
        return;
      }
      if (password !== confirmPw) {
        showError('setup-error', 'Passwords do not match.');
        return;
      }
      try {
        await api('/api/setup', {
          method: 'POST',
          body: JSON.stringify({ username, password }),
        });
        const me = await api('/api/me');
        enterDashboard(me);
      } catch (err) {
        showError('setup-error', err.message);
      }
    });

    $('form-login').addEventListener('submit', async (e) => {
      e.preventDefault();
      showError('login-error', '');
      const username = $('login-username').value.trim();
      const password = $('login-password').value;
      if (!username || !password) {
        showError('login-error', 'Please enter both username and password.');
        return;
      }
      try {
        const user = await api('/api/login', {
          method: 'POST',
          body: JSON.stringify({ username, password }),
        });
        $('login-password').value = '';
        enterDashboard(user);
      } catch (err) {
        showError('login-error', err.message);
      }
    });

    $('btn-logout').addEventListener('click', async () => {
      if (cfOnlyMode) {
        window.location.href = '/cdn-cgi/access/logout';
        return;
      }
      if (accountsEnabled) {
        try {
          await api('/api/logout', { method: 'POST' });
        } catch (_) {}
        currentUser = null;
        closeAllSessions();
        showView('view-login');
        return;
      }
      if (cfAccessEnabled) {
        window.location.href = '/cdn-cgi/access/logout';
      }
    });

    document.querySelectorAll('.tab-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    document.querySelectorAll('.subtab-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchSubtab(btn.dataset.subtab));
    });

    $('search-connections').addEventListener('input', renderConnections);
    $('btn-add-connection').addEventListener('click', openNewConnectionModal);
    $('conn-protocol').addEventListener('change', syncProtocolFields);

    $('form-connection').addEventListener('submit', async (e) => {
      e.preventDefault();
      showError('conn-form-error', '');
      const id = $('conn-id').value;
      const displayName = $('conn-display-name').value.trim();
      const hostname = $('conn-hostname').value.trim();
      const port = Number($('conn-port').value);
      const extraRaw = $('conn-extra-params').value.trim() || '{}';
      if (!displayName) {
        return showError('conn-form-error', 'Display name is required.');
      }
      if (!hostname) {
        return showError('conn-form-error', 'Hostname or IP is required.');
      }
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return showError('conn-form-error', 'Port must be a number between 1 and 65535.');
      }
      try {
        const parsed = JSON.parse(extraRaw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return showError('conn-form-error', 'Extra parameters must be a valid JSON object.');
        }
      } catch (_) {
        return showError('conn-form-error', 'Extra parameters must be valid JSON.');
      }
      const payload = {
        display_name: displayName,
        protocol: $('conn-protocol').value,
        hostname,
        port,
        username: $('conn-username').value.trim(),
        password: $('conn-password').value,
        domain: $('conn-domain').value.trim(),
        security: $('conn-security').value,
        ignore_cert: $('conn-ignore-cert').checked,
        disable_audio: $('conn-disable-audio').checked,
        disable_copy: $('conn-disable-copy').checked,
        disable_paste: $('conn-disable-paste').checked,
        description: $('conn-description').value.trim(),
        extra_params: extraRaw,
      };
      try {
        if (id) {
          await api(`/api/connections/${id}`, {
            method: 'PUT',
            body: JSON.stringify(payload),
          });
        } else {
          await api('/api/connections', {
            method: 'POST',
            body: JSON.stringify(payload),
          });
        }
        closeModal('modal-connection');
        await loadConnections();
      } catch (err) {
        showError('conn-form-error', err.message);
      }
    });

    // Settings / UI bindings
    $('form-settings-title').addEventListener('submit', async (e) => {
      e.preventDefault();
      showMessage('settings-error', '');
      showMessage('settings-success', '');
      try {
        const data = await api('/api/settings', {
          method: 'PUT',
          body: JSON.stringify({ app_title: $('settings-app-title').value.trim() }),
        });
        renderSettingsState(data, false);
        showMessage('settings-success', 'Application title saved.');
      } catch (err) {
        showMessage('settings-error', err.message);
      }
    });

    $('settings-use-logo-favicon').addEventListener('change', async (e) => {
      showMessage('settings-error', '');
      showMessage('settings-success', '');
      try {
        const data = await api('/api/settings', {
          method: 'PUT',
          body: JSON.stringify({ use_logo_as_favicon: e.target.checked }),
        });
        renderSettingsState(data, true);
        showMessage('settings-success', 'Favicon setting updated.');
      } catch (err) {
        showMessage('settings-error', err.message);
      }
    });

    $('form-upload-logo').addEventListener('submit', async (e) => {
      e.preventDefault();
      showMessage('settings-error', '');
      showMessage('settings-success', '');
      const file = $('input-logo-file').files[0];
      if (!file) return showMessage('settings-error', 'Please select a logo file first.');
      try {
        const data = await apiUpload('/api/settings/logo', file);
        $('input-logo-file').value = '';
        renderSettingsState(data, true);
        showMessage('settings-success', 'Logo uploaded and applied.');
      } catch (err) {
        showMessage('settings-error', err.message);
      }
    });

    $('btn-delete-logo').addEventListener('click', async () => {
      showMessage('settings-error', '');
      showMessage('settings-success', '');
      try {
        const data = await api('/api/settings/logo', { method: 'DELETE' });
        renderSettingsState(data, true);
        showMessage('settings-success', 'Custom logo removed.');
      } catch (err) {
        showMessage('settings-error', err.message);
      }
    });

    $('form-upload-favicon').addEventListener('submit', async (e) => {
      e.preventDefault();
      showMessage('settings-error', '');
      showMessage('settings-success', '');
      const file = $('input-favicon-file').files[0];
      if (!file) return showMessage('settings-error', 'Please select a favicon file first.');
      try {
        const data = await apiUpload('/api/settings/favicon', file);
        $('input-favicon-file').value = '';
        renderSettingsState(data, true);
        showMessage('settings-success', 'Favicon uploaded and applied.');
      } catch (err) {
        showMessage('settings-error', err.message);
      }
    });

    $('btn-delete-favicon').addEventListener('click', async () => {
      showMessage('settings-error', '');
      showMessage('settings-success', '');
      try {
        const data = await api('/api/settings/favicon', { method: 'DELETE' });
        renderSettingsState(data, true);
        showMessage('settings-success', 'Custom favicon removed.');
      } catch (err) {
        showMessage('settings-error', err.message);
      }
    });

    $('btn-settings-reset').addEventListener('click', async () => {
      if (!confirm('Reset title, logo, and favicon back to defaults?')) return;
      showMessage('settings-error', '');
      showMessage('settings-success', '');
      try {
        const data = await api('/api/settings/reset', { method: 'POST' });
        renderSettingsState(data, true);
        showMessage('settings-success', 'Branding reset to defaults.');
      } catch (err) {
        showMessage('settings-error', err.message);
      }
    });

    // Backup & Restore bindings
    $('sched-frequency').addEventListener('change', syncScheduleFrequencyFields);

    $('form-backup-schedule').addEventListener('submit', async (e) => {
      e.preventDefault();
      showMessage('backup-error', '');
      showMessage('backup-success', '');
      const enabled = $('sched-enabled').checked;
      const freq = $('sched-frequency').value;
      const schedTime = $('sched-time').value.trim();
      const dom = Number($('sched-day-of-month').value);
      const passphrase = $('sched-passphrase').value;
      const confirmPw = $('sched-passphrase-confirm').value;

      if (!/^\d{2}:\d{2}$/.test(schedTime)) {
        return showMessage('backup-error', 'Please enter a valid schedule time in HH:MM format.');
      }
      if (freq === 'monthly' && (!Number.isInteger(dom) || dom < 1 || dom > 28)) {
        return showMessage('backup-error', 'Day of month must be between 1 and 28.');
      }

      if (passphrase.length > 0) {
        if (passphrase.length < 8) {
          return showMessage('backup-error', 'Encryption passphrase must be at least 8 characters.');
        }
        if (passphrase !== confirmPw) {
          return showMessage('backup-error', 'Schedule passphrases do not match.');
        }
      } else if (enabled && !schedHasPassphrase) {
        return showMessage(
          'backup-error',
          'An encryption passphrase (at least 8 characters) is required to enable automated backups.'
        );
      }

      try {
        const s = await api('/api/backup/schedule', {
          method: 'PUT',
          body: JSON.stringify({
            enabled,
            frequency: $('sched-frequency').value,
            schedule_time: $('sched-time').value,
            day_of_week: Number($('sched-day-of-week').value),
            day_of_month: Number($('sched-day-of-month').value),
            include_branding: $('sched-include-branding').checked,
            passphrase: passphrase.length > 0 ? passphrase : undefined,
          }),
        });
        $('sched-passphrase').value = '';
        $('sched-passphrase-confirm').value = '';
        renderScheduleState(s);
        showMessage(
          'backup-success',
          s.enabled
            ? `Automated backup schedule saved (${s.frequency} at ${s.schedule_time} UTC).`
            : 'Automated backup schedule disabled and saved.'
        );
      } catch (err) {
        showMessage('backup-error', err.message);
      }
    });

    $('form-settings-backup-dir').addEventListener('submit', async (e) => {
      e.preventDefault();
      showMessage('backup-error', '');
      showMessage('backup-success', '');
      try {
        const data = await api('/api/settings', {
          method: 'PUT',
          body: JSON.stringify({ backup_dir: $('settings-backup-dir').value.trim() }),
        });
        renderSettingsState(data, false);
        showMessage('backup-success', `Backup directory saved: ${data.backup_dir}`);
      } catch (err) {
        showMessage('backup-error', err.message);
      }
    });

    function setAllBackupSectionBoxes(checked) {
      const ids = hasPerm('can_backup_all')
        ? [
            'backup-sec-connections',
            'backup-sec-ui',
            'backup-sec-security',
            'backup-sec-cloudflare',
            'backup-sec-accounts',
          ]
        : ['backup-sec-connections'];
      ids.forEach((id) => {
        const el = $(id);
        if (el) el.checked = checked;
      });
    }

    $('btn-backup-sec-all').addEventListener('click', () => setAllBackupSectionBoxes(true));
    $('btn-backup-sec-none').addEventListener('click', () => setAllBackupSectionBoxes(false));

    function getSelectedBackupSections() {
      const fullBackup = hasPerm('can_backup_all');
      return {
        connections: $('backup-sec-connections').checked,
        ui: fullBackup && $('backup-sec-ui').checked,
        security: fullBackup && $('backup-sec-security').checked,
        cloudflare: fullBackup && $('backup-sec-cloudflare').checked,
        accounts: fullBackup && $('backup-sec-accounts').checked,
      };
    }

    function getValidatedBackupRequest() {
      const passphrase = $('backup-passphrase').value;
      const confirmPw = $('backup-passphrase-confirm').value;
      if (passphrase.length < 8) {
        throw new Error('Passphrase must be at least 8 characters.');
      }
      if (passphrase !== confirmPw) {
        throw new Error('Passphrases do not match.');
      }
      const sections = getSelectedBackupSections();
      if (
        !sections.connections &&
        !sections.ui &&
        !sections.security &&
        !sections.cloudflare &&
        !sections.accounts
      ) {
        throw new Error('Select at least one backup category.');
      }
      return {
        passphrase,
        sections,
      };
    }

    const BACKUP_SECTION_LABELS = {
      connections: 'Connections & notes',
      ui: 'UI / Appearance settings',
      security: 'Security & backup schedule',
      cloudflare: 'Cloudflare settings',
      accounts: 'Accounts & permissions',
    };
    let inspectedImportSections = null;

    function resetImportInspection() {
      inspectedImportSections = null;
      $('import-sections-wrap').classList.add('hidden');
      $('import-sections-meta').textContent = '';
      $('import-sections-list').innerHTML = '';
    }

    function renderImportSections(data) {
      const list = $('import-sections-list');
      list.innerHTML = '';
      const keys = ['connections', 'ui', 'security', 'cloudflare', 'accounts'].filter(
        (k) => data.sections && data.sections[k]
      );
      inspectedImportSections = data.sections || null;
      keys.forEach((key) => {
        const label = document.createElement('label');
        label.className = 'field-checkbox';
        let text = BACKUP_SECTION_LABELS[key];
        if (key === 'connections' && data.counts) {
          text += ` (${data.counts.connections} conn, ${data.counts.notes} notes)`;
        }
        if (key === 'accounts' && data.counts && typeof data.counts.accounts === 'number') {
          text += ` (${data.counts.accounts} users)`;
        }
        label.innerHTML = `<input type="checkbox" class="import-sec-cb" data-sec="${key}" checked /><span>${escapeHtml(text)}</span>`;
        list.appendChild(label);
      });
      const legacyTag = data.legacy ? ' (legacy format)' : '';
      $('import-sections-meta').textContent = `Detected${legacyTag} — exported ${data.exported_at || 'unknown'}`;
      $('import-sections-wrap').classList.remove('hidden');
    }

    $('input-vault-file').addEventListener('change', resetImportInspection);
    $('btn-import-sec-all').addEventListener('click', () => {
      document.querySelectorAll('.import-sec-cb').forEach((cb) => {
        cb.checked = true;
      });
    });
    $('btn-import-sec-none').addEventListener('click', () => {
      document.querySelectorAll('.import-sec-cb').forEach((cb) => {
        cb.checked = false;
      });
    });

    $('btn-import-inspect').addEventListener('click', async () => {
      showMessage('backup-error', '');
      showMessage('backup-success', '');
      const file = $('input-vault-file').files[0];
      const passphrase = $('import-passphrase').value;
      if (!file) return showMessage('backup-error', 'Please select a .guacvault file first.');
      if (!passphrase) return showMessage('backup-error', 'Please enter the backup passphrase to inspect.');
      const formData = new FormData();
      formData.append('file', file);
      formData.append('passphrase', passphrase);
      try {
        const res = await fetch('/api/backup/inspect', {
          method: 'POST',
          credentials: 'same-origin',
          body: formData,
        });
        const data = await res.json().catch(() => null);
        if (!res.ok) {
          throw new Error((data && data.error) || `Inspect failed (${res.status})`);
        }
        renderImportSections(data);
        showMessage('backup-success', 'Backup inspected. Choose which categories to restore below.');
      } catch (err) {
        resetImportInspection();
        showMessage('backup-error', err.message);
      }
    });

    $('form-manual-backup').addEventListener('submit', async (e) => {
      e.preventDefault();
      showMessage('backup-error', '');
      showMessage('backup-success', '');
      let payload;
      try {
        payload = getValidatedBackupRequest();
      } catch (err) {
        return showMessage('backup-error', err.message);
      }
      try {
        const res = await api('/api/backup/manual', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        $('backup-passphrase').value = '';
        $('backup-passphrase-confirm').value = '';
        showMessage(
          'backup-success',
          `Backup saved: ${res.path} (${res.connections_count} connections, ${res.size_bytes} bytes).`
        );
      } catch (err) {
        showMessage('backup-error', err.message);
      }
    });

    $('btn-backup-download').addEventListener('click', async () => {
      showMessage('backup-error', '');
      showMessage('backup-success', '');
      let payload;
      try {
        payload = getValidatedBackupRequest();
      } catch (err) {
        return showMessage('backup-error', err.message);
      }
      try {
        const res = await fetch('/api/backup/export', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        if (!res.ok) {
          let errMsg = `Export failed (${res.status})`;
          try {
            const j = await res.json();
            if (j && j.error) errMsg = j.error;
          } catch (_) {}
          throw new Error(errMsg);
        }
        const disposition = res.headers.get('Content-Disposition') || '';
        const match = disposition.match(/filename="([^"]+)"/);
        const filename = match ? match[1] : 'guacd-rust-backup.guacvault';
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        $('backup-passphrase').value = '';
        $('backup-passphrase-confirm').value = '';
        showMessage('backup-success', `Downloaded encrypted vault: ${filename}`);
      } catch (err) {
        showMessage('backup-error', err.message);
      }
    });

    $('form-import-backup').addEventListener('submit', async (e) => {
      e.preventDefault();
      showMessage('backup-error', '');
      showMessage('backup-success', '');
      const file = $('input-vault-file').files[0];
      const passphrase = $('import-passphrase').value;
      const mode = $('import-mode').value;
      if (!file) return showMessage('backup-error', 'Please select a .guacvault file.');
      if (!passphrase) return showMessage('backup-error', 'Please enter the backup passphrase.');
      if (mode === 'replace' && !confirm('Replace all existing connections with the contents of this backup?')) {
        return;
      }
      const formData = new FormData();
      formData.append('file', file);
      formData.append('passphrase', passphrase);
      formData.append('mode', mode);
      if (inspectedImportSections) {
        const selected = {
          connections: false,
          ui: false,
          security: false,
          cloudflare: false,
          accounts: false,
        };
        document.querySelectorAll('.import-sec-cb').forEach((cb) => {
          selected[cb.dataset.sec] = cb.checked;
        });
        if (
          !selected.connections &&
          !selected.ui &&
          !selected.security &&
          !selected.cloudflare &&
          !selected.accounts
        ) {
          return showMessage('backup-error', 'Select at least one category to restore.');
        }
        formData.append('sections', JSON.stringify(selected));
      }
      try {
        const res = await fetch('/api/backup/import', {
          method: 'POST',
          credentials: 'same-origin',
          body: formData,
        });
        const data = await res.json().catch(() => null);
        if (!res.ok) {
          throw new Error((data && data.error) || `Import failed (${res.status})`);
        }
        $('input-vault-file').value = '';
        $('import-passphrase').value = '';
        resetImportInspection();
        await loadConnections();
        await loadSettings();
        if (data.restored_security || data.restored_accounts > 0) {
          if (data.restored_security && hasPerm('can_backup_all')) await loadSchedule();
          if (hasPerm('can_manage_accounts')) await loadAccounts();
        }
        if (data.restored_cloudflare && hasPerm('can_manage_security')) {
          await loadSecurity();
        }
        notesLoaded = false;
        if (notepadOpen) {
          await loadNotes(false);
        }
        if (data.restored_branding) applyBranding(currentAppTitle, true);
        const restoredParts = [];
        if (data.restored_sections && data.restored_sections.connections) {
          const notesPart =
            typeof data.restored_notes === 'number' && data.restored_notes > 0
              ? `, ${data.restored_notes} notes`
              : '';
          restoredParts.push(`${data.restored_connections} connections${notesPart}`);
        }
        if (data.restored_branding) restoredParts.push('UI settings');
        if (data.restored_security) restoredParts.push('security & backup schedule');
        if (data.restored_cloudflare) restoredParts.push('Cloudflare settings');
        if (data.restored_accounts > 0) restoredParts.push(`${data.restored_accounts} accounts`);
        showMessage(
          'backup-success',
          `Backup restored (${data.mode}): ${restoredParts.join(', ') || 'nothing'}.`
        );
      } catch (err) {
        showMessage('backup-error', err.message);
      }
    });

    // Accounts bindings
    $('toggle-accounts-enabled').addEventListener('change', async (e) => {
      showMessage('accounts-error', '');
      showMessage('accounts-success', '');
      const target = e.target.checked;
      try {
        const res = await api('/api/accounts/config', {
          method: 'PUT',
          body: JSON.stringify({ accounts_enabled: target }),
        });
        accountsEnabled = Boolean(res.accounts_enabled);
        $('accounts-mode-badge').textContent = accountsEnabled ? 'enabled' : 'disabled';
        renderHeaderState();
        showMessage(
          'accounts-success',
          accountsEnabled
            ? 'Local multi-user accounts enabled. Reloading will prompt sign-in.'
            : 'Local multi-user accounts disabled (single-user mode active).'
        );
      } catch (err) {
        e.target.checked = !target;
        showMessage('accounts-error', err.message);
      }
    });

    $('btn-add-account').addEventListener('click', () => openAccountModal(null));

    $('account-clear-password').addEventListener('change', (e) => {
      const clear = e.target.checked;
      $('account-password').disabled = clear;
      if (clear) $('account-password').value = '';
    });

    $('form-account').addEventListener('submit', async (e) => {
      e.preventDefault();
      showMessage('account-form-error', '');
      const id = $('account-id').value;
      const username = $('account-username').value.trim();
      const clearPassword = Boolean(id && $('account-clear-password').checked);
      const password = $('account-password').value;

      if (!id && (username.length < 3 || username.length > 64)) {
        return showMessage('account-form-error', 'Username must be between 3 and 64 characters.');
      }
      if (!id && password.length < 8) {
        return showMessage('account-form-error', 'Password must be at least 8 characters.');
      }
      if (id && !clearPassword && password.length > 0 && password.length < 8) {
        return showMessage('account-form-error', 'Password must be at least 8 characters.');
      }

      const permissions = {};
      PERM_KEYS.forEach((k) => {
        permissions[k] = $(permInputId(k)).checked;
      });
      try {
        if (id) {
          await api(`/api/users/${id}`, {
            method: 'PATCH',
            body: JSON.stringify({
              password: !clearPassword && password ? password : undefined,
              clear_password: clearPassword,
              permissions,
            }),
          });
        } else {
          await api('/api/users', {
            method: 'POST',
            body: JSON.stringify({
              username,
              password,
              permissions,
            }),
          });
        }
        closeModal('modal-account');
        showMessage(
          'accounts-success',
          clearPassword
            ? 'Local password cleared (account switched to passwordless / SSO-only).'
            : id
              ? 'Account updated.'
              : 'Account created.'
        );
        await loadAccounts();
      } catch (err) {
        showMessage('account-form-error', err.message);
      }
    });

    // Security bindings
    $('form-security').addEventListener('submit', async (e) => {
      e.preventDefault();
      showMessage('security-error', '');
      showMessage('security-success', '');
      const cfEnabled = $('sec-cf-enabled').checked;
      const cfOnly = $('sec-cf-only').checked;

      if (
        cfOnly &&
        !confirm(
          'Enable Cloudflare-only mode? Direct local access (including localhost:8080) will be blocked immediately unless requests include a valid Cloudflare Access JWT.'
        )
      ) {
        return;
      }

      try {
        const s = await api('/api/security', {
          method: 'PUT',
          body: JSON.stringify({
            cf_access_enabled: cfEnabled,
            cf_only_mode: cfOnly,
            cf_access_team_domain: $('sec-cf-domain').value.trim(),
            cf_access_aud: $('sec-cf-aud').value.trim(),
          }),
        });
        cfAccessEnabled = Boolean(s.cf_access_enabled);
        cfOnlyMode = Boolean(s.cf_only_mode);
        $('sec-cf-badge').textContent = s.cf_only_mode
          ? 'cf-only'
          : s.cf_access_enabled
            ? 'enabled'
            : 'disabled';
        $('sec-domain-source').textContent =
          s.cf_access_team_domain_source !== 'unset' ? `(${s.cf_access_team_domain_source})` : '';
        $('sec-aud-source').textContent =
          s.cf_access_aud_source !== 'unset' ? `(${s.cf_access_aud_source})` : '';
        renderHeaderState();
        showMessage('security-success', 'Security settings saved.');
      } catch (err) {
        showMessage('security-error', err.message);
      }
    });

    document.querySelectorAll('[data-close]').forEach((btn) => {
      btn.addEventListener('click', () => closeModal(btn.dataset.close));
    });

    $('btn-resume-sessions').addEventListener('click', resumeSessionsView);
    $('btn-session-add').addEventListener('click', minimizeSessionView);
    $('btn-session-screenshot').addEventListener('click', takeScreenshot);
    $('btn-session-zoom-reset').addEventListener('click', () => {
      const session = getActiveSession();
      if (!session) return;
      session.userZoom = 1;
      session.panX = 0;
      session.panY = 0;
      applySessionTransform(session);
    });

    // On-screen mobile keyboard button + hidden off-screen input (true tap toggle)
    const mobileKbdBtn = $('btn-session-keyboard');
    const mobileKbdInput = $('mobile-kbd-input');
    const KBD_SENTINEL = ' ';
    let kbdComposing = false;
    let kbdWasOpenOnPointerDown = false;
    let kbdSawShrunkViewport = false;
    let maxVisualViewportHeight = window.visualViewport
      ? window.visualViewport.height
      : window.innerHeight;

    const setMobileKbdState = (open) => {
      mobileKbdOpen = Boolean(open);
      mobileKbdBtn.classList.toggle('active', mobileKbdOpen);
      mobileKbdBtn.setAttribute('aria-pressed', String(mobileKbdOpen));
    };

    const charToKeysym = (ch) => {
      const code = ch.codePointAt(0);
      if (code === undefined) return null;
      if (code === 0x0a || code === 0x0d) return 0xff0d;
      if (code === 0x09) return 0xff09;
      if (code >= 0x20 && code <= 0x7e) return code;
      if (code >= 0x00a0 && code <= 0xffff && !(code >= 0xd800 && code <= 0xdfff)) {
        return 0x01000000 | code;
      }
      return null;
    };

    const sendKeysymTap = (session, keysym) => {
      if (!session || !session.client || !session.connected || keysym === null) return;
      try {
        session.client.sendKeyEvent(1, keysym);
        session.client.sendKeyEvent(0, keysym);
      } catch (_) {}
    };

    const resetMobileKbdInput = () => {
      mobileKbdInput.value = KBD_SENTINEL;
      try {
        mobileKbdInput.setSelectionRange(KBD_SENTINEL.length, KBD_SENTINEL.length);
      } catch (_) {}
    };

    mobileKbdBtn.addEventListener('pointerdown', () => {
      kbdWasOpenOnPointerDown = mobileKbdOpen;
    });

    mobileKbdBtn.addEventListener('click', (e) => {
      e.preventDefault();
      resetSharedKeyboard();
      const shouldClose = kbdWasOpenOnPointerDown || mobileKbdOpen;
      kbdWasOpenOnPointerDown = false;
      if (shouldClose) {
        mobileKbdInput.blur();
        setMobileKbdState(false);
        return;
      }
      resetMobileKbdInput();
      mobileKbdInput.focus();
      setMobileKbdState(true);
    });

    mobileKbdInput.addEventListener('focus', () => {
      maxVisualViewportHeight = window.visualViewport
        ? window.visualViewport.height
        : window.innerHeight;
      kbdSawShrunkViewport = false;
      setMobileKbdState(true);
      resetMobileKbdInput();
    });

    mobileKbdInput.addEventListener('blur', () => {
      setMobileKbdState(false);
      kbdComposing = false;
      kbdSawShrunkViewport = false;
    });

    if (window.visualViewport) {
      window.visualViewport.addEventListener('resize', () => {
        const h = window.visualViewport.height;
        if (h > maxVisualViewportHeight) {
          maxVisualViewportHeight = h;
        }
        if (mobileKbdOpen && h < maxVisualViewportHeight - 100) {
          kbdSawShrunkViewport = true;
        } else if (
          mobileKbdOpen &&
          kbdSawShrunkViewport &&
          h >= maxVisualViewportHeight - 40
        ) {
          kbdSawShrunkViewport = false;
          mobileKbdInput.blur();
          setMobileKbdState(false);
        }
      });
    }

    mobileKbdInput.addEventListener('compositionstart', () => {
      kbdComposing = true;
    });

    mobileKbdInput.addEventListener('compositionend', (e) => {
      kbdComposing = false;
      const session = getActiveSession();
      const text = e.data || '';
      if (session && isSessionViewVisible() && text) {
        for (const ch of text) {
          sendKeysymTap(session, charToKeysym(ch));
        }
      }
      resetMobileKbdInput();
    });

    mobileKbdInput.addEventListener('beforeinput', (e) => {
      const session = getActiveSession();
      if (!session || !isSessionViewVisible()) return;
      if (e.inputType === 'deleteContentBackward') {
        e.preventDefault();
        sendKeysymTap(session, 0xff08);
        resetMobileKbdInput();
      } else if (e.inputType === 'insertLineBreak' || e.inputType === 'insertParagraph') {
        e.preventDefault();
        sendKeysymTap(session, 0xff0d);
        resetMobileKbdInput();
      }
    });

    mobileKbdInput.addEventListener('paste', (e) => {
      e.preventDefault();
      const session = getActiveSession();
      const text = e.clipboardData ? e.clipboardData.getData('text/plain') : '';
      if (session && isSessionViewVisible() && text) {
        pasteTextViaClipboardAndCtrlV(session, text);
      }
      resetMobileKbdInput();
    });

    mobileKbdInput.addEventListener('input', () => {
      if (kbdComposing) return;
      const session = getActiveSession();
      const val = mobileKbdInput.value;
      if (!session || !isSessionViewVisible()) {
        resetMobileKbdInput();
        return;
      }
      if (val.length === 0) {
        sendKeysymTap(session, 0xff08);
      } else {
        const typed = val.startsWith(KBD_SENTINEL) ? val.slice(KBD_SENTINEL.length) : val;
        if (typed.length > 4) {
          pasteTextViaClipboardAndCtrlV(session, typed);
        } else {
          for (const ch of Array.from(typed)) {
            sendKeysymTap(session, charToKeysym(ch));
          }
        }
      }
      resetMobileKbdInput();
    });

    mobileKbdInput.addEventListener('keydown', (e) => {
      const session = getActiveSession();
      if (!session || !isSessionViewVisible()) return;
      if (e.key === 'Enter') {
        e.preventDefault();
        sendKeysymTap(session, 0xff0d);
        resetMobileKbdInput();
      } else if (e.key === 'Tab') {
        e.preventDefault();
        sendKeysymTap(session, 0xff09);
        resetMobileKbdInput();
      } else if (e.key === 'Escape') {
        e.preventDefault();
        sendKeysymTap(session, 0xff1b);
        mobileKbdInput.blur();
      } else if (e.key === 'Backspace' && mobileKbdInput.value === '') {
        e.preventDefault();
        sendKeysymTap(session, 0xff08);
        resetMobileKbdInput();
      }
    });

    $('btn-session-notepad').addEventListener('click', () => toggleNotepad());
    $('btn-notepad-close').addEventListener('click', () => toggleNotepad(false));
    $('btn-notepad-add').addEventListener('click', createNoteTab);
    $('notepad-textarea').addEventListener('input', (e) => {
      const note = getActiveNote();
      if (!note) return;
      note.content = e.target.value;
      updateNotepadCharCount(note.content);
      scheduleNoteSave(note);
    });
    $('btn-session-reconnect').addEventListener('click', () => reconnectSession());
    $('btn-session-toolbar-reconnect').addEventListener('click', () => reconnectSession());
    $('btn-session-disconnect').addEventListener('click', () => closeSession());
    $('btn-session-cad').addEventListener('click', sendCtrlAltDel);
    $('btn-session-clipboard').addEventListener('click', () => {
      resetSharedKeyboard();
      const session = getActiveSession();
      $('clipboard-text').value = (session && session.lastClipboardText) || '';
      $('clipboard-status').textContent = '';
      const isRdp = Boolean(session && session.conn && session.conn.protocol === 'rdp');
      $('rdp-drive-section').classList.toggle('hidden', !isRdp);
      if (isRdp) refreshDriveFiles(session);
      openModal('modal-clipboard');
      setTimeout(() => $('clipboard-text').focus(), 0);
    });
    $('btn-drive-refresh').addEventListener('click', () => {
      refreshDriveFiles(getActiveSession());
    });
    $('btn-drive-upload').addEventListener('click', () => {
      if (!pendingDriveImage) return;
      uploadImageToDrive(getActiveSession(), pendingDriveImage.blob, pendingDriveImage.filename);
    });
    $('btn-drive-clear').addEventListener('click', () => {
      clearPendingDriveImage();
      setDriveStatus('');
    });
    $('drive-dropzone').addEventListener('click', () => {
      $('drive-image-input').click();
    });
    $('drive-image-input').addEventListener('change', (e) => {
      const file = e.target.files && e.target.files[0];
      if (file) stagePendingDriveImage(file);
      e.target.value = '';
    });
    $('drive-dropzone').addEventListener('dragover', (e) => {
      e.preventDefault();
      $('drive-dropzone').classList.add('dragover');
    });
    $('drive-dropzone').addEventListener('dragleave', () => {
      $('drive-dropzone').classList.remove('dragover');
    });
    $('drive-dropzone').addEventListener('drop', (e) => {
      e.preventDefault();
      $('drive-dropzone').classList.remove('dragover');
      const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (file && file.type && file.type.startsWith('image/')) {
        stagePendingDriveImage(file);
      } else {
        setDriveStatus('Drop an image file (PNG, JPEG, WebP, etc.).');
      }
    });
    $('modal-clipboard').addEventListener('paste', (e) => {
      const session = getActiveSession();
      if (!session || session.conn.protocol !== 'rdp') return;
      const items = e.clipboardData && e.clipboardData.items;
      if (!items) return;
      for (let i = 0; i < items.length; i++) {
        const item = items[i];
        if (item.kind === 'file' && item.type && item.type.startsWith('image/')) {
          const file = item.getAsFile();
          if (file) {
            e.preventDefault();
            stagePendingDriveImage(file);
            return;
          }
        }
      }
    });
    $('btn-clipboard-copy').addEventListener('click', copyModalClipboardLocally);
    $('btn-clipboard-send').addEventListener('click', sendClipboardText);
    $('btn-session-fullscreen').addEventListener('click', () => {
      const overlay = $('view-session');
      if (!document.fullscreenElement) {
        overlay.requestFullscreen().catch(() => {});
      } else {
        document.exitFullscreen().catch(() => {});
      }
    });

    // Forward browser paste events (Ctrl+V) as plain text when session is active
    document.addEventListener('paste', (e) => {
      const session = getActiveSession();
      if (!session || !isSessionViewVisible()) return;
      if (!$('modal-clipboard').classList.contains('hidden')) return;
      if (
        document.activeElement &&
        ['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement.tagName)
      ) {
        return;
      }
      const text = e.clipboardData ? e.clipboardData.getData('text/plain') : '';
      if (text) {
        writeTextToSession(session, text);
      }
    });
  }

  async function init() {
    enforceFixedTitle();
    bindEvents();
    try {
      const status = await api('/api/status');
      authMode = status.auth_mode || 'none';
      accountsEnabled = Boolean(status.accounts_enabled);
      cfAccessEnabled = Boolean(status.cf_access_enabled);
      cfOnlyMode = Boolean(status.cf_only_mode);
      applyBranding(status.app_title, false);

      if (status.needs_setup) {
        showView('view-setup');
        return;
      }

      try {
        const user = await api('/api/me');
        enterDashboard(user);
      } catch (err) {
        if (cfOnlyMode) {
          showError('forbidden-error', err.message || 'Access denied.');
          showView('view-forbidden');
        } else if (accountsEnabled) {
          showView('view-login');
        } else {
          showError('forbidden-error', err.message || 'Access denied.');
          showView('view-forbidden');
        }
      }
    } catch (err) {
      showError('forbidden-error', err.message || 'Failed to fetch server status.');
      showView('view-forbidden');
    }
  }

  document.addEventListener('DOMContentLoaded', init);
})();
