/**
 * Shadow-Work Auditor — Dashboard Application Logic
 * Fetches data from the FastAPI backend and renders views.
 */

const API = window.location.origin;
let currentView = 'overview';
let autoRefreshId = null;

// ──────────────────────────────────────────────
// Boot
// ──────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', () => {
  setupNav();
  showView('overview');
  startAutoRefresh();
});

function setupNav() {
  document.querySelectorAll('.nav-item').forEach(item => {
    item.addEventListener('click', () => {
      const view = item.dataset.view;
      if (view) showView(view);
    });
  });
}

function showView(view) {
  currentView = view;

  // Update nav active state
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  const active = document.querySelector(`.nav-item[data-view="${view}"]`);
  if (active) active.classList.add('active');

  // Update page header
  const titles = {
    overview:  ['Dashboard Overview', 'Real-time compliance monitoring and shadow AI analytics'],
    logs:      ['Audit Log Explorer', 'Search and inspect tamper-proof request traceability records'],
    policies:  ['Policy Manager', 'View and manage corporate compliance rules'],
    simulator: ['Policy Simulator', 'Test draft policies against sample prompts without affecting live state'],
    profiles:  ['Risk Profiles', 'Rolling 30-day behavioral analysis per employee'],
    employees: ['Employee Registry', 'Registered employees and API key assignments'],
  };
  const [title, subtitle] = titles[view] || ['', ''];
  document.getElementById('page-title').textContent = title;
  document.getElementById('page-subtitle').textContent = subtitle;

  // Toggle view visibility
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  const el = document.getElementById(`view-${view}`);
  if (el) el.classList.add('active');

  // Load data
  loadViewData(view);
}

async function loadViewData(view) {
  switch (view) {
    case 'overview':  await Promise.all([loadStats(), loadRecentLogs()]); break;
    case 'logs':      await loadAllLogs(); break;
    case 'policies':  await loadPolicies(); break;
    case 'profiles':  await loadProfiles(); break;
    case 'employees': await loadEmployees(); break;
  }
}

// ──────────────────────────────────────────────
// API Fetchers
// ──────────────────────────────────────────────

async function apiFetch(path) {
  try {
    const resp = await fetch(`${API}${path}`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return await resp.json();
  } catch (err) {
    console.error(`API error: ${path}`, err);
    return null;
  }
}

// ──────────────────────────────────────────────
// Overview View
// ──────────────────────────────────────────────

async function loadStats() {
  const data = await apiFetch('/api/dashboard/stats');
  if (!data) return;

  setText('stat-total',     data.total_requests ?? 0);
  setText('stat-sanitized', data.sanitized ?? 0);
  setText('stat-blocked',   data.blocked ?? 0);
  setText('stat-allowed',   data.allowed ?? 0);
  setText('stat-pii',       data.total_pii_detected ?? 0);
  setText('stat-chain',     data.chain_length ?? 0);

  // Chain integrity
  const chainEl = document.getElementById('chain-integrity');
  if (chainEl) {
    const valid = data.chain_integrity !== false;
    chainEl.className = `chain-status ${valid ? 'valid' : 'invalid'}`;
    chainEl.innerHTML = `
      <span class="chain-dot"></span>
      ${valid ? 'Chain Intact' : 'Chain Broken — Tampering Detected!'}
    `;
  }
}

async function loadRecentLogs() {
  const data = await apiFetch('/api/dashboard/audit-logs?limit=10');
  renderLogsTable('recent-logs-body', data);
}

// ──────────────────────────────────────────────
// Audit Logs View
// ──────────────────────────────────────────────

async function loadAllLogs() {
  const data = await apiFetch('/api/dashboard/audit-logs?limit=100');
  renderLogsTable('all-logs-body', data);
}

function renderLogsTable(tableBodyId, logs) {
  const body = document.getElementById(tableBodyId);
  if (!body) return;

  if (!logs || logs.length === 0) {
    body.innerHTML = `
      <tr><td colspan="8">
        <div class="empty-state">
          <div class="icon">📭</div>
          <h4>No audit logs yet</h4>
          <p>Send a request through the proxy to see activity here.</p>
        </div>
      </td></tr>`;
    return;
  }

  body.innerHTML = logs.map(l => `
    <tr>
      <td>
        <div style="font-size:0.78rem;color:var(--text-secondary)">${formatTime(l.timestamp)}</div>
      </td>
      <td>
        <div style="font-weight:600;font-size:0.85rem">${esc(l.employee_name)}</div>
        <div style="font-size:0.72rem;color:var(--text-muted)">${esc(l.department)}</div>
      </td>
      <td><span class="badge badge-intent">${esc(l.intent_category)}</span></td>
      <td>${decisionBadge(l.policy_decision)}</td>
      <td>${riskBadge(l.risk_score, l.risk_level)}</td>
      <td>
        ${l.pii_count > 0
          ? `<span class="badge badge-pii">${l.pii_count} found</span>`
          : `<span style="color:var(--text-muted);font-size:0.8rem">None</span>`}
      </td>
      <td class="prompt-preview" title="${esc(l.sanitized_prompt)}">${esc(l.sanitized_prompt)}</td>
      <td><span class="hash">${esc(l.entry_hash)}</span></td>
    </tr>
  `).join('');
}

// ──────────────────────────────────────────────
// Policies View
// ──────────────────────────────────────────────

async function loadPolicies() {
  const data = await apiFetch('/api/dashboard/policies');
  const container = document.getElementById('policies-list');
  if (!container || !data) return;

  if (data.length === 0) {
    container.innerHTML = '<div class="empty-state"><h4>No policies loaded</h4></div>';
    return;
  }

  container.innerHTML = data.map(rule => `
    <div class="policy-card">
      <div class="policy-id">${esc(rule.id)}</div>
      <div class="policy-name">${esc(rule.name)}</div>
      <div class="policy-desc">${esc(rule.description || '')}</div>
      <div class="policy-action">
        ${decisionBadge(rule.action)}
        <span style="font-size:0.72rem;color:var(--text-muted);margin-left:8px">Priority: ${rule.priority ?? '—'}</span>
      </div>
    </div>
  `).join('');
}

// ──────────────────────────────────────────────
// Simulator View
// ──────────────────────────────────────────────

async function runSimulation() {
  const prompt = document.getElementById('sim-prompt').value.trim();
  const department = document.getElementById('sim-department').value;
  const btn = document.getElementById('sim-btn');
  const results = document.getElementById('sim-results');

  if (!prompt) { alert('Enter a prompt to simulate.'); return; }

  btn.disabled = true;
  btn.textContent = '⏳ Simulating…';

  try {
    const resp = await fetch(`${API}/api/policies/simulate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ prompt, department, rules: [], department_overrides: {} })
    });

    if (!resp.ok) {
      const err = await resp.json();
      results.style.display = 'block';
      results.innerHTML = `<div class="sim-error">❌ ${esc(err.detail || 'Simulation failed')}</div>`;
      return;
    }

    const data = await resp.json();
    results.style.display = 'block';
    results.innerHTML = `
      <div class="sim-result-header">Simulation Result</div>
      <div class="sim-grid">
        <div class="sim-item">
          <div class="sim-label">Intent Detected</div>
          <div><span class="badge badge-intent">${esc(data.intent)}</span></div>
        </div>
        <div class="sim-item">
          <div class="sim-label">Decision</div>
          <div>${decisionBadge(data.decision)}</div>
        </div>
        <div class="sim-item">
          <div class="sim-label">Risk Score</div>
          <div>${riskBadge(data.risk_score, data.risk_level)}</div>
        </div>
        <div class="sim-item">
          <div class="sim-label">Rule Applied</div>
          <div><span class="hash">${esc(data.rule_id || 'None')}</span></div>
        </div>
        <div class="sim-item">
          <div class="sim-label">PII Count</div>
          <div>${data.pii_count > 0
            ? `<span class="badge badge-pii">${data.pii_count} found</span>`
            : '<span style="color:var(--text-muted)">None</span>'}</div>
        </div>
        <div class="sim-item full-width">
          <div class="sim-label">Message</div>
          <div class="sim-message">${esc(data.message)}</div>
        </div>
      </div>
    `;
  } catch (err) {
    results.style.display = 'block';
    results.innerHTML = `<div class="sim-error">❌ Network error: ${esc(err.message)}</div>`;
  } finally {
    btn.disabled = false;
    btn.textContent = '▶ Run Simulation';
  }
}

// ──────────────────────────────────────────────
// Risk Profiles View
// ──────────────────────────────────────────────

async function loadProfiles() {
  const data = await apiFetch('/api/dashboard/employee-profiles');
  const container = document.getElementById('profiles-list');
  if (!container) return;

  if (!data || data.length === 0) {
    container.innerHTML = '<div class="empty-state"><div class="icon">📊</div><h4>No profiles computed yet</h4><p>Profiles refresh every 5 minutes.</p></div>';
    return;
  }

  container.innerHTML = data.map(p => {
    const blockRate = ((p.block_rate || 0) * 100).toFixed(1);
    const avgRisk = (p.avg_risk_score || 0).toFixed(1);
    const topIntents = p.top_intents ? Object.keys(p.top_intents).join(', ') : '—';
    const anomalies = p.anomaly_flags || [];
    const totalReqs = p.total_requests || 0;

    return `
      <div class="profile-card">
        <div class="profile-header">
          <div class="profile-name">${esc(p.employee_name || p.employee_id)}</div>
          <div class="profile-meta">${esc(p.department || '')} · ${totalReqs} requests (30d)</div>
        </div>
        <div class="profile-metrics">
          <div class="profile-metric">
            <div class="metric-value ${avgRisk > 80 ? 'danger' : avgRisk > 50 ? 'warning' : 'success'}">${avgRisk}</div>
            <div class="metric-label">Avg Risk</div>
          </div>
          <div class="profile-metric">
            <div class="metric-value ${blockRate > 20 ? 'danger' : blockRate > 10 ? 'warning' : 'success'}">${blockRate}%</div>
            <div class="metric-label">Block Rate</div>
          </div>
          <div class="profile-metric">
            <div class="metric-value accent" style="font-size:0.9rem">${esc(topIntents)}</div>
            <div class="metric-label">Top Intents</div>
          </div>
        </div>
        ${anomalies.length > 0 ? `
          <div class="profile-anomalies">
            ${anomalies.map(a => `<div class="anomaly-tag">⚠️ ${esc(a)}</div>`).join('')}
          </div>
        ` : ''}
      </div>
    `;
  }).join('');
}

// ──────────────────────────────────────────────
// Employees View
// ──────────────────────────────────────────────

const DEPT_COLORS = {
  Engineering: '#6366f1',
  HR:          '#ec4899',
  Finance:     '#f59e0b',
  Legal:       '#06b6d4',
  IT:          '#22c55e',
};

async function loadEmployees() {
  const data = await apiFetch('/api/dashboard/employees');
  const container = document.getElementById('employees-list');
  if (!container || !data) return;

  container.innerHTML = data.map(emp => {
    const initials = emp.name.split(' ').map(n => n[0]).join('');
    const color = DEPT_COLORS[emp.department] || '#6366f1';
    const consent = emp.consent_acknowledged
      ? `<span class="badge badge-allow" style="font-size:0.65rem">Consent ✓</span>`
      : `<span class="badge badge-block" style="font-size:0.65rem">No Consent</span>`;
    return `
      <div class="employee-card">
        <div class="employee-avatar" style="background:${color}">${initials}</div>
        <div class="employee-info">
          <div class="name">${esc(emp.name)}</div>
          <div class="meta">${esc(emp.role)} · ${esc(emp.department)}</div>
        </div>
        <div style="margin-right:12px">${consent}</div>
        <div class="employee-key">${esc(emp.api_key)}</div>
      </div>
    `;
  }).join('');
}

// ──────────────────────────────────────────────
// Helpers
// ──────────────────────────────────────────────

function setText(id, val) {
  const el = document.getElementById(id);
  if (el) el.textContent = val;
}

function esc(str) {
  if (!str) return '';
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

function formatTime(iso) {
  try {
    const d = new Date(iso);
    return d.toLocaleString('en-US', {
      month: 'short', day: 'numeric',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
    });
  } catch { return iso; }
}

function decisionBadge(decision) {
  const map = {
    'ALLOW':                   ['badge-allow',    'ALLOW'],
    'ALLOW_WITH_SANITIZATION': ['badge-sanitize', 'SANITIZED'],
    'ALLOW_WITH_WARNING':      ['badge-warning',  'WARNING'],
    'BLOCK':                   ['badge-block',    'BLOCKED'],
  };
  const [cls, label] = map[decision] || ['badge-intent', decision];
  return `<span class="badge ${cls}">${label}</span>`;
}

function riskBadge(score, level) {
  score = score || 0;
  level = level || 'LOW';
  const cls = level === 'CRITICAL' ? 'danger' : level === 'HIGH' ? 'danger' : level === 'MEDIUM' ? 'warning' : 'success';
  return `<span class="risk-score ${cls}">${score.toFixed(0)}</span>`;
}

// Auto-refresh every 5s when on overview
function startAutoRefresh() {
  if (autoRefreshId) clearInterval(autoRefreshId);
  autoRefreshId = setInterval(() => {
    if (currentView === 'overview') loadViewData('overview');
  }, 5000);
}

// Manual refresh
function refreshData() {
  loadViewData(currentView);
}
