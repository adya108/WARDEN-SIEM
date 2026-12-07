const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api';

const TOKEN_STORAGE_KEY = 'warden_jwt_token';
const REFRESH_STORAGE_KEY = 'warden_refresh_token';

export function getStoredToken() {
  return sessionStorage.getItem(TOKEN_STORAGE_KEY);
}

export function getStoredRefreshToken() {
  return sessionStorage.getItem(REFRESH_STORAGE_KEY);
}

export function setStoredToken(token, refreshToken) {
  if (token) {
    sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  }
  if (refreshToken !== undefined) {
    if (refreshToken) {
      sessionStorage.setItem(REFRESH_STORAGE_KEY, refreshToken);
    } else {
      sessionStorage.removeItem(REFRESH_STORAGE_KEY);
    }
  }
}

async function tryRefreshAccessToken() {
  const refresh = getStoredRefreshToken();
  if (!refresh) return false;
  try {
    const resp = await fetch(`${API_BASE}/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: refresh }),
    });
    if (!resp.ok) {
      setStoredToken(null, null);
      return false;
    }
    const data = await resp.json();
    setStoredToken(data.access_token, data.refresh_token);
    return true;
  } catch {
    return false;
  }
}

async function request(path, options = {}, _retried = false) {
  const token = getStoredToken();
  const headers = {
    ...(options.body ? { 'Content-Type': 'application/json' } : {}),
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(options.headers || {}),
  };

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (response.status === 401 && !_retried && !path.startsWith('/auth/login') && !path.startsWith('/auth/refresh')) {
    const refreshed = await tryRefreshAccessToken();
    if (refreshed) {
      return request(path, options, true);
    }
  }

  if (response.status === 204) {
    return null;
  }

  const contentType = response.headers.get('content-type') || '';
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    if (contentType.includes('application/json')) {
      const errData = await response.json().catch(() => ({}));
      message = errData.detail || message;
    }
    throw new Error(message);
  }

  if (contentType.includes('application/json')) {
    return response.json();
  }
  return response;
}

export const api = {
  // Auth
  login: (username, password) =>
    request('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  getMe: () => request('/auth/me'),
  listUsers: () => request('/auth/users'),
  createUser: (payload) =>
    request('/auth/users', { method: 'POST', body: JSON.stringify(payload) }),

  // Dashboard
  getDashboardSummary: () => request('/dashboard/summary'),

  // Security Events
  listEvents: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') qs.append(k, v);
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request(`/events${suffix}`);
  },
  ingestEvent: (payload) =>
    request('/events', { method: 'POST', body: JSON.stringify(payload) }),
  simulateAttack: (payload) =>
    request('/events/simulate', { method: 'POST', body: JSON.stringify(payload) }),

  // Detection Rules
  listRules: () => request('/rules'),
  updateRule: (ruleKey, payload) =>
    request(`/rules/${ruleKey}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  evaluateRulesNow: () => request('/rules/evaluate', { method: 'POST' }),

  // Alerts
  listAlerts: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') qs.append(k, v);
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request(`/alerts${suffix}`);
  },
  updateAlertStatus: (alertId, status, false_positive_reason = null) =>
    request(`/alerts/${alertId}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status, ...(false_positive_reason ? { false_positive_reason } : {}) }),
    }),
  escalateAlert: (alertId) =>
    request(`/alerts/${alertId}/escalate`, { method: 'POST' }),
  getAlertCorrelations: () => request('/alerts/correlations'),

  // Incidents
  listIncidents: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') qs.append(k, v);
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request(`/incidents${suffix}`);
  },
  createIncident: (payload) =>
    request('/incidents', { method: 'POST', body: JSON.stringify(payload) }),
  updateIncident: (id, payload) =>
    request(`/incidents/${id}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  addIncidentNote: (id, content) =>
    request(`/incidents/${id}/notes`, {
      method: 'POST',
      body: JSON.stringify({ content }),
    }),
  acknowledgeIncident: (id) =>
    request(`/incidents/${id}/acknowledge`, { method: 'POST' }),
  getIncidentEvidence: (id) => request(`/incidents/${id}/evidence`),

  // Threat Intelligence
  listIOCs: () => request('/threat-intel/iocs'),
  addIOC: (payload) =>
    request('/threat-intel/iocs', { method: 'POST', body: JSON.stringify(payload) }),
  deleteIOC: (id) => request(`/threat-intel/iocs/${id}`, { method: 'DELETE' }),
  lookupReputation: (indicator, ioc_type) =>
    request('/threat-intel/lookup', {
      method: 'POST',
      body: JSON.stringify({ indicator, ioc_type }),
    }),

  // Splunk
  getSplunkStatus: () => request('/splunk/status'),
  getSplQueries: () => request('/splunk/queries'),
  runSplunkSearch: (payload) =>
    request('/splunk/search', { method: 'POST', body: JSON.stringify(payload) }),
  syncSplunkEvents: () => request('/splunk/sync', { method: 'POST' }),
  testSplunkHec: () => request('/splunk/hec-test', { method: 'POST' }),

  // Reports
  getReportSummary: () => request('/reports/summary'),
  downloadReport: async (format) => {
    const token = getStoredToken();
    const resp = await fetch(`${API_BASE}/reports/export/${format}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!resp.ok) throw new Error(`Failed to export ${format.toUpperCase()} report`);
    const blob = await resp.blob();
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `warden_soc_report.${format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
  },

  // Settings & Audit
  getSettings: () => request('/settings'),
  updateSetting: (key, value) =>
    request(`/settings/${key}`, { method: 'PUT', body: JSON.stringify({ value }) }),
  getAuditLogs: () => request('/settings/audit-logs'),
  getHealthMonitor: () => request('/settings/health-monitor'),
  listBackups: () => request('/settings/backups'),
  createBackup: () => request('/settings/backup', { method: 'POST' }),

  // MITRE ATT&CK
  getMitreMatrix: () => request('/mitre/matrix'),

  // Threat Hunting
  listHuntingQueries: () => request('/hunting/queries'),
  saveHuntingQuery: (payload) =>
    request('/hunting/queries', { method: 'POST', body: JSON.stringify(payload) }),
  deleteHuntingQuery: (id) => request(`/hunting/queries/${id}`, { method: 'DELETE' }),
  getHuntingHistory: () => request('/hunting/history'),
  executeThreatHunt: (payload) =>
    request('/hunting/execute', { method: 'POST', body: JSON.stringify(payload) }),

  // Endpoint Assets
  listEndpoints: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') qs.append(k, v);
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request(`/endpoints${suffix}`);
  },
  registerEndpoint: (payload) =>
    request('/endpoints', { method: 'POST', body: JSON.stringify(payload) }),
  updateEndpoint: (id, payload) =>
    request(`/endpoints/${id}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  getEndpointDetails: (hostname) => request(`/endpoints/${encodeURIComponent(hostname)}/details`),

  // SOC Performance Analytics
  getSocPerformance: () => request('/analytics/performance'),

  // Module A: Detection Rule Lifecycle
  listDetectionRules: () => request('/detection-rules'),
  getDetectionRule: (id) => request(`/detection-rules/${id}`),
  createDetectionRule: (payload) =>
    request('/detection-rules', { method: 'POST', body: JSON.stringify(payload) }),
  updateDetectionRule: (id, payload) =>
    request(`/detection-rules/${id}`, { method: 'PUT', body: JSON.stringify(payload) }),
  toggleDetectionRule: (id) =>
    request(`/detection-rules/${id}/toggle`, { method: 'PATCH' }),
  getDetectionRuleHistory: (id) => request(`/detection-rules/${id}/history`),
  getDetectionRuleVersions: (id) => request(`/detection-rules/${id}/versions`),
  submitDetectionRuleFeedback: (id, payload) =>
    request(`/detection-rules/${id}/feedback`, { method: 'POST', body: JSON.stringify(payload) }),
  testDetectionRule: (id) =>
    request(`/detection-rules/${id}/test`, { method: 'POST' }),

  // Module B: Attack Simulation Lab
  listSimulationScenarios: () => request('/simulations/scenarios'),
  runSimulationLab: (payload) =>
    request('/simulations/run', { method: 'POST', body: JSON.stringify(payload) }),
  listSimulationHistory: () => request('/simulations/history'),
  getSimulationDetail: (id) => request(`/simulations/${id}`),
  cancelSimulation: (id) => request(`/simulations/${id}/cancel`, { method: 'POST' }),

  // Module C: SOC Investigation Playbooks
  listPlaybooks: () => request('/playbooks'),
  getPlaybook: (id) => request(`/playbooks/${id}`),
  createPlaybook: (payload) =>
    request('/playbooks', { method: 'POST', body: JSON.stringify(payload) }),
  executePlaybook: (id, payload) =>
    request(`/playbooks/${id}/execute`, { method: 'POST', body: JSON.stringify(payload) }),
  listPlaybookExecutions: () => request('/playbooks/executions'),
  getPlaybookExecution: (id) => request(`/playbooks/executions/${id}`),
  updatePlaybookStep: (stepId, payload) =>
    request(`/playbooks/steps/${stepId}`, { method: 'PATCH', body: JSON.stringify(payload) }),

  // Module D & E: Realtime + Backup Validate/Restore
  getRealtimeStatus: () => request('/realtime/status'),
  validateBackup: (filename) =>
    request(`/settings/backups/${encodeURIComponent(filename)}/validate`, { method: 'POST' }),
  restoreBackup: (payload) =>
    request('/settings/restore', { method: 'POST', body: JSON.stringify(payload) }),
};
