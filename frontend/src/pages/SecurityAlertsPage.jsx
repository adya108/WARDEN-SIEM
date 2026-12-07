import React, { useEffect, useState } from 'react';
import { Search, ShieldPlus, CheckCircle, RefreshCw, GitMerge } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge';
import { SourceTag } from '../components/DataModeBadge';

export function SecurityAlertsPage({ onDataUpdated, onNavigate }) {
  const { user } = useAuth();
  const canModify = user?.role === 'admin' || user?.role === 'soc_analyst';

  const [alerts, setAlerts] = useState([]);
  const [correlations, setCorrelations] = useState([]);
  const [viewMode, setViewMode] = useState('alerts');
  const [selected, setSelected] = useState(null);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState('');

  const fetchAlerts = async () => {
    setLoading(true);
    try {
      const [res, corr] = await Promise.all([
        api.listAlerts({ severity, status, search }),
        api.getAlertCorrelations(),
      ]);
      setAlerts(res);
      setCorrelations(corr);
      if (selected) {
        const refreshed = res.find((a) => a.id === selected.id);
        setSelected(refreshed || res[0] || null);
      } else if (res.length > 0) {
        setSelected(res[0]);
      }
    } catch (err) {
      setMessage(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
  }, [severity, status]);

  const handleStatusChange = async (alertId, newStatus) => {
    try {
      await api.updateAlertStatus(alertId, newStatus);
      setMessage(`Alert status updated to '${newStatus}'.`);
      await fetchAlerts();
      if (onDataUpdated) onDataUpdated();
    } catch (err) {
      setMessage(err.message);
    }
  };

  const handleEscalate = async (alertId) => {
    try {
      const inc = await api.escalateAlert(alertId);
      setMessage(`Escalated to Incident ${inc.incident_uid}.`);
      await fetchAlerts();
      if (onDataUpdated) onDataUpdated();
    } catch (err) {
      setMessage(err.message);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">Security Alert Management &amp; Correlation</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Triage triggered detections with confidence scores, inspect correlated attack chains, and escalate incidents
          </p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={() => setViewMode(viewMode === 'alerts' ? 'correlations' : 'alerts')}
            className="cyber-btn-secondary text-xs"
          >
            <GitMerge className="w-3.5 h-3.5 text-cyan-400" />
            {viewMode === 'alerts'
              ? `Correlated Chains (${correlations.length})`
              : 'All Alerts Table'}
          </button>
          <button onClick={fetchAlerts} className="cyber-btn-secondary text-xs">
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh Alerts
          </button>
        </div>
      </div>

      {message && (
        <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/40 text-cyan-200 text-xs flex justify-between">
          <span>{message}</span>
          <button onClick={() => setMessage('')} className="text-cyan-400 hover:underline">
            Dismiss
          </button>
        </div>
      )}

      {/* Filter Bar */}
      <div className="cyber-panel p-4 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && fetchAlerts()}
            placeholder="Search alert title, UID, host, user, IP..."
            className="cyber-input w-full pl-9"
          />
        </div>
        <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="cyber-input">
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select value={status} onChange={(e) => setStatus(e.target.value)} className="cyber-input">
          <option value="">All Statuses</option>
          <option value="new">New</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="investigating">Investigating</option>
          <option value="resolved">Resolved</option>
          <option value="false_positive">False Positive</option>
        </select>
        <button onClick={fetchAlerts} className="cyber-btn-primary">
          Search
        </button>
      </div>

      {viewMode === 'correlations' ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {correlations.map((grp) => (
            <div key={grp.correlation_group_id} className="cyber-panel p-5 space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-bold text-cyan-400">{grp.correlation_group_id}</span>
                <span className="px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/40 text-cyan-300 text-[11px] font-mono">
                  Avg Confidence: {grp.avg_confidence}%
                </span>
              </div>
              <div className="text-xs text-slate-300 space-y-1">
                <div>
                  <span className="text-slate-400">Hosts:</span>{' '}
                  <span className="font-mono text-white">{grp.hosts.join(', ') || '-'}</span>
                </div>
                <div>
                  <span className="text-slate-400">IPs:</span>{' '}
                  <span className="font-mono text-amber-300">{grp.source_ips.join(', ') || '-'}</span>
                </div>
                <div>
                  <span className="text-slate-400">Users:</span>{' '}
                  <span className="font-mono text-white">{grp.usernames.join(', ') || '-'}</span>
                </div>
              </div>
              <div className="space-y-1.5 pt-2 border-t border-[#1a2744]">
                {grp.alerts.map((ca) => (
                  <div key={ca.id} className="flex items-center justify-between p-2 rounded bg-[#0c1427] text-xs">
                    <span className="text-slate-200 truncate pr-2">{ca.title}</span>
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="font-mono text-[10px] text-cyan-300">{ca.confidence_score}%</span>
                      <SeverityBadge severity={ca.severity} />
                    </div>
                  </div>
                ))}
              </div>
              <div className="text-[11px] font-mono text-slate-400">
                Linked Events: {grp.evidence_event_ids.length}
              </div>
            </div>
          ))}
          {correlations.length === 0 && (
            <div className="lg:col-span-2 cyber-panel p-8 text-center text-xs text-slate-400">
              No multi-alert correlation chains detected yet.
            </div>
          )}
        </div>
      ) : (
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        {/* Alert List */}
        <div className="xl:col-span-2 cyber-panel overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#080e1d] border-b border-[#1a2744] text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Alert ID &amp; Title</th>
                  <th className="px-4 py-3 font-medium">Severity</th>
                  <th className="px-4 py-3 font-medium">Confidence</th>
                  <th className="px-4 py-3 font-medium">Host / IP</th>
                  <th className="px-4 py-3 font-medium">User</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#15203b]">
                {alerts.map((a) => (
                  <tr
                    key={a.id}
                    onClick={() => setSelected(a)}
                    className={`cursor-pointer transition ${
                      selected?.id === a.id ? 'bg-cyan-500/10' : 'hover:bg-[#101a32]/70'
                    }`}
                  >
                    <td className="px-4 py-3">
                      <div className="font-medium text-slate-100">{a.title}</div>
                      <div className="text-[11px] font-mono text-slate-400 flex items-center gap-2 mt-0.5">
                        <span>{a.alert_uid}</span>
                        <SourceTag dataSource={a.data_source} />
                        {a.correlation_group_id && (
                          <span className="px-1.5 py-0.2 rounded bg-blue-500/15 text-blue-300 border border-blue-500/30 text-[10px]">
                            {a.correlation_group_id}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={a.severity} />
                    </td>
                    <td className="px-4 py-3 font-mono text-cyan-300 font-semibold">
                      {a.confidence_score ?? 75}%
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      <div>{a.hostname || '-'}</div>
                      <div className="text-[11px] text-slate-400">{a.source_ip || '-'}</div>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-200">{a.username || '-'}</td>
                    <td className="px-4 py-3">
                      <StatusBadge status={a.status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Selected Alert Detail & Investigation Playbook */}
        <div className="cyber-panel p-5 space-y-4">
          {!selected ? (
            <p className="text-xs text-slate-400 text-center py-8">Select an alert to inspect investigation steps.</p>
          ) : (
            <>
              <div className="flex items-start justify-between gap-2 pb-3 border-b border-[#1a2744]">
                <div>
                  <span className="text-xs font-mono text-cyan-400">{selected.alert_uid}</span>
                  <h2 className="text-sm font-bold text-white mt-0.5">{selected.title}</h2>
                </div>
                <SeverityBadge severity={selected.severity} />
              </div>

              <div className="grid grid-cols-2 gap-2 text-xs">
                <div className="p-2 rounded bg-[#0c1427] border border-[#1a2744]">
                  <span className="text-slate-400">Host:</span>{' '}
                  <span className="font-mono text-white">{selected.hostname || '-'}</span>
                </div>
                <div className="p-2 rounded bg-[#0c1427] border border-[#1a2744]">
                  <span className="text-slate-400">User:</span>{' '}
                  <span className="font-mono text-white">{selected.username || '-'}</span>
                </div>
                <div className="p-2 rounded bg-[#0c1427] border border-[#1a2744]">
                  <span className="text-slate-400">Source IP:</span>{' '}
                  <span className="font-mono text-cyan-300">{selected.source_ip || '-'}</span>
                </div>
                <div className="p-2 rounded bg-[#0c1427] border border-[#1a2744]">
                  <span className="text-slate-400">Detected:</span>{' '}
                  <span className="font-mono text-slate-200">
                    {new Date(selected.detected_at).toISOString().slice(11, 19)} UTC
                  </span>
                </div>
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1">Description</h3>
                <p className="text-xs text-slate-200 leading-relaxed">{selected.description}</p>
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400 mb-1.5">
                  Recommended Investigation Steps
                </h3>
                <ul className="space-y-1.5 text-xs text-slate-300 list-disc pl-4">
                  {(selected.recommended_steps || []).map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ul>
              </div>

              {selected.evidence_event_ids?.length > 0 && (
                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1">
                    Correlated Event IDs
                  </h3>
                  <div className="flex flex-wrap gap-1.5">
                    {selected.evidence_event_ids.slice(0, 8).map((uid) => (
                      <span
                        key={uid}
                        className="px-2 py-0.5 rounded bg-[#050811] border border-[#1a2744] font-mono text-[10px] text-cyan-300"
                      >
                        {uid}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {canModify && (
                <div className="pt-3 border-t border-[#1a2744] space-y-2.5">
                  <div className="flex items-center gap-2">
                    <select
                      value={selected.status}
                      onChange={(e) => handleStatusChange(selected.id, e.target.value)}
                      className="cyber-input flex-1 text-xs"
                    >
                      <option value="new">New</option>
                      <option value="acknowledged">Acknowledged</option>
                      <option value="investigating">Investigating</option>
                      <option value="resolved">Resolved</option>
                      <option value="false_positive">False Positive</option>
                    </select>
                    <button
                      onClick={() => handleStatusChange(selected.id, 'acknowledged')}
                      className="cyber-btn-secondary text-xs"
                    >
                      <CheckCircle className="w-3.5 h-3.5 text-emerald-400" />
                      Ack
                    </button>
                  </div>

                  {!selected.incident_id ? (
                    <button
                      onClick={() => handleEscalate(selected.id)}
                      className="cyber-btn-primary w-full text-xs"
                    >
                      <ShieldPlus className="w-4 h-4" />
                      Create Incident from Alert
                    </button>
                  ) : (
                    <button
                      onClick={() => onNavigate('incidents')}
                      className="cyber-btn-secondary w-full text-xs text-cyan-300"
                    >
                      View Linked Incident →
                    </button>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      </div>
      )}
    </div>
  );
}
