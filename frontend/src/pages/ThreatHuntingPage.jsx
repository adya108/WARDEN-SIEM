import React, { useEffect, useState } from 'react';
import { BookmarkPlus, Clock, Play, Search, Terminal, Trash2 } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { SeverityBadge } from '../components/SeverityBadge';
import { SourceTag } from '../components/DataModeBadge';

export function ThreatHuntingPage() {
  const { user } = useAuth();
  const canModify = user?.role === 'admin' || user?.role === 'soc_analyst';

  const [savedQueries, setSavedQueries] = useState([]);
  const [history, setHistory] = useState([]);
  const [huntForm, setHuntForm] = useState({
    query_name: 'Ad-Hoc Threat Hunt',
    spl_query: 'index=windows_security (EventCode=4625 OR EventCode=4624 OR EventCode=4104)',
    ip_address: '',
    username: '',
    hostname: '',
    event_id: '',
    data_source: '',
    time_range: '24h',
  });
  const [saveModal, setSaveModal] = useState(false);
  const [saveMeta, setSaveMeta] = useState({ name: '', description: '' });
  const [result, setResult] = useState(null);
  const [running, setRunning] = useState(false);
  const [msg, setMsg] = useState('');

  const loadSidebarData = async () => {
    try {
      const [q, h] = await Promise.all([api.listHuntingQueries(), api.getHuntingHistory()]);
      setSavedQueries(q);
      setHistory(h);
    } catch (err) {
      setMsg(err.message);
    }
  };

  useEffect(() => {
    loadSidebarData();
  }, []);

  const handleExecuteHunt = async (e) => {
    if (e) e.preventDefault();
    setRunning(true);
    setMsg('');
    try {
      const payload = {
        query_name: huntForm.query_name || 'Ad-Hoc Threat Hunt',
        spl_query: huntForm.spl_query,
        ip_address: huntForm.ip_address || null,
        username: huntForm.username || null,
        hostname: huntForm.hostname || null,
        event_id: huntForm.event_id ? Number(huntForm.event_id) : null,
        data_source: huntForm.data_source || null,
        time_range: huntForm.time_range,
        max_results: 100,
      };
      const res = await api.executeThreatHunt(payload);
      setResult(res);
      await loadSidebarData();
    } catch (err) {
      setMsg(err.message);
    } finally {
      setRunning(false);
    }
  };

  const handleLoadTemplate = (item) => {
    let parsedFilters = {};
    try {
      parsedFilters = JSON.parse(item.filters_json || '{}');
    } catch {
      parsedFilters = {};
    }
    setHuntForm({
      query_name: item.name,
      spl_query: item.spl_query,
      ip_address: parsedFilters.ip_address || '',
      username: parsedFilters.username || '',
      hostname: parsedFilters.hostname || '',
      event_id: parsedFilters.event_id ? String(parsedFilters.event_id) : '',
      data_source: parsedFilters.data_source || '',
      time_range: parsedFilters.time_range || '24h',
    });
  };

  const handleSaveQuery = async (e) => {
    e.preventDefault();
    try {
      await api.saveHuntingQuery({
        name: saveMeta.name,
        description: saveMeta.description,
        spl_query: huntForm.spl_query,
        filters_json: JSON.stringify({
          ip_address: huntForm.ip_address || undefined,
          username: huntForm.username || undefined,
          hostname: huntForm.hostname || undefined,
          event_id: huntForm.event_id ? Number(huntForm.event_id) : undefined,
          time_range: huntForm.time_range,
        }),
      });
      setSaveModal(false);
      setSaveMeta({ name: '', description: '' });
      setMsg('Hunting query saved.');
      await loadSidebarData();
    } catch (err) {
      setMsg(err.message);
    }
  };

  const handleDeleteSaved = async (id) => {
    try {
      await api.deleteHuntingQuery(id);
      await loadSidebarData();
    } catch (err) {
      setMsg(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">Proactive Threat Hunting Workspace</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Build SPL hunts, apply entity filters, reuse SOC templates, and audit query execution history
          </p>
        </div>
        {canModify && (
          <button onClick={() => setSaveModal(true)} className="cyber-btn-secondary text-xs">
            <BookmarkPlus className="w-3.5 h-3.5 text-cyan-400" />
            Save Current Query
          </button>
        )}
      </div>

      {msg && (
        <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/40 text-cyan-200 text-xs flex justify-between">
          <span>{msg}</span>
          <button onClick={() => setMsg('')} className="text-cyan-400 hover:underline">
            Dismiss
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-4 gap-5">
        {/* Saved Queries & Templates */}
        <div className="cyber-panel p-4 space-y-4 h-fit">
          <div>
            <h2 className="text-xs font-semibold uppercase tracking-wider text-cyan-300 mb-2">
              Templates &amp; Saved Hunts
            </h2>
            <div className="space-y-2 max-h-80 overflow-y-auto">
              {savedQueries.map((q) => (
                <div
                  key={q.id}
                  className="p-2.5 rounded-lg bg-[#0c1427] border border-[#1a2744] hover:border-cyan-500/40 transition"
                >
                  <div className="flex items-start justify-between gap-2">
                    <button
                      onClick={() => handleLoadTemplate(q)}
                      className="text-left text-xs font-semibold text-white hover:text-cyan-300"
                    >
                      {q.name}
                    </button>
                    {canModify && !q.is_template && (
                      <button
                        onClick={() => handleDeleteSaved(q.id)}
                        className="text-red-400 hover:text-red-300"
                        title="Delete query"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                  <p className="text-[11px] text-slate-400 mt-1 line-clamp-2">{q.description}</p>
                  <span className="inline-block mt-1.5 text-[10px] font-mono text-blue-300">
                    {q.is_template ? 'TEMPLATE' : `SAVED BY ${q.created_by}`}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="pt-3 border-t border-[#1a2744]">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-1.5">
              <Clock className="w-3.5 h-3.5 text-cyan-400" />
              Execution History
            </h2>
            <div className="space-y-1.5 max-h-56 overflow-y-auto text-[11px]">
              {history.map((h) => (
                <div key={h.id} className="p-2 rounded bg-[#080e1d] border border-[#15203b]">
                  <div className="flex justify-between text-slate-200 font-medium">
                    <span className="truncate">{h.query_name}</span>
                    <span className="font-mono text-cyan-300 ml-2">{h.result_count} hits</span>
                  </div>
                  <div className="flex justify-between text-[10px] font-mono text-slate-400 mt-0.5">
                    <span>{h.executed_by} · {h.duration_ms}ms</span>
                    <span>{new Date(h.executed_at).toISOString().slice(11, 19)}Z</span>
                  </div>
                </div>
              ))}
              {history.length === 0 && <p className="text-slate-500">No hunts executed yet.</p>}
            </div>
          </div>
        </div>

        {/* SPL Editor + Filters + Results */}
        <div className="xl:col-span-3 space-y-5">
          <form onSubmit={handleExecuteHunt} className="cyber-panel p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                <h2 className="text-sm font-semibold text-white">SPL Query &amp; Telemetry Hunt Builder</h2>
              </div>
              <button type="submit" disabled={running} className="cyber-btn-primary text-xs">
                <Play className="w-3.5 h-3.5" />
                {running ? 'Hunting...' : 'Run Threat Hunt'}
              </button>
            </div>

            <textarea
              rows={3}
              value={huntForm.spl_query}
              onChange={(e) => setHuntForm({ ...huntForm, spl_query: e.target.value })}
              className="cyber-input w-full font-mono text-xs text-cyan-200"
              placeholder='index=windows_security EventCode=4625 | stats count by IpAddress'
            />

            <div className="grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
              <input
                placeholder="Source/Dest IP"
                value={huntForm.ip_address}
                onChange={(e) => setHuntForm({ ...huntForm, ip_address: e.target.value })}
                className="cyber-input text-xs font-mono"
              />
              <input
                placeholder="Username"
                value={huntForm.username}
                onChange={(e) => setHuntForm({ ...huntForm, username: e.target.value })}
                className="cyber-input text-xs font-mono"
              />
              <input
                placeholder="Hostname"
                value={huntForm.hostname}
                onChange={(e) => setHuntForm({ ...huntForm, hostname: e.target.value })}
                className="cyber-input text-xs font-mono"
              />
              <input
                type="number"
                placeholder="Event ID"
                value={huntForm.event_id}
                onChange={(e) => setHuntForm({ ...huntForm, event_id: e.target.value })}
                className="cyber-input text-xs font-mono"
              />
              <select
                value={huntForm.data_source}
                onChange={(e) => setHuntForm({ ...huntForm, data_source: e.target.value })}
                className="cyber-input text-xs"
              >
                <option value="">All Sources</option>
                <option value="simulated">Simulated</option>
                <option value="splunk_live">Splunk Live</option>
              </select>
              <select
                value={huntForm.time_range}
                onChange={(e) => setHuntForm({ ...huntForm, time_range: e.target.value })}
                className="cyber-input text-xs"
              >
                <option value="1h">Last 1 Hour</option>
                <option value="6h">Last 6 Hours</option>
                <option value="24h">Last 24 Hours</option>
                <option value="7d">Last 7 Days</option>
                <option value="all">All Time</option>
              </select>
            </div>
          </form>

          {result && (
            <div className="cyber-panel overflow-hidden">
              <div className="p-4 border-b border-[#1a2744] flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs">
                  <Search className="w-4 h-4 text-cyan-400" />
                  <span className="font-semibold text-white">
                    Hunt Results ({result.count}) · {result.duration_ms}ms
                  </span>
                </div>
                <span
                  className={`px-2 py-0.5 rounded text-[11px] font-mono ${
                    result.splunk_connected
                      ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
                      : 'bg-amber-500/15 text-amber-300 border border-amber-500/40'
                  }`}
                >
                  {result.mode.toUpperCase()}
                </span>
              </div>
              <div className="px-4 py-2 bg-[#080e1d] text-[11px] text-slate-400 border-b border-[#1a2744]">
                {result.notice}
              </div>
              <div className="overflow-x-auto max-h-[420px]">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#080e1d] text-slate-400 border-b border-[#1a2744]">
                    <tr>
                      <th className="px-4 py-2.5">Timestamp (UTC)</th>
                      <th className="px-4 py-2.5">Event ID</th>
                      <th className="px-4 py-2.5">Source</th>
                      <th className="px-4 py-2.5">Host / User</th>
                      <th className="px-4 py-2.5">IP</th>
                      <th className="px-4 py-2.5">Severity</th>
                      <th className="px-4 py-2.5">Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#15203b]">
                    {(result.results || []).map((row, idx) => (
                      <tr key={row.event_uid || idx} className="hover:bg-[#101a32]/60">
                        <td className="px-4 py-2.5 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                          {(row.timestamp_utc || row._time || '').replace('T', ' ').slice(0, 19)}Z
                        </td>
                        <td className="px-4 py-2.5 font-mono font-bold text-cyan-300">
                          {row.event_id ?? row.EventCode}
                        </td>
                        <td className="px-4 py-2.5">
                          <SourceTag dataSource={row.data_source} />
                        </td>
                        <td className="px-4 py-2.5 font-mono">
                          <div className="text-slate-100">{row.hostname || row.host}</div>
                          <div className="text-[11px] text-slate-400">{row.username || row.TargetUserName}</div>
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-300">
                          {row.source_ip || row.IpAddress || '-'}
                        </td>
                        <td className="px-4 py-2.5">
                          <SeverityBadge severity={row.severity || 'medium'} />
                        </td>
                        <td className="px-4 py-2.5 text-slate-300 max-w-sm truncate">
                          {row.command_line || row.description}
                        </td>
                      </tr>
                    ))}
                    {result.results?.length === 0 && (
                      <tr>
                        <td colSpan={7} className="px-4 py-8 text-center text-slate-400">
                          No matching events found for this hunt filter.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Save Query Modal */}
      {saveModal && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <form onSubmit={handleSaveQuery} className="w-full max-w-md cyber-panel p-5 space-y-3">
            <h3 className="text-sm font-bold text-white">Save Threat Hunting Query</h3>
            <input
              placeholder="Query Name"
              value={saveMeta.name}
              onChange={(e) => setSaveMeta({ ...saveMeta, name: e.target.value })}
              className="cyber-input w-full"
              required
            />
            <textarea
              rows={2}
              placeholder="Description / Hunting Hypothesis"
              value={saveMeta.description}
              onChange={(e) => setSaveMeta({ ...saveMeta, description: e.target.value })}
              className="cyber-input w-full"
              required
            />
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setSaveModal(false)} className="cyber-btn-secondary">
                Cancel
              </button>
              <button type="submit" className="cyber-btn-primary">
                Save Query
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
