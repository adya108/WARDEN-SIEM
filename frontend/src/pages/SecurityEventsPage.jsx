import React, { useEffect, useState } from 'react';
import { Search, Plus, Zap, Eye, X, RefreshCw } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { SeverityBadge } from '../components/SeverityBadge';
import { SourceTag } from '../components/DataModeBadge';

const SCENARIOS = [
  { id: 'brute_force', label: '1. Brute-Force Login Attempts (Event ID 4625)' },
  { id: 'multiple_failed_auth', label: '2. Multiple Failed Auth (4625/4771/4776)' },
  { id: 'suspicious_powershell', label: '3. Suspicious PowerShell (4104 + Sysmon 1)' },
  { id: 'privilege_escalation', label: '4. Privilege Escalation (4732 + Sysmon 10)' },
  { id: 'unauthorized_account', label: '5. Unauthorized Account Creation (4720)' },
  { id: 'suspicious_login', label: '6. Suspicious User Login (4624 RDP)' },
  { id: 'fail_then_success', label: '7. Failed Logins Followed by Success (4625 -> 4624)' },
];

export function SecurityEventsPage({ onDataUpdated }) {
  const { user } = useAuth();
  const canModify = user?.role === 'admin' || user?.role === 'soc_analyst';

  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [filters, setFilters] = useState({
    search: '',
    event_id: '',
    severity: '',
    source_type: '',
    data_source: '',
  });
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [simModalOpen, setSimModalOpen] = useState(false);
  const [simForm, setSimForm] = useState({
    scenario: 'brute_force',
    hostname: 'WIN-DC-01',
    username: 'admin_ops',
    source_ip: '185.220.101.47',
  });
  const [ingestOpen, setIngestOpen] = useState(false);
  const [ingestForm, setIngestForm] = useState({
    event_id: 4688,
    source_type: 'WindowsSecurity',
    hostname: 'WIN-WKSTN-04',
    username: 'j.miller',
    source_ip: '10.10.20.44',
    process_name: 'powershell.exe',
    command_line: 'powershell.exe -EncodedCommand ZQBjAGgAbwAgAHQAZQBzAHQA',
    severity: 'high',
    status: 'warning',
    description: 'Manual test event: Suspicious encoded PowerShell process creation',
  });
  const [feedback, setFeedback] = useState('');

  const fetchEvents = async () => {
    setLoading(true);
    try {
      const res = await api.listEvents(filters);
      setEvents(res);
    } catch (err) {
      setFeedback(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchEvents();
  }, []);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    fetchEvents();
  };

  const handleRunSimulation = async (e) => {
    e.preventDefault();
    try {
      const res = await api.simulateAttack(simForm);
      setSimModalOpen(false);
      setFeedback(
        `Attack scenario '${res.scenario}' executed: ${res.events_generated} simulated events created, ${res.alerts_triggered} alert(s) generated.`
      );
      await fetchEvents();
      if (onDataUpdated) onDataUpdated();
    } catch (err) {
      setFeedback(err.message);
    }
  };

  const handleIngestSubmit = async (e) => {
    e.preventDefault();
    try {
      await api.ingestEvent({
        ...ingestForm,
        event_id: Number(ingestForm.event_id),
      });
      setIngestOpen(false);
      setFeedback('Security event ingested and evaluated by the threat detection engine.');
      await fetchEvents();
      if (onDataUpdated) onDataUpdated();
    } catch (err) {
      setFeedback(err.message);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">Security Event Log Explorer</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Search &amp; inspect Windows Security Event Logs, PowerShell ScriptBlocks, and Sysmon telemetry
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          {canModify && (
            <>
              <button onClick={() => setSimModalOpen(true)} className="cyber-btn-primary text-xs">
                <Zap className="w-3.5 h-3.5" />
                Simulate Attack Scenario
              </button>
              <button onClick={() => setIngestOpen(true)} className="cyber-btn-secondary text-xs">
                <Plus className="w-3.5 h-3.5" />
                Ingest Custom Event
              </button>
            </>
          )}
          <button onClick={fetchEvents} className="cyber-btn-secondary text-xs">
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {feedback && (
        <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/40 text-cyan-200 text-xs flex justify-between">
          <span>{feedback}</span>
          <button onClick={() => setFeedback('')} className="text-cyan-400 hover:underline">
            Dismiss
          </button>
        </div>
      )}

      {/* Search & Filter Bar */}
      <form onSubmit={handleSearchSubmit} className="cyber-panel p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3">
        <div className="lg:col-span-2 relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            type="text"
            placeholder="Search host, user, IP, command line..."
            value={filters.search}
            onChange={(e) => setFilters({ ...filters, search: e.target.value })}
            className="cyber-input w-full pl-9"
          />
        </div>
        <input
          type="number"
          placeholder="Event ID (e.g. 4625)"
          value={filters.event_id}
          onChange={(e) => setFilters({ ...filters, event_id: e.target.value })}
          className="cyber-input"
        />
        <select
          value={filters.severity}
          onChange={(e) => setFilters({ ...filters, severity: e.target.value })}
          className="cyber-input"
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select
          value={filters.source_type}
          onChange={(e) => setFilters({ ...filters, source_type: e.target.value })}
          className="cyber-input"
        >
          <option value="">All Channels</option>
          <option value="WindowsSecurity">Windows Security</option>
          <option value="Sysmon">Microsoft Sysmon</option>
          <option value="PowerShell">PowerShell</option>
        </select>
        <button type="submit" className="cyber-btn-primary">
          Apply Filters
        </button>
      </form>

      {/* Events Table */}
      <div className="cyber-panel overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#080e1d] border-b border-[#1a2744] text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Timestamp (UTC)</th>
                <th className="px-4 py-3 font-medium">Event ID</th>
                <th className="px-4 py-3 font-medium">Source</th>
                <th className="px-4 py-3 font-medium">Hostname</th>
                <th className="px-4 py-3 font-medium">Username</th>
                <th className="px-4 py-3 font-medium">Source IP</th>
                <th className="px-4 py-3 font-medium">Severity</th>
                <th className="px-4 py-3 font-medium">Description</th>
                <th className="px-4 py-3 font-medium text-right">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#15203b]">
              {events.map((ev) => (
                <tr key={ev.id} className="hover:bg-[#101a32]/70">
                  <td className="px-4 py-3 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                    {new Date(ev.timestamp).toISOString().replace('T', ' ').slice(0, 19)}
                  </td>
                  <td className="px-4 py-3 font-mono font-bold text-cyan-300">{ev.event_id}</td>
                  <td className="px-4 py-3">
                    <div className="text-slate-200">{ev.source_type}</div>
                    <SourceTag dataSource={ev.data_source} />
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-200">{ev.hostname}</td>
                  <td className="px-4 py-3 font-mono text-slate-200">{ev.username}</td>
                  <td className="px-4 py-3 font-mono text-slate-300">{ev.source_ip || '-'}</td>
                  <td className="px-4 py-3">
                    <SeverityBadge severity={ev.severity} />
                  </td>
                  <td className="px-4 py-3 text-slate-300 max-w-xs truncate">{ev.description}</td>
                  <td className="px-4 py-3 text-right">
                    <button
                      onClick={() => setSelectedEvent(ev)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#111b33] hover:bg-[#19284b] text-cyan-300 border border-[#24365f]"
                    >
                      <Eye className="w-3.5 h-3.5" />
                      Raw
                    </button>
                  </td>
                </tr>
              ))}
              {events.length === 0 && (
                <tr>
                  <td colSpan={9} className="px-4 py-8 text-center text-slate-400">
                    No matching security events found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Event Detail Modal */}
      {selectedEvent && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <div className="w-full max-w-2xl cyber-panel p-5 max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between pb-3 mb-4 border-b border-[#1a2744]">
              <div>
                <h3 className="text-sm font-bold text-white">
                  Event {selectedEvent.event_uid} (ID {selectedEvent.event_id})
                </h3>
                <p className="text-xs text-slate-400">{selectedEvent.channel}</p>
              </div>
              <button onClick={() => setSelectedEvent(null)} className="text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs mb-4">
              <div className="p-2.5 rounded bg-[#0c1427] border border-[#1a2744]">
                <span className="text-slate-400">Hostname:</span>{' '}
                <span className="font-mono text-white">{selectedEvent.hostname}</span>
              </div>
              <div className="p-2.5 rounded bg-[#0c1427] border border-[#1a2744]">
                <span className="text-slate-400">Username:</span>{' '}
                <span className="font-mono text-white">{selectedEvent.username}</span>
              </div>
              <div className="p-2.5 rounded bg-[#0c1427] border border-[#1a2744]">
                <span className="text-slate-400">Process:</span>{' '}
                <span className="font-mono text-cyan-300">{selectedEvent.process_name || 'N/A'}</span>
              </div>
              <div className="p-2.5 rounded bg-[#0c1427] border border-[#1a2744]">
                <span className="text-slate-400">Parent:</span>{' '}
                <span className="font-mono text-slate-200">{selectedEvent.parent_process || 'N/A'}</span>
              </div>
            </div>
            {selectedEvent.command_line && (
              <div className="mb-4">
                <p className="text-xs font-semibold text-slate-300 mb-1">Command Line / ScriptBlock</p>
                <pre className="p-3 rounded-lg bg-[#050811] border border-[#1a2744] text-xs font-mono text-amber-300 whitespace-pre-wrap break-all">
                  {selectedEvent.command_line}
                </pre>
              </div>
            )}
            <div>
              <p className="text-xs font-semibold text-slate-300 mb-1">Raw Telemetry JSON</p>
              <pre className="p-3 rounded-lg bg-[#050811] border border-[#1a2744] text-xs font-mono text-cyan-200 overflow-x-auto">
                {JSON.stringify(JSON.parse(selectedEvent.raw_log || '{}'), null, 2)}
              </pre>
            </div>
          </div>
        </div>
      )}

      {/* Simulate Attack Modal */}
      {simModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <form onSubmit={handleRunSimulation} className="w-full max-w-md cyber-panel p-5 space-y-4">
            <div className="flex items-center justify-between pb-2 border-b border-[#1a2744]">
              <h3 className="text-sm font-bold text-white">Simulate Authorized Attack Scenario</h3>
              <button type="button" onClick={() => setSimModalOpen(false)} className="text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div>
              <label className="block text-xs text-slate-300 mb-1">Detection Test Scenario</label>
              <select
                value={simForm.scenario}
                onChange={(e) => setSimForm({ ...simForm, scenario: e.target.value })}
                className="cyber-input w-full"
              >
                {SCENARIOS.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.label}
                  </option>
                ))}
              </select>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-slate-300 mb-1">Target Hostname</label>
                <input
                  value={simForm.hostname}
                  onChange={(e) => setSimForm({ ...simForm, hostname: e.target.value })}
                  className="cyber-input w-full"
                  required
                />
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">Target Username</label>
                <input
                  value={simForm.username}
                  onChange={(e) => setSimForm({ ...simForm, username: e.target.value })}
                  className="cyber-input w-full"
                  required
                />
              </div>
            </div>
            <div>
              <label className="block text-xs text-slate-300 mb-1">Attacker Source IP</label>
              <input
                value={simForm.source_ip}
                onChange={(e) => setSimForm({ ...simForm, source_ip: e.target.value })}
                className="cyber-input w-full"
                required
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setSimModalOpen(false)} className="cyber-btn-secondary">
                Cancel
              </button>
              <button type="submit" className="cyber-btn-primary">
                Run Simulation &amp; Detect
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Custom Ingest Event Modal */}
      {ingestOpen && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <form onSubmit={handleIngestSubmit} className="w-full max-w-lg cyber-panel p-5 space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-[#1a2744]">
              <h3 className="text-sm font-bold text-white">Ingest Security Event</h3>
              <button type="button" onClick={() => setIngestOpen(false)} className="text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="block text-xs text-slate-300 mb-1">Event ID</label>
                <input
                  type="number"
                  value={ingestForm.event_id}
                  onChange={(e) => setIngestForm({ ...ingestForm, event_id: e.target.value })}
                  className="cyber-input w-full"
                  required
                />
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">Channel</label>
                <select
                  value={ingestForm.source_type}
                  onChange={(e) => setIngestForm({ ...ingestForm, source_type: e.target.value })}
                  className="cyber-input w-full"
                >
                  <option value="WindowsSecurity">WindowsSecurity</option>
                  <option value="Sysmon">Sysmon</option>
                  <option value="PowerShell">PowerShell</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">Severity</label>
                <select
                  value={ingestForm.severity}
                  onChange={(e) => setIngestForm({ ...ingestForm, severity: e.target.value })}
                  className="cyber-input w-full"
                >
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="critical">Critical</option>
                </select>
              </div>
            </div>
            <div className="grid grid-cols-3 gap-3">
              <input
                placeholder="Hostname"
                value={ingestForm.hostname}
                onChange={(e) => setIngestForm({ ...ingestForm, hostname: e.target.value })}
                className="cyber-input"
                required
              />
              <input
                placeholder="Username"
                value={ingestForm.username}
                onChange={(e) => setIngestForm({ ...ingestForm, username: e.target.value })}
                className="cyber-input"
                required
              />
              <input
                placeholder="Source IP"
                value={ingestForm.source_ip}
                onChange={(e) => setIngestForm({ ...ingestForm, source_ip: e.target.value })}
                className="cyber-input"
              />
            </div>
            <input
              placeholder="Command Line (optional)"
              value={ingestForm.command_line}
              onChange={(e) => setIngestForm({ ...ingestForm, command_line: e.target.value })}
              className="cyber-input w-full"
            />
            <textarea
              rows={2}
              placeholder="Event Description"
              value={ingestForm.description}
              onChange={(e) => setIngestForm({ ...ingestForm, description: e.target.value })}
              className="cyber-input w-full"
              required
            />
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setIngestOpen(false)} className="cyber-btn-secondary">
                Cancel
              </button>
              <button type="submit" className="cyber-btn-primary">
                Ingest &amp; Analyze
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
