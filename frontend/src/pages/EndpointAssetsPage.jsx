import React, { useEffect, useState } from 'react';
import { Cpu, Plus, RefreshCw, ShieldAlert, X } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useRealtime } from '../context/RealtimeContext';
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge';
import { SourceTag } from '../components/DataModeBadge';

export function EndpointAssetsPage() {
  const { user } = useAuth();
  const realtime = useRealtime();
  const canModify = user?.role === 'admin' || user?.role === 'soc_analyst';

  const [endpoints, setEndpoints] = useState([]);
  const [selectedDetails, setSelectedDetails] = useState(null);
  const [filterSource, setFilterSource] = useState('');
  const [search, setSearch] = useState('');
  const [addOpen, setAddOpen] = useState(false);
  const [form, setForm] = useState({
    hostname: '',
    ip_address: '',
    operating_system: 'Windows 11 Pro',
    monitoring_health: 'healthy',
    data_source: 'simulated',
    notes: '',
  });
  const [msg, setMsg] = useState('');

  const loadEndpoints = async () => {
    try {
      const res = await api.listEndpoints({ data_source: filterSource, search });
      setEndpoints(res);
      if (res.length > 0 && !selectedDetails) {
        const det = await api.getEndpointDetails(res[0].hostname);
        setSelectedDetails(det);
      }
    } catch (err) {
      setMsg(err.message);
    }
  };

  useEffect(() => {
    loadEndpoints();
  }, [filterSource, realtime?.streamTick]);

  const handleSelectHost = async (hostname) => {
    try {
      const det = await api.getEndpointDetails(hostname);
      setSelectedDetails(det);
    } catch (err) {
      setMsg(err.message);
    }
  };

  const handleRegister = async (e) => {
    e.preventDefault();
    try {
      await api.registerEndpoint(form);
      setAddOpen(false);
      setForm({
        hostname: '',
        ip_address: '',
        operating_system: 'Windows 11 Pro',
        monitoring_health: 'healthy',
        data_source: 'simulated',
        notes: '',
      });
      setMsg('Endpoint registered in inventory.');
      await loadEndpoints();
    } catch (err) {
      setMsg(err.message);
    }
  };

  const handleUpdateHealth = async (id, monitoring_health) => {
    try {
      await api.updateEndpoint(id, { monitoring_health });
      await loadEndpoints();
      if (selectedDetails?.asset?.id === id) {
        await handleSelectHost(selectedDetails.asset.hostname);
      }
    } catch (err) {
      setMsg(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">Endpoint Asset Inventory</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Track monitored Windows endpoints, telemetry health, Sysmon/UF status, and associated alerts &amp; incidents
          </p>
        </div>
        <div className="flex gap-2">
          {canModify && (
            <button onClick={() => setAddOpen(true)} className="cyber-btn-primary text-xs">
              <Plus className="w-3.5 h-3.5" />
              Register Endpoint
            </button>
          )}
          <button onClick={loadEndpoints} className="cyber-btn-secondary text-xs">
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {msg && (
        <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/40 text-cyan-200 text-xs flex justify-between">
          <span>{msg}</span>
          <button onClick={() => setMsg('')} className="text-cyan-400 hover:underline">
            Dismiss
          </button>
        </div>
      )}

      <div className="cyber-panel p-4 flex flex-wrap gap-3 items-center">
        <input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && loadEndpoints()}
          placeholder="Search hostname, IP, OS..."
          className="cyber-input flex-1 min-w-[200px]"
        />
        <select
          value={filterSource}
          onChange={(e) => setFilterSource(e.target.value)}
          className="cyber-input"
        >
          <option value="">All Data Sources</option>
          <option value="simulated">Simulated Telemetry</option>
          <option value="splunk_live">Splunk Live Endpoints</option>
        </select>
        <button onClick={loadEndpoints} className="cyber-btn-primary text-xs">
          Filter
        </button>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        {/* Inventory Table */}
        <div className="xl:col-span-2 cyber-panel overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#080e1d] border-b border-[#1a2744] text-slate-400">
                <tr>
                  <th className="px-4 py-3">Endpoint</th>
                  <th className="px-4 py-3">OS / Agent</th>
                  <th className="px-4 py-3">Health</th>
                  <th className="px-4 py-3">Telemetry</th>
                  <th className="px-4 py-3">Last Seen (UTC)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#15203b]">
                {endpoints.map((ep) => (
                  <tr
                    key={ep.id}
                    onClick={() => handleSelectHost(ep.hostname)}
                    className={`cursor-pointer transition ${
                      selectedDetails?.asset?.id === ep.id ? 'bg-cyan-500/10' : 'hover:bg-[#101a32]/70'
                    }`}
                  >
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <Cpu className="w-3.5 h-3.5 text-cyan-400" />
                        <span className="font-mono font-bold text-white">{ep.hostname}</span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 mt-0.5 flex items-center gap-2">
                        <span>{ep.ip_address || 'IP pending'}</span>
                        <SourceTag dataSource={ep.data_source} />
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="text-slate-200">{ep.operating_system}</div>
                      <div className="text-[10px] font-mono text-slate-400">{ep.agent_version}</div>
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold uppercase border ${
                          ep.monitoring_health === 'critical'
                            ? 'bg-red-500/15 text-red-400 border-red-500/40'
                            : ep.monitoring_health === 'degraded'
                            ? 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                            : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                        }`}
                      >
                        {ep.monitoring_health}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px]">
                      <div className="text-slate-200">{ep.event_count} events</div>
                      <div className="text-amber-300">
                        {ep.open_alerts_count} alerts · {ep.active_incidents_count} inc
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                      {new Date(ep.last_seen).toISOString().replace('T', ' ').slice(0, 19)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Selected Endpoint Details */}
        <div className="cyber-panel p-5 space-y-4">
          {!selectedDetails ? (
            <p className="text-xs text-slate-400 text-center py-8">Select an endpoint to view asset telemetry.</p>
          ) : (
            <>
              <div className="pb-3 border-b border-[#1a2744] flex items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <h2 className="text-base font-bold font-mono text-white">{selectedDetails.asset.hostname}</h2>
                    <SourceTag dataSource={selectedDetails.asset.data_source} />
                  </div>
                  <p className="text-xs text-slate-400 mt-0.5">{selectedDetails.asset.operating_system}</p>
                </div>
                {canModify && (
                  <select
                    value={selectedDetails.asset.monitoring_health}
                    onChange={(e) => handleUpdateHealth(selectedDetails.asset.id, e.target.value)}
                    className="cyber-input py-1 text-xs"
                  >
                    <option value="healthy">Healthy</option>
                    <option value="degraded">Degraded</option>
                    <option value="critical">Critical</option>
                    <option value="offline">Offline</option>
                  </select>
                )}
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase text-cyan-400 mb-2 flex items-center gap-1.5">
                  <ShieldAlert className="w-3.5 h-3.5" />
                  Associated Alerts ({selectedDetails.alerts?.length || 0})
                </h3>
                <div className="space-y-2 max-h-44 overflow-y-auto">
                  {(selectedDetails.alerts || []).map((a) => (
                    <div key={a.id} className="p-2.5 rounded-lg bg-[#0c1427] border border-[#1a2744] text-xs">
                      <div className="flex justify-between items-center mb-1">
                        <span className="font-mono text-cyan-300">{a.alert_uid}</span>
                        <SeverityBadge severity={a.severity} />
                      </div>
                      <p className="text-slate-200">{a.title}</p>
                    </div>
                  ))}
                  {selectedDetails.alerts?.length === 0 && (
                    <p className="text-xs text-slate-500">No alerts associated with this endpoint.</p>
                  )}
                </div>
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase text-blue-300 mb-2">
                  Linked Incidents ({selectedDetails.incidents?.length || 0})
                </h3>
                <div className="space-y-2">
                  {(selectedDetails.incidents || []).map((inc) => (
                    <div key={inc.id} className="p-2.5 rounded-lg bg-[#080e1d] border border-[#1a2744] text-xs">
                      <div className="flex justify-between items-center">
                        <span className="font-mono text-cyan-300">{inc.incident_uid}</span>
                        <StatusBadge status={inc.status} />
                      </div>
                      <p className="text-slate-200 mt-1">{inc.title}</p>
                    </div>
                  ))}
                  {selectedDetails.incidents?.length === 0 && (
                    <p className="text-xs text-slate-500">No active incidents linked.</p>
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Register Endpoint Modal */}
      {addOpen && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <form onSubmit={handleRegister} className="w-full max-w-md cyber-panel p-5 space-y-3">
            <div className="flex justify-between items-center pb-2 border-b border-[#1a2744]">
              <h3 className="text-sm font-bold text-white">Register Monitored Endpoint</h3>
              <button type="button" onClick={() => setAddOpen(false)} className="text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <input
              placeholder="Hostname (e.g. WIN-HR-07)"
              value={form.hostname}
              onChange={(e) => setForm({ ...form, hostname: e.target.value })}
              className="cyber-input w-full"
              required
            />
            <input
              placeholder="IP Address (e.g. 10.10.24.15)"
              value={form.ip_address}
              onChange={(e) => setForm({ ...form, ip_address: e.target.value })}
              className="cyber-input w-full"
            />
            <input
              placeholder="Operating System"
              value={form.operating_system}
              onChange={(e) => setForm({ ...form, operating_system: e.target.value })}
              className="cyber-input w-full"
            />
            <select
              value={form.data_source}
              onChange={(e) => setForm({ ...form, data_source: e.target.value })}
              className="cyber-input w-full"
            >
              <option value="simulated">Simulated Telemetry</option>
              <option value="splunk_live">Splunk Live Forwarder</option>
            </select>
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setAddOpen(false)} className="cyber-btn-secondary">
                Cancel
              </button>
              <button type="submit" className="cyber-btn-primary">
                Register
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
