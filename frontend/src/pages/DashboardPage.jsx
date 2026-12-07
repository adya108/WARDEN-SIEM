import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Flame,
  RefreshCw,
  ShieldAlert,
  UserX,
  Zap,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useRealtime } from '../context/RealtimeContext';
import { StatCard } from '../components/StatCard';
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge';
import { SourceTag } from '../components/DataModeBadge';

export function DashboardPage({ onNavigate, onDataUpdated }) {
  const { user } = useAuth();
  const realtime = useRealtime();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [simulating, setSimulating] = useState(false);
  const [banner, setBanner] = useState('');

  const canModify = user?.role === 'admin' || user?.role === 'soc_analyst';

  const loadDashboard = async () => {
    setLoading(true);
    try {
      const res = await api.getDashboardSummary();
      setData(res);
    } catch (err) {
      setBanner(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDashboard();
  }, [realtime?.streamTick]);

  const handleQuickSimulate = async (scenario) => {
    setSimulating(true);
    setBanner('');
    try {
      const res = await api.simulateAttack({
        scenario,
        hostname: 'WIN-WKSTN-04',
        username: 'j.miller',
        source_ip: '185.220.101.47',
      });
      setBanner(
        `Simulated "${scenario}" (${res.events_generated} events ingested, ${res.alerts_triggered} new alert(s) triggered).`
      );
      await loadDashboard();
      if (onDataUpdated) onDataUpdated();
    } catch (err) {
      setBanner(err.message);
    } finally {
      setSimulating(false);
    }
  };

  const handleEscalate = async (alertId) => {
    try {
      const inc = await api.escalateAlert(alertId);
      setBanner(`Escalated alert to Incident ${inc.incident_uid}`);
      await loadDashboard();
      if (onDataUpdated) onDataUpdated();
    } catch (err) {
      setBanner(err.message);
    }
  };

  if (loading && !data) {
    return (
      <div className="cyber-panel p-10 text-center text-slate-400 font-mono text-sm">
        Initializing WARDEN Telemetry Streams...
      </div>
    );
  }

  const kpis = data?.kpis || {};
  const sev = kpis.severity_counts || {};

  return (
    <div className="space-y-6">
      {/* Header & Quick Demo Simulation Controls */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white tracking-tight">SOC Operations Overview</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time Windows Event Log &amp; Sysmon threat visibility across monitored endpoints
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {canModify && (
            <>
              <button
                onClick={() => handleQuickSimulate('suspicious_powershell')}
                disabled={simulating}
                className="cyber-btn-secondary text-xs"
              >
                <Zap className="w-3.5 h-3.5 text-cyan-400" />
                Simulate PowerShell Attack
              </button>
              <button
                onClick={() => handleQuickSimulate('fail_then_success')}
                disabled={simulating}
                className="cyber-btn-secondary text-xs"
              >
                <Flame className="w-3.5 h-3.5 text-orange-400" />
                Simulate Brute-Force Compromise
              </button>
            </>
          )}
          <button onClick={loadDashboard} className="cyber-btn-primary text-xs">
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh Telemetry
          </button>
        </div>
      </div>

      {banner && (
        <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/40 text-cyan-200 text-xs flex items-center justify-between">
          <span>{banner}</span>
          <button onClick={() => setBanner('')} className="text-cyan-400 hover:underline ml-4">
            Dismiss
          </button>
        </div>
      )}

      {/* Security Statistics Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-6 gap-4">
        <StatCard
          title="Security Events"
          value={kpis.total_events ?? 0}
          subtitle={`${data?.data_provenance?.simulated_events_count ?? 0} sim / ${
            data?.data_provenance?.splunk_live_events_count ?? 0
          } live`}
          icon={Activity}
          accent="cyan"
        />
        <StatCard
          title="Critical / High Alerts"
          value={(sev.critical ?? 0) + (sev.high ?? 0)}
          subtitle={`C:${sev.critical ?? 0}  H:${sev.high ?? 0}  M:${sev.medium ?? 0}  L:${sev.low ?? 0}`}
          icon={ShieldAlert}
          accent="red"
        />
        <StatCard
          title="Active Incidents"
          value={kpis.active_incidents ?? 0}
          subtitle="Open & investigating"
          icon={AlertTriangle}
          accent="orange"
        />
        <StatCard
          title="Failed Logins (4625)"
          value={kpis.failed_logins ?? 0}
          subtitle="Auth failure telemetry"
          icon={UserX}
          accent="amber"
        />
        <StatCard
          title="Successful Logins"
          value={kpis.successful_logins ?? 0}
          subtitle="Event ID 4624"
          icon={CheckCircle2}
          accent="emerald"
        />
        <StatCard
          title="Suspicious Events"
          value={kpis.suspicious_activities ?? 0}
          subtitle="High/Critical severity"
          icon={Flame}
          accent="blue"
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        {/* Event Trends Chart */}
        <div className="xl:col-span-2 cyber-panel p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-white">Security Event &amp; Attack Trends</h2>
              <p className="text-xs text-slate-400">Hourly Windows/Sysmon event volume vs suspicious detections</p>
            </div>
            <span className="text-[11px] font-mono text-cyan-400">LAST 24H</span>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data?.event_trends || []}>
                <defs>
                  <linearGradient id="totalGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#00f0ff" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#00f0ff" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="suspGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1a2744" />
                <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0a1020',
                    borderColor: '#1e2d4d',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
                <Area type="monotone" dataKey="total" name="Total Events" stroke="#00f0ff" fill="url(#totalGrad)" strokeWidth={2} />
                <Area type="monotone" dataKey="suspicious" name="Suspicious" stroke="#ef4444" fill="url(#suspGrad)" strokeWidth={2} />
                <Area type="monotone" dataKey="failed_logins" name="Failed Logins" stroke="#f59e0b" fill="transparent" strokeWidth={1.5} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Threat Severity Pie Chart */}
        <div className="cyber-panel p-5 flex flex-col">
          <h2 className="text-sm font-semibold text-white">Threat Severity Distribution</h2>
          <p className="text-xs text-slate-400 mb-3">Alerts breakdown across Critical, High, Medium, Low</p>
          <div className="h-52 flex-1">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={(data?.severity_distribution || []).filter((d) => d.value > 0)}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={48}
                  outerRadius={78}
                  paddingAngle={4}
                >
                  {(data?.severity_distribution || [])
                    .filter((d) => d.value > 0)
                    .map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0a1020',
                    borderColor: '#1e2d4d',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="grid grid-cols-2 gap-2 mt-2 text-xs">
            {(data?.severity_distribution || []).map((item) => (
              <div key={item.name} className="flex items-center justify-between px-2.5 py-1.5 rounded bg-[#0c1427] border border-[#1a2744]">
                <span className="flex items-center gap-2 text-slate-300">
                  <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: item.color }} />
                  {item.name}
                </span>
                <span className="font-mono font-semibold text-white">{item.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Recent Alerts & Latest Incidents */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div className="xl:col-span-2 cyber-panel p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white">Recent Security Alerts</h2>
            <button onClick={() => onNavigate('alerts')} className="text-xs text-cyan-400 hover:underline">
              Manage all alerts →
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="text-slate-400 border-b border-[#1a2744]">
                  <th className="pb-2.5 font-medium">Alert</th>
                  <th className="pb-2.5 font-medium">Severity</th>
                  <th className="pb-2.5 font-medium">Host / User</th>
                  <th className="pb-2.5 font-medium">Status</th>
                  <th className="pb-2.5 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#15203b]">
                {(data?.recent_alerts || []).map((a) => (
                  <tr key={a.id} className="hover:bg-[#101a32]/60">
                    <td className="py-2.5 pr-3">
                      <div className="font-medium text-slate-100">{a.title}</div>
                      <div className="text-[11px] font-mono text-slate-400 flex items-center gap-2 mt-0.5">
                        <span>{a.alert_uid}</span>
                        <SourceTag dataSource={a.data_source} />
                      </div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <SeverityBadge severity={a.severity} />
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">
                      <div>{a.hostname || '-'}</div>
                      <div className="text-[11px] text-slate-400">{a.username || '-'}</div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <StatusBadge status={a.status} />
                    </td>
                    <td className="py-2.5 text-right">
                      {canModify && !a.incident_id ? (
                        <button
                          onClick={() => handleEscalate(a.id)}
                          className="px-2.5 py-1 rounded bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 text-[11px] font-medium"
                        >
                          Escalate
                        </button>
                      ) : (
                        <span className="text-[11px] text-slate-400 font-mono">
                          {a.incident_id ? 'Linked' : 'Read-only'}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Latest Incidents */}
        <div className="cyber-panel p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white">Latest Incidents</h2>
            <button onClick={() => onNavigate('incidents')} className="text-xs text-cyan-400 hover:underline">
              Open queue →
            </button>
          </div>
          <div className="space-y-3">
            {(data?.latest_incidents || []).length === 0 ? (
              <p className="text-xs text-slate-400 py-6 text-center">No incidents created yet.</p>
            ) : (
              data.latest_incidents.map((inc) => (
                <div
                  key={inc.id}
                  onClick={() => onNavigate('incidents')}
                  className="p-3 rounded-lg bg-[#0d1528] border border-[#1a2744] hover:border-cyan-500/40 cursor-pointer transition"
                >
                  <div className="flex items-center justify-between gap-2 mb-1.5">
                    <span className="text-[11px] font-mono text-cyan-400">{inc.incident_uid}</span>
                    <SeverityBadge severity={inc.severity} />
                  </div>
                  <p className="text-xs font-medium text-slate-100 line-clamp-2">{inc.title}</p>
                  <div className="mt-2 flex items-center justify-between text-[11px] text-slate-400">
                    <StatusBadge status={inc.status} />
                    <span>Assignee: {inc.assigned_to || 'Unassigned'}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Endpoint Monitoring Status & Recent Events */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <div className="cyber-panel p-5">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <Cpu className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-semibold text-white">Endpoint Monitoring Status</h2>
            </div>
            <span className="text-[11px] font-mono text-slate-400">
              {(data?.endpoints || []).length} WINDOWS HOSTS
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="text-slate-400 border-b border-[#1a2744]">
                  <th className="pb-2 font-medium">Hostname</th>
                  <th className="pb-2 font-medium">Sysmon / UF</th>
                  <th className="pb-2 font-medium">Events</th>
                  <th className="pb-2 font-medium">Open Alerts</th>
                  <th className="pb-2 font-medium">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#15203b]">
                {(data?.endpoints || []).map((ep) => (
                  <tr key={ep.hostname}>
                    <td className="py-2.5 pr-2">
                      <div className="font-mono font-semibold text-slate-100">{ep.hostname}</div>
                      <div className="text-[10px] text-slate-400">{ep.os}</div>
                    </td>
                    <td className="py-2.5 pr-2 text-emerald-400 font-mono text-[11px]">
                      {ep.sysmon_status} / {ep.forwarder_status}
                    </td>
                    <td className="py-2.5 pr-2 font-mono text-slate-200">{ep.event_count}</td>
                    <td className="py-2.5 pr-2 font-mono text-slate-200">{ep.open_alerts}</td>
                    <td className="py-2.5">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold uppercase border ${
                          ep.risk_status === 'Critical'
                            ? 'bg-red-500/15 text-red-400 border-red-500/40'
                            : ep.risk_status === 'Elevated'
                            ? 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                            : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                        }`}
                      >
                        {ep.risk_status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Threat Detection Rule Hit Summary */}
        <div className="cyber-panel p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white">Threat Detection Statistics</h2>
            <button onClick={() => onNavigate('detection')} className="text-xs text-cyan-400 hover:underline">
              Configure rules →
            </button>
          </div>
          <div className="space-y-2.5">
            {(data?.detection_stats || []).map((rule) => (
              <div
                key={rule.rule_key}
                className="flex items-center justify-between p-2.5 rounded-lg bg-[#0d1528] border border-[#1a2744]"
              >
                <div>
                  <div className="text-xs font-medium text-slate-100">{rule.name}</div>
                  <div className="text-[10px] font-mono text-slate-400">{rule.rule_key}</div>
                </div>
                <div className="flex items-center gap-2.5">
                  <SeverityBadge severity={rule.severity} />
                  <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-mono text-xs font-bold">
                    {rule.alerts_triggered}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
