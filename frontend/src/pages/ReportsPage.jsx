import React, { useEffect, useState } from 'react';
import { Download, FileSpreadsheet, FileText } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../services/api';

export function ReportsPage() {
  const [summary, setSummary] = useState(null);
  const [perf, setPerf] = useState(null);
  const [exporting, setExporting] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    Promise.all([api.getReportSummary(), api.getSocPerformance()])
      .then(([s, p]) => {
        setSummary(s);
        setPerf(p);
      })
      .catch((err) => setError(err.message));
  }, []);

  const handleExport = async (format) => {
    setExporting(format);
    setError('');
    try {
      await api.downloadReport(format);
    } catch (err) {
      setError(err.message);
    } finally {
      setExporting('');
    }
  };

  if (!summary) {
    return (
      <div className="cyber-panel p-8 text-center text-xs font-mono text-slate-400">
        {error || 'Generating SOC Analytics Report...'}
      </div>
    );
  }

  const totals = summary.totals || {};

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">SOC Reports &amp; Threat Analytics</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Executive telemetry summaries, failed login analysis, and downloadable CSV / PDF compliance reports
          </p>
        </div>

        <div className="flex gap-2">
          <button
            onClick={() => handleExport('csv')}
            disabled={!!exporting}
            className="cyber-btn-secondary text-xs"
          >
            <FileSpreadsheet className="w-4 h-4 text-emerald-400" />
            {exporting === 'csv' ? 'Exporting...' : 'Export CSV'}
          </button>
          <button
            onClick={() => handleExport('pdf')}
            disabled={!!exporting}
            className="cyber-btn-primary text-xs"
          >
            <FileText className="w-4 h-4" />
            {exporting === 'pdf' ? 'Generating PDF...' : 'Export PDF Report'}
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-red-500/15 border border-red-500/40 text-red-300 text-xs">{error}</div>
      )}

      {/* Totals Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-4">
        {[
          { label: 'Total Events', val: totals.security_events },
          { label: 'Total Alerts', val: totals.alerts },
          { label: 'Incidents', val: totals.incidents },
          { label: 'Failed Logins', val: totals.failed_logins },
          { label: 'Success Logins', val: totals.successful_logins },
        ].map((item) => (
          <div key={item.label} className="cyber-card p-4">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">{item.label}</div>
            <div className="text-2xl font-bold font-mono text-cyan-300 mt-1">{item.val ?? 0}</div>
          </div>
        ))}
      </div>

      {/* SOC Performance Analytics (Computed strictly from DB records) */}
      {perf && (
        <div className="cyber-panel p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-white">SOC Performance &amp; Detection Effectiveness Analytics</h2>
              <p className="text-xs text-slate-400">
                Computed directly from stored alert acknowledgement, incident resolution, and triage timestamps
              </p>
            </div>
            <span className="text-[11px] font-mono text-cyan-400">LIVE DB METRICS</span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            <div className="p-3 rounded-lg bg-[#0c1427] border border-[#1a2744]">
              <div className="text-[10px] uppercase text-slate-400">Mean Time to Acknowledge (MTTA)</div>
              <div className="text-lg font-bold font-mono text-cyan-300 mt-1">
                {perf.mtta_minutes !== null ? `${perf.mtta_minutes}m` : 'N/A'}
              </div>
              <div className="text-[10px] text-slate-500">Samples: {perf.mtta_sample_size}</div>
            </div>
            <div className="p-3 rounded-lg bg-[#0c1427] border border-[#1a2744]">
              <div className="text-[10px] uppercase text-slate-400">Mean Time to Resolve (MTTR)</div>
              <div className="text-lg font-bold font-mono text-emerald-300 mt-1">
                {perf.mttr_minutes !== null ? `${perf.mttr_minutes}m` : 'N/A'}
              </div>
              <div className="text-[10px] text-slate-500">Samples: {perf.mttr_sample_size}</div>
            </div>
            <div className="p-3 rounded-lg bg-[#0c1427] border border-[#1a2744]">
              <div className="text-[10px] uppercase text-slate-400">False-Positive Rate</div>
              <div className="text-lg font-bold font-mono text-amber-300 mt-1">
                {perf.false_positive_rate_percent}%
              </div>
              <div className="text-[10px] text-slate-500">{perf.false_positive_count} marked FP</div>
            </div>
            <div className="p-3 rounded-lg bg-[#0c1427] border border-[#1a2744]">
              <div className="text-[10px] uppercase text-slate-400">Avg Detection Confidence</div>
              <div className="text-lg font-bold font-mono text-blue-300 mt-1">
                {perf.avg_detection_confidence}%
              </div>
              <div className="text-[10px] text-slate-500">Across {perf.total_alerts} alerts</div>
            </div>
            <div className="p-3 rounded-lg bg-[#0c1427] border border-[#1a2744]">
              <div className="text-[10px] uppercase text-slate-400">Incident Resolution Rate</div>
              <div className="text-lg font-bold font-mono text-white mt-1">
                {perf.incident_statistics?.resolution_rate_percent ?? 0}%
              </div>
              <div className="text-[10px] text-slate-500">
                {perf.incident_statistics?.resolved_or_closed ?? 0}/{perf.incident_statistics?.total ?? 0} closed
              </div>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-[#1a2744]">
                <tr>
                  <th className="py-2">Detection Rule</th>
                  <th className="py-2">Alerts</th>
                  <th className="py-2">Escalated</th>
                  <th className="py-2">False Positives</th>
                  <th className="py-2">Avg Confidence</th>
                  <th className="py-2">Precision</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#15203b]">
                {(perf.rule_effectiveness || []).map((r) => (
                  <tr key={r.rule_key}>
                    <td className="py-2 text-slate-200 font-medium">{r.name}</td>
                    <td className="py-2 font-mono text-cyan-300">{r.alerts_triggered}</td>
                    <td className="py-2 font-mono text-slate-300">{r.escalated_to_incidents}</td>
                    <td className="py-2 font-mono text-amber-300">{r.false_positives}</td>
                    <td className="py-2 font-mono text-blue-300">{r.avg_confidence}%</td>
                    <td className="py-2 font-mono text-emerald-300">{r.precision_percent}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Charts & Failed Login Analysis */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <div className="cyber-panel p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Detection Rule Trigger Distribution</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={summary.threat_detection_stats || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1a2744" />
                <XAxis dataKey="rule_key" stroke="#64748b" fontSize={10} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0a1020',
                    borderColor: '#1e2d4d',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="alerts_triggered" name="Alerts" fill="#00f0ff" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="cyber-panel p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white">Failed Login Analysis (Event ID 4625)</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <h3 className="text-xs font-semibold uppercase text-cyan-400 mb-2">Top Source IPs</h3>
              <div className="space-y-1.5 text-xs">
                {(summary.failed_login_analysis?.top_source_ips || []).map((row) => (
                  <div
                    key={row.source_ip}
                    className="flex justify-between p-2 rounded bg-[#0c1427] border border-[#1a2744]"
                  >
                    <span className="font-mono text-slate-200">{row.source_ip}</span>
                    <span className="font-mono text-red-400 font-bold">{row.failed_attempts}</span>
                  </div>
                ))}
              </div>
            </div>
            <div>
              <h3 className="text-xs font-semibold uppercase text-blue-400 mb-2">Top Targeted Users</h3>
              <div className="space-y-1.5 text-xs">
                {(summary.failed_login_analysis?.top_targeted_users || []).map((row) => (
                  <div
                    key={row.username}
                    className="flex justify-between p-2 rounded bg-[#0c1427] border border-[#1a2744]"
                  >
                    <span className="font-mono text-slate-200">{row.username}</span>
                    <span className="font-mono text-amber-400 font-bold">{row.failed_attempts}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Recent Incidents Report Table */}
      <div className="cyber-panel p-5">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-semibold text-white">Incident Summary Log</h2>
          <button onClick={() => handleExport('pdf')} className="text-xs text-cyan-400 hover:underline flex items-center gap-1">
            <Download className="w-3.5 h-3.5" />
            Download PDF
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-[#1a2744]">
              <tr>
                <th className="py-2">Incident ID</th>
                <th className="py-2">Title</th>
                <th className="py-2">Severity</th>
                <th className="py-2">Status</th>
                <th className="py-2">Assignee</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#15203b]">
              {(summary.recent_incidents || []).map((inc) => (
                <tr key={inc.incident_uid}>
                  <td className="py-2.5 font-mono text-cyan-300">{inc.incident_uid}</td>
                  <td className="py-2.5 text-slate-200">{inc.title}</td>
                  <td className="py-2.5 uppercase font-mono">{inc.severity}</td>
                  <td className="py-2.5 capitalize">{inc.status}</td>
                  <td className="py-2.5 font-mono text-slate-300">{inc.assigned_to}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
