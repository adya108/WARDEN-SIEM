import React, { useEffect, useState } from 'react';
import { FlaskConical, Play, ShieldAlert, CheckCircle2, X, Eye } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge';

export function AttackSimulationPage({ onDataUpdated }) {
  const { user } = useAuth();
  const canRun = user?.role === 'admin' || user?.role === 'soc_analyst';

  const [scenarios, setScenarios] = useState([]);
  const [history, setHistory] = useState([]);
  const [activeResult, setActiveResult] = useState(null);
  const [detailModal, setDetailModal] = useState(null);
  const [targetConfig, setTargetConfig] = useState({
    hostname: 'WIN-LAB-01',
    username: 'j.miller',
    source_ip: '185.220.101.47',
  });
  const [runningKey, setRunningKey] = useState('');
  const [msg, setMsg] = useState('');

  const loadLab = async () => {
    try {
      const [sc, hist] = await Promise.all([
        api.listSimulationScenarios(),
        api.listSimulationHistory(),
      ]);
      setScenarios(sc);
      setHistory(hist);
    } catch (err) {
      setMsg(err.message);
    }
  };

  useEffect(() => {
    loadLab();
  }, []);

  const handleRunScenario = async (scenarioKey) => {
    setRunningKey(scenarioKey);
    setMsg('');
    try {
      const res = await api.runSimulationLab({
        scenario_key: scenarioKey,
        hostname: targetConfig.hostname,
        username: targetConfig.username,
        source_ip: targetConfig.source_ip,
        authorized_lab_mode: 'simulated',
      });
      setActiveResult(res);
      await loadLab();
      if (onDataUpdated) onDataUpdated();
    } catch (err) {
      setMsg(err.message);
    } finally {
      setRunningKey('');
    }
  };

  const handleInspectRun = async (id) => {
    try {
      const det = await api.getSimulationDetail(id);
      setDetailModal(det);
    } catch (err) {
      setMsg(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">Controlled Attack Simulation Lab</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Safely test WARDEN detection rules using labeled synthetic Windows &amp; Sysmon telemetry (no real endpoint changes)
          </p>
        </div>
        <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-amber-500/15 border border-amber-500/40 text-amber-300 text-xs font-mono">
          <FlaskConical className="w-3.5 h-3.5" />
          SYNTHETIC LAB MODE ONLY
        </span>
      </div>

      {msg && (
        <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/40 text-cyan-200 text-xs flex justify-between">
          <span>{msg}</span>
          <button onClick={() => setMsg('')} className="text-cyan-400 hover:underline">
            Dismiss
          </button>
        </div>
      )}

      {/* Lab Target Parameters */}
      <div className="cyber-panel p-4 grid grid-cols-1 sm:grid-cols-3 gap-3">
        <div>
          <label className="block text-[10px] uppercase text-slate-400 mb-1">Lab Hostname</label>
          <input
            value={targetConfig.hostname}
            onChange={(e) => setTargetConfig({ ...targetConfig, hostname: e.target.value })}
            className="cyber-input w-full font-mono text-xs"
          />
        </div>
        <div>
          <label className="block text-[10px] uppercase text-slate-400 mb-1">Target Username</label>
          <input
            value={targetConfig.username}
            onChange={(e) => setTargetConfig({ ...targetConfig, username: e.target.value })}
            className="cyber-input w-full font-mono text-xs"
          />
        </div>
        <div>
          <label className="block text-[10px] uppercase text-slate-400 mb-1">Simulated Source IP</label>
          <input
            value={targetConfig.source_ip}
            onChange={(e) => setTargetConfig({ ...targetConfig, source_ip: e.target.value })}
            className="cyber-input w-full font-mono text-xs"
          />
        </div>
      </div>

      {/* 5 Controlled Scenario Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {scenarios.map((sc) => (
          <div key={sc.scenario_key} className="cyber-card p-5 flex flex-col justify-between gap-4">
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <SeverityBadge severity={sc.severity} />
                <span className="text-[10px] font-mono text-cyan-300">
                  Event IDs: {sc.event_ids.join(', ')}
                </span>
              </div>
              <h3 className="text-sm font-bold text-white">{sc.name}</h3>
              <p className="text-xs text-slate-300">{sc.description}</p>
              <div className="text-[11px] font-mono text-blue-300 pt-1">
                {sc.mitre_tactic} · {sc.mitre_technique}
              </div>
            </div>

            <div className="pt-3 border-t border-[#1a2744] space-y-2">
              <p className="text-[10px] text-amber-300/90">{sc.safety_notice}</p>
              {canRun && (
                <button
                  onClick={() => handleRunScenario(sc.scenario_key)}
                  disabled={!!runningKey}
                  className="cyber-btn-primary w-full text-xs"
                >
                  <Play className="w-3.5 h-3.5" />
                  {runningKey === sc.scenario_key ? 'Running Simulation...' : 'Run Simulation'}
                </button>
              )}
            </div>
          </div>
        ))}
      </div>

      {/* Live 9-Step Simulation Workflow Output */}
      {activeResult && (
        <div className="cyber-panel p-5 space-y-4 border-cyan-500/40 shadow-neon">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-[#1a2744]">
            <div>
              <span className="font-mono text-xs text-cyan-400">{activeResult.simulation_uid}</span>
              <h2 className="text-base font-bold text-white">{activeResult.scenario_name}</h2>
            </div>
            <div className="flex items-center gap-2">
              <span className="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/40 text-amber-300 text-[10px] font-mono">
                SIMULATED
              </span>
              <StatusBadge status={activeResult.status} />
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-300">
                9-Step Simulation Workflow
              </h3>
              {(activeResult.workflow_steps || []).map((w) => (
                <div key={w.step} className="p-2.5 rounded-lg bg-[#0c1427] border border-[#1a2744] text-xs flex gap-2.5">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  <div>
                    <div className="font-semibold text-white">
                      {w.step}. {w.label}
                    </div>
                    <div className="text-slate-300 mt-0.5">{w.detail}</div>
                  </div>
                </div>
              ))}
            </div>

            <div className="space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-blue-300">
                Generated Synthetic Events ({activeResult.events?.length || 0})
              </h3>
              <div className="space-y-2 max-h-96 overflow-y-auto">
                {(activeResult.events || []).map((ev) => (
                  <div key={ev.event_uid} className="p-2.5 rounded-lg bg-[#080e1d] border border-[#1a2744] text-xs">
                    <div className="flex justify-between font-mono text-[11px]">
                      <span className="text-cyan-300">{ev.event_uid} (ID {ev.event_id})</span>
                      <span className="text-amber-300">SIMULATED</span>
                    </div>
                    <p className="text-slate-200 mt-1">{ev.description}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Simulation History */}
      <div className="cyber-panel p-5">
        <div className="flex items-center gap-2 mb-3">
          <ShieldAlert className="w-4 h-4 text-cyan-400" />
          <h2 className="text-sm font-semibold text-white">Simulation Execution History</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-[#1a2744]">
              <tr>
                <th className="py-2">Simulation ID</th>
                <th className="py-2">Scenario</th>
                <th className="py-2">Target Host</th>
                <th className="py-2">Events / Alerts</th>
                <th className="py-2">Status</th>
                <th className="py-2 text-right">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#15203b]">
              {history.map((h) => (
                <tr key={h.id}>
                  <td className="py-2.5 font-mono text-cyan-300">{h.simulation_uid}</td>
                  <td className="py-2.5 text-slate-200">{h.scenario_name}</td>
                  <td className="py-2.5 font-mono text-slate-300">{h.hostname}</td>
                  <td className="py-2.5 font-mono text-slate-200">
                    {h.events_generated_count} ev / {h.alerts_triggered_count} alt
                  </td>
                  <td className="py-2.5">
                    <StatusBadge status={h.status} />
                  </td>
                  <td className="py-2.5 text-right">
                    <button
                      onClick={() => handleInspectRun(h.id)}
                      className="px-2.5 py-1 rounded bg-[#111b33] hover:bg-[#19284b] text-cyan-300 border border-[#24365f]"
                    >
                      <Eye className="w-3.5 h-3.5 inline mr-1" />
                      View
                    </button>
                  </td>
                </tr>
              ))}
              {history.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-slate-400">
                    No simulations run yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Simulation Details Modal */}
      {detailModal && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <div className="w-full max-w-2xl cyber-panel p-5 space-y-4 max-h-[90vh] overflow-y-auto">
            <div className="flex justify-between items-center pb-2 border-b border-[#1a2744]">
              <h3 className="text-sm font-bold text-white">
                {detailModal.simulation_uid} — {detailModal.scenario_name}
              </h3>
              <button onClick={() => setDetailModal(null)} className="text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-xs text-slate-300">{detailModal.detection_result}</p>
            <div className="space-y-2">
              {(detailModal.events || []).map((ev) => (
                <div key={ev.event_uid} className="p-2.5 rounded bg-[#080e1d] border border-[#1a2744] text-xs">
                  <span className="font-mono text-cyan-300">{ev.event_uid}</span> ·{' '}
                  <span className="text-amber-300 font-mono">SIMULATED</span>
                  <div className="text-slate-200 mt-0.5">{ev.description}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
