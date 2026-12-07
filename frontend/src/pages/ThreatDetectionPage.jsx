import React, { useEffect, useState } from 'react';
import { Play, Save, Terminal, ShieldCheck } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { SeverityBadge } from '../components/SeverityBadge';

export function ThreatDetectionPage({ onDataUpdated }) {
  const { user } = useAuth();
  const canModify = user?.role === 'admin' || user?.role === 'soc_analyst';

  const [rules, setRules] = useState([]);
  const [edits, setEdits] = useState({});
  const [splQuery, setSplQuery] = useState('');
  const [splResult, setSplResult] = useState(null);
  const [runningSpl, setRunningSpl] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [statusMsg, setStatusMsg] = useState('');

  const loadRules = async () => {
    try {
      const res = await api.listRules();
      setRules(res);
      const initial = {};
      res.forEach((r) => {
        initial[r.rule_key] = {
          threshold: r.threshold,
          time_window_minutes: r.time_window_minutes,
          enabled: r.enabled,
          severity: r.severity,
        };
      });
      setEdits(initial);
      if (res.length > 0 && !splQuery) {
        setSplQuery(res[0].spl_query);
      }
    } catch (err) {
      setStatusMsg(err.message);
    }
  };

  useEffect(() => {
    loadRules();
  }, []);

  const handleSaveRule = async (ruleKey) => {
    try {
      const payload = edits[ruleKey];
      await api.updateRule(ruleKey, {
        threshold: Number(payload.threshold),
        time_window_minutes: Number(payload.time_window_minutes),
        enabled: Boolean(payload.enabled),
        severity: payload.severity,
      });
      setStatusMsg(`Saved detection rule '${ruleKey}'.`);
      await loadRules();
    } catch (err) {
      setStatusMsg(err.message);
    }
  };

  const handleRunScan = async () => {
    setScanning(true);
    try {
      const res = await api.evaluateRulesNow();
      setStatusMsg(`Detection engine scan completed: ${res.alerts_generated} new alert(s) generated.`);
      if (onDataUpdated) onDataUpdated();
    } catch (err) {
      setStatusMsg(err.message);
    } finally {
      setScanning(false);
    }
  };

  const handleRunSpl = async (queryOverride) => {
    const targetQuery = queryOverride || splQuery;
    if (queryOverride) setSplQuery(queryOverride);
    setRunningSpl(true);
    try {
      const res = await api.runSplunkSearch({
        spl_query: targetQuery,
        earliest_time: '-24h',
        latest_time: 'now',
        max_results: 30,
      });
      setSplResult(res);
    } catch (err) {
      setStatusMsg(err.message);
    } finally {
      setRunningSpl(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">Threat Detection Engine &amp; SPL Queries</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Configure Windows Event ID &amp; Sysmon correlation thresholds, time windows, and Splunk SPL queries
          </p>
        </div>
        {canModify && (
          <button onClick={handleRunScan} disabled={scanning} className="cyber-btn-primary text-xs">
            <Play className="w-3.5 h-3.5" />
            {scanning ? 'Scanning Telemetry...' : 'Run Detection Scan Now'}
          </button>
        )}
      </div>

      {statusMsg && (
        <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/40 text-cyan-200 text-xs flex justify-between">
          <span>{statusMsg}</span>
          <button onClick={() => setStatusMsg('')} className="text-cyan-400 hover:underline">
            Dismiss
          </button>
        </div>
      )}

      {/* Detection Rules Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {rules.map((rule) => {
          const edit = edits[rule.rule_key] || rule;
          return (
            <div key={rule.rule_key} className="cyber-card p-4 space-y-3">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <ShieldCheck className="w-4 h-4 text-cyan-400" />
                    <h3 className="text-sm font-semibold text-white">{rule.name}</h3>
                  </div>
                  <p className="text-xs text-slate-400 mt-1">{rule.description}</p>
                </div>
                <SeverityBadge severity={edit.severity} />
              </div>

              <div className="flex flex-wrap gap-2 text-[11px] font-mono">
                <span className="px-2 py-0.5 rounded bg-[#0a1020] border border-[#1a2744] text-cyan-300">
                  Event IDs: {rule.event_ids}
                </span>
                <span className="px-2 py-0.5 rounded bg-[#0a1020] border border-[#1a2744] text-blue-300">
                  MITRE: {rule.mitre_tactic} ({rule.mitre_technique})
                </span>
              </div>

              {/* Editable Controls */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-2 border-t border-[#1a2744] items-end">
                <div>
                  <label className="block text-[10px] uppercase text-slate-400 mb-1">Threshold</label>
                  <input
                    type="number"
                    min={1}
                    max={500}
                    disabled={!canModify}
                    value={edit.threshold}
                    onChange={(e) =>
                      setEdits({
                        ...edits,
                        [rule.rule_key]: { ...edit, threshold: e.target.value },
                      })
                    }
                    className="cyber-input w-full py-1 text-xs font-mono"
                  />
                </div>
                <div>
                  <label className="block text-[10px] uppercase text-slate-400 mb-1">Window (min)</label>
                  <input
                    type="number"
                    min={1}
                    max={1440}
                    disabled={!canModify}
                    value={edit.time_window_minutes}
                    onChange={(e) =>
                      setEdits({
                        ...edits,
                        [rule.rule_key]: { ...edit, time_window_minutes: e.target.value },
                      })
                    }
                    className="cyber-input w-full py-1 text-xs font-mono"
                  />
                </div>
                <div>
                  <label className="block text-[10px] uppercase text-slate-400 mb-1">State</label>
                  <button
                    type="button"
                    disabled={!canModify}
                    onClick={() =>
                      setEdits({
                        ...edits,
                        [rule.rule_key]: { ...edit, enabled: !edit.enabled },
                      })
                    }
                    className={`w-full py-1.5 rounded-lg text-xs font-medium border ${
                      edit.enabled
                        ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                        : 'bg-slate-700/30 text-slate-400 border-slate-600'
                    }`}
                  >
                    {edit.enabled ? 'Enabled' : 'Disabled'}
                  </button>
                </div>
                <div className="flex gap-1.5">
                  {canModify && (
                    <button
                      type="button"
                      onClick={() => handleSaveRule(rule.rule_key)}
                      className="cyber-btn-secondary py-1.5 px-2.5 text-xs flex-1"
                    >
                      <Save className="w-3.5 h-3.5 text-cyan-400" />
                      Save
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => handleRunSpl(rule.spl_query)}
                    className="cyber-btn-secondary py-1.5 px-2.5 text-xs"
                    title="Load & Preview SPL Query"
                  >
                    SPL
                  </button>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Splunk SPL Console */}
      <div className="cyber-panel p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">Splunk Search Processing Language (SPL) Console</h2>
          </div>
          <button
            onClick={() => handleRunSpl()}
            disabled={runningSpl}
            className="cyber-btn-primary text-xs"
          >
            <Play className="w-3.5 h-3.5" />
            {runningSpl ? 'Running SPL...' : 'Execute SPL Search'}
          </button>
        </div>

        <textarea
          rows={3}
          value={splQuery}
          onChange={(e) => setSplQuery(e.target.value)}
          className="cyber-input w-full font-mono text-xs text-cyan-200"
          placeholder='index=windows_security sourcetype="WinEventLog:Security" EventCode=4625 | stats count by IpAddress'
        />

        {splResult && (
          <div className="space-y-3">
            <div
              className={`p-2.5 rounded-lg border text-xs ${
                splResult.splunk_connected
                  ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-200'
                  : 'bg-amber-500/15 border-amber-500/40 text-amber-200'
              }`}
            >
              <strong>Mode: {splResult.mode.toUpperCase()}</strong> — {splResult.notice} ({splResult.count} row(s))
            </div>
            <div className="overflow-x-auto max-h-64 border border-[#1a2744] rounded-lg">
              <pre className="p-3 text-xs font-mono text-slate-200 bg-[#050811]">
                {JSON.stringify(splResult.results, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
