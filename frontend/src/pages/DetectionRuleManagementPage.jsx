import React, { useEffect, useState } from 'react';
import {
  Edit3,
  FlaskConical,
  History,
  Layers,
  Plus,
  ShieldCheck,
  ThumbsDown,
  ThumbsUp,
  ToggleLeft,
  ToggleRight,
  X,
} from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { SeverityBadge } from '../components/SeverityBadge';

export function DetectionRuleManagementPage() {
  const { user } = useAuth();
  const canModify = user?.role === 'admin' || user?.role === 'soc_analyst';

  const [rules, setRules] = useState([]);
  const [selectedRule, setSelectedRule] = useState(null);
  const [versions, setVersions] = useState([]);
  const [history, setHistory] = useState([]);
  const [testResult, setTestResult] = useState(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [editRule, setEditRule] = useState(null);
  const [msg, setMsg] = useState('');

  const [createForm, setCreateForm] = useState({
    rule_key: '',
    name: '',
    description: '',
    severity: 'high',
    event_ids: '4688,1',
    threshold: 1,
    time_window_minutes: 30,
    mitre_tactic: 'Execution',
    mitre_technique: 'T1059',
    condition_keyword: '',
    spl_query: 'index=windows_security (EventCode=4688 OR EventCode=1) | table _time host User CommandLine',
    change_reason: 'Initial custom rule creation',
  });

  const loadRules = async () => {
    try {
      const res = await api.listDetectionRules();
      setRules(res);
      if (selectedRule) {
        const refreshed = res.find((r) => r.id === selectedRule.id) || res[0] || null;
        setSelectedRule(refreshed);
        if (refreshed) await loadRuleAudit(refreshed.id);
      } else if (res.length > 0) {
        setSelectedRule(res[0]);
        await loadRuleAudit(res[0].id);
      }
    } catch (err) {
      setMsg(err.message);
    }
  };

  const loadRuleAudit = async (ruleId) => {
    try {
      const [vers, hist] = await Promise.all([
        api.getDetectionRuleVersions(ruleId),
        api.getDetectionRuleHistory(ruleId),
      ]);
      setVersions(vers);
      setHistory(hist);
    } catch (err) {
      setMsg(err.message);
    }
  };

  useEffect(() => {
    loadRules();
  }, []);

  const handleSelectRule = async (rule) => {
    setSelectedRule(rule);
    setTestResult(null);
    await loadRuleAudit(rule.id);
  };

  const handleToggle = async (ruleId) => {
    try {
      const updated = await api.toggleDetectionRule(ruleId);
      setMsg(`Rule '${updated.name}' ${updated.enabled ? 'enabled' : 'disabled'} (v${updated.version}).`);
      await loadRules();
    } catch (err) {
      setMsg(err.message);
    }
  };

  const handleCreate = async (e) => {
    e.preventDefault();
    try {
      const created = await api.createDetectionRule({
        ...createForm,
        threshold: Number(createForm.threshold),
        time_window_minutes: Number(createForm.time_window_minutes),
      });
      setCreateOpen(false);
      setCreateForm({
        rule_key: '',
        name: '',
        description: '',
        severity: 'high',
        event_ids: '4688,1',
        threshold: 1,
        time_window_minutes: 30,
        mitre_tactic: 'Execution',
        mitre_technique: 'T1059',
        condition_keyword: '',
        spl_query: 'index=windows_security (EventCode=4688 OR EventCode=1) | table _time host User CommandLine',
        change_reason: 'Initial custom rule creation',
      });
      setMsg(`Created custom detection rule '${created.name}'.`);
      await loadRules();
      await handleSelectRule(created);
    } catch (err) {
      setMsg(err.message);
    }
  };

  const handleSaveEdit = async (e) => {
    e.preventDefault();
    try {
      const updated = await api.updateDetectionRule(editRule.id, {
        name: editRule.name,
        description: editRule.description,
        severity: editRule.severity,
        event_ids: editRule.event_ids,
        threshold: Number(editRule.threshold),
        time_window_minutes: Number(editRule.time_window_minutes),
        mitre_tactic: editRule.mitre_tactic,
        mitre_technique: editRule.mitre_technique,
        condition_keyword: editRule.condition_keyword || null,
        spl_query: editRule.spl_query,
        change_reason: editRule.change_reason || 'Updated via Rule Lifecycle Manager',
      });
      setEditRule(null);
      setMsg(`Updated '${updated.name}' to v${updated.version}.`);
      await loadRules();
    } catch (err) {
      setMsg(err.message);
    }
  };

  const handleFeedback = async (ruleId, verdict) => {
    try {
      await api.submitDetectionRuleFeedback(ruleId, {
        verdict,
        notes: `Analyst ${verdict.replace('_', ' ')} review`,
      });
      setMsg(`Recorded ${verdict.replace('_', ' ')} review feedback.`);
      await loadRules();
    } catch (err) {
      setMsg(err.message);
    }
  };

  const handleTestRule = async (ruleId) => {
    try {
      const res = await api.testDetectionRule(ruleId);
      setTestResult(res);
    } catch (err) {
      setMsg(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">Detection Rule Lifecycle Management</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Create custom rules, manage versions, inspect modification history, and track reviewed false-positive rates
          </p>
        </div>
        {canModify ? (
          <button onClick={() => setCreateOpen(true)} className="cyber-btn-primary text-xs">
            <Plus className="w-3.5 h-3.5" />
            Create Custom Rule
          </button>
        ) : (
          <span className="px-3 py-1 rounded bg-slate-800/80 border border-slate-700 text-xs text-slate-300">
            Viewer Mode (Read-Only)
          </span>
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

      {/* Rules Table */}
      <div className="cyber-panel overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#080e1d] border-b border-[#1a2744] text-slate-400">
              <tr>
                <th className="px-4 py-3">Rule Name &amp; MITRE</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Threshold / Window</th>
                <th className="px-4 py-3">Version</th>
                <th className="px-4 py-3">Reviewed FP Rate</th>
                <th className="px-4 py-3">State</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#15203b]">
              {rules.map((r) => (
                <tr
                  key={r.id}
                  onClick={() => handleSelectRule(r)}
                  className={`cursor-pointer transition ${
                    selectedRule?.id === r.id ? 'bg-cyan-500/10' : 'hover:bg-[#101a32]/60'
                  }`}
                >
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
                      <span className="font-semibold text-white">{r.name}</span>
                      {r.is_custom && (
                        <span className="px-1.5 py-0.5 rounded bg-indigo-500/20 text-indigo-300 border border-indigo-500/40 text-[10px] font-mono">
                          CUSTOM
                        </span>
                      )}
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                      {r.rule_key} · {r.mitre_technique} · Events: {r.event_ids}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <SeverityBadge severity={r.severity} />
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-200">
                    {r.threshold} / {r.time_window_minutes}m
                  </td>
                  <td className="px-4 py-3 font-mono text-cyan-300">
                    v{r.version}
                    <div className="text-[10px] text-slate-400">by {r.updated_by}</div>
                  </td>
                  <td className="px-4 py-3 font-mono">
                    <span className="text-amber-300">{r.feedback_stats?.false_positive_rate_percent ?? 0}%</span>
                    <div className="text-[10px] text-slate-400">
                      {r.feedback_stats?.reviewed_total ?? 0} reviewed
                    </div>
                  </td>
                  <td className="px-4 py-3" onClick={(e) => e.stopPropagation()}>
                    <button
                      disabled={!canModify}
                      onClick={() => handleToggle(r.id)}
                      className="inline-flex items-center gap-1 text-xs disabled:opacity-50"
                    >
                      {r.enabled ? (
                        <>
                          <ToggleRight className="w-5 h-5 text-emerald-400" />
                          <span className="text-emerald-300">Active</span>
                        </>
                      ) : (
                        <>
                          <ToggleLeft className="w-5 h-5 text-slate-500" />
                          <span className="text-slate-400">Disabled</span>
                        </>
                      )}
                    </button>
                  </td>
                  <td className="px-4 py-3 text-right space-x-1.5" onClick={(e) => e.stopPropagation()}>
                    <button
                      onClick={() => handleTestRule(r.id)}
                      className="px-2 py-1 rounded bg-[#111b33] hover:bg-[#1a294d] border border-[#24365f] text-cyan-300 text-[11px]"
                      title="Test rule against stored events"
                    >
                      <FlaskConical className="w-3 h-3 inline mr-1" />
                      Test
                    </button>
                    {canModify && (
                      <button
                        onClick={() => setEditRule({ ...r, change_reason: '' })}
                        className="px-2 py-1 rounded bg-[#111b33] hover:bg-[#1a294d] border border-[#24365f] text-slate-200 text-[11px]"
                      >
                        <Edit3 className="w-3 h-3 inline mr-1" />
                        Edit
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Rule Details, Versions, History & Feedback */}
      {selectedRule && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
          {/* Feedback & Test Result */}
          <div className="cyber-panel p-5 space-y-4">
            <h2 className="text-sm font-semibold text-white">Rule Evaluation &amp; Analyst Feedback</h2>
            <div className="p-3 rounded-lg bg-[#0c1427] border border-[#1a2744] text-xs space-y-1.5">
              <div className="flex justify-between">
                <span className="text-slate-400">Reviewed Alerts</span>
                <span className="font-mono text-white">{selectedRule.feedback_stats?.reviewed_total ?? 0}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">True Positives</span>
                <span className="font-mono text-emerald-300">{selectedRule.feedback_stats?.true_positives ?? 0}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">False Positives</span>
                <span className="font-mono text-amber-300">{selectedRule.feedback_stats?.false_positives ?? 0}</span>
              </div>
              <div className="flex justify-between pt-1 border-t border-[#1a2744]">
                <span className="text-slate-400">Reviewed FP Rate</span>
                <span className="font-mono font-bold text-cyan-300">
                  {selectedRule.feedback_stats?.false_positive_rate_percent ?? 0}%
                </span>
              </div>
            </div>

            {canModify && (
              <div className="flex gap-2">
                <button
                  onClick={() => handleFeedback(selectedRule.id, 'true_positive')}
                  className="cyber-btn-secondary flex-1 text-xs text-emerald-300"
                >
                  <ThumbsUp className="w-3.5 h-3.5" />
                  Mark True Positive
                </button>
                <button
                  onClick={() => handleFeedback(selectedRule.id, 'false_positive')}
                  className="cyber-btn-secondary flex-1 text-xs text-amber-300"
                >
                  <ThumbsDown className="w-3.5 h-3.5" />
                  Mark False Positive
                </button>
              </div>
            )}

            {testResult && (
              <div className="p-3 rounded-lg bg-[#080e1d] border border-cyan-500/40 text-xs space-y-1.5">
                <div className="font-semibold text-cyan-300">
                  Dry-Run Test: {testResult.matching_events_count} matching event(s)
                </div>
                <div className="text-slate-300">
                  Threshold ({testResult.threshold}) Met:{' '}
                  <strong className={testResult.would_trigger ? 'text-red-400' : 'text-emerald-400'}>
                    {testResult.would_trigger ? 'YES (WOULD TRIGGER)' : 'NO'}
                  </strong>
                </div>
              </div>
            )}
          </div>

          {/* Version Snapshots */}
          <div className="cyber-panel p-5 space-y-3">
            <div className="flex items-center gap-2">
              <Layers className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-semibold text-white">Rule Version History ({versions.length})</h2>
            </div>
            <div className="space-y-2 max-h-72 overflow-y-auto">
              {versions.map((v) => (
                <div key={v.id} className="p-3 rounded-lg bg-[#0c1427] border border-[#1a2744] text-xs">
                  <div className="flex justify-between font-mono">
                    <span className="text-cyan-300 font-bold">v{v.version}</span>
                    <span className="text-slate-400">by {v.modified_by}</span>
                  </div>
                  <div className="text-slate-200 mt-1">
                    Threshold: {v.threshold} / {v.time_window_minutes}m · {v.enabled ? 'Enabled' : 'Disabled'}
                  </div>
                  {v.change_reason && <div className="text-slate-400 mt-1">{v.change_reason}</div>}
                </div>
              ))}
            </div>
          </div>

          {/* Modification Timeline */}
          <div className="cyber-panel p-5 space-y-3">
            <div className="flex items-center gap-2">
              <History className="w-4 h-4 text-blue-400" />
              <h2 className="text-sm font-semibold text-white">Modification Timeline ({history.length})</h2>
            </div>
            <div className="space-y-2 max-h-72 overflow-y-auto">
              {history.map((h) => (
                <div key={h.id} className="p-2.5 rounded-lg bg-[#080e1d] border-l-2 border-cyan-500 text-xs">
                  <div className="flex justify-between text-[11px]">
                    <span className="font-mono uppercase text-cyan-300">
                      {h.action} (v{h.version})
                    </span>
                    <span className="font-mono text-slate-400">
                      {new Date(h.timestamp).toISOString().slice(0, 16).replace('T', ' ')}
                    </span>
                  </div>
                  <p className="text-slate-300 mt-1">{h.changes_summary}</p>
                  <p className="text-[10px] font-mono text-slate-400 mt-0.5">Actor: {h.modified_by}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Create Custom Rule Modal */}
      {createOpen && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <form onSubmit={handleCreate} className="w-full max-w-lg cyber-panel p-5 space-y-3 max-h-[90vh] overflow-y-auto">
            <div className="flex justify-between items-center pb-2 border-b border-[#1a2744]">
              <h3 className="text-sm font-bold text-white">Create Custom Detection Rule</h3>
              <button type="button" onClick={() => setCreateOpen(false)} className="text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <input
                placeholder="rule_key (snake_case)"
                value={createForm.rule_key}
                onChange={(e) => setCreateForm({ ...createForm, rule_key: e.target.value })}
                className="cyber-input font-mono"
                pattern="^[a-z0-9_]+$"
                required
              />
              <input
                placeholder="Rule Name"
                value={createForm.name}
                onChange={(e) => setCreateForm({ ...createForm, name: e.target.value })}
                className="cyber-input"
                required
              />
            </div>
            <textarea
              rows={2}
              placeholder="Rule Description"
              value={createForm.description}
              onChange={(e) => setCreateForm({ ...createForm, description: e.target.value })}
              className="cyber-input w-full"
              required
            />
            <div className="grid grid-cols-4 gap-2">
              <select
                value={createForm.severity}
                onChange={(e) => setCreateForm({ ...createForm, severity: e.target.value })}
                className="cyber-input"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              <input
                placeholder="Event IDs"
                value={createForm.event_ids}
                onChange={(e) => setCreateForm({ ...createForm, event_ids: e.target.value })}
                className="cyber-input font-mono"
                required
              />
              <input
                type="number"
                min={1}
                placeholder="Threshold"
                value={createForm.threshold}
                onChange={(e) => setCreateForm({ ...createForm, threshold: e.target.value })}
                className="cyber-input font-mono"
                required
              />
              <input
                type="number"
                min={1}
                placeholder="Window (m)"
                value={createForm.time_window_minutes}
                onChange={(e) => setCreateForm({ ...createForm, time_window_minutes: e.target.value })}
                className="cyber-input font-mono"
                required
              />
            </div>
            <div className="grid grid-cols-3 gap-2">
              <input
                placeholder="MITRE Tactic"
                value={createForm.mitre_tactic}
                onChange={(e) => setCreateForm({ ...createForm, mitre_tactic: e.target.value })}
                className="cyber-input"
              />
              <input
                placeholder="MITRE Technique"
                value={createForm.mitre_technique}
                onChange={(e) => setCreateForm({ ...createForm, mitre_technique: e.target.value })}
                className="cyber-input font-mono"
              />
              <input
                placeholder="Keyword Match (optional)"
                value={createForm.condition_keyword}
                onChange={(e) => setCreateForm({ ...createForm, condition_keyword: e.target.value })}
                className="cyber-input"
              />
            </div>
            <textarea
              rows={2}
              placeholder="Splunk SPL Query"
              value={createForm.spl_query}
              onChange={(e) => setCreateForm({ ...createForm, spl_query: e.target.value })}
              className="cyber-input w-full font-mono text-xs"
              required
            />
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setCreateOpen(false)} className="cyber-btn-secondary">
                Cancel
              </button>
              <button type="submit" className="cyber-btn-primary">
                Create Rule
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Edit Rule Modal */}
      {editRule && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <form onSubmit={handleSaveEdit} className="w-full max-w-lg cyber-panel p-5 space-y-3 max-h-[90vh] overflow-y-auto">
            <div className="flex justify-between items-center pb-2 border-b border-[#1a2744]">
              <h3 className="text-sm font-bold text-white">Edit Rule: {editRule.rule_key}</h3>
              <button type="button" onClick={() => setEditRule(null)} className="text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <input
              value={editRule.name}
              onChange={(e) => setEditRule({ ...editRule, name: e.target.value })}
              className="cyber-input w-full"
              required
            />
            <textarea
              rows={2}
              value={editRule.description}
              onChange={(e) => setEditRule({ ...editRule, description: e.target.value })}
              className="cyber-input w-full"
              required
            />
            <div className="grid grid-cols-4 gap-2">
              <select
                value={editRule.severity}
                onChange={(e) => setEditRule({ ...editRule, severity: e.target.value })}
                className="cyber-input"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              <input
                value={editRule.event_ids}
                onChange={(e) => setEditRule({ ...editRule, event_ids: e.target.value })}
                className="cyber-input font-mono"
              />
              <input
                type="number"
                min={1}
                value={editRule.threshold}
                onChange={(e) => setEditRule({ ...editRule, threshold: e.target.value })}
                className="cyber-input font-mono"
              />
              <input
                type="number"
                min={1}
                value={editRule.time_window_minutes}
                onChange={(e) => setEditRule({ ...editRule, time_window_minutes: e.target.value })}
                className="cyber-input font-mono"
              />
            </div>
            <input
              placeholder="Change Reason (recorded in version history)"
              value={editRule.change_reason || ''}
              onChange={(e) => setEditRule({ ...editRule, change_reason: e.target.value })}
              className="cyber-input w-full"
            />
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setEditRule(null)} className="cyber-btn-secondary">
                Cancel
              </button>
              <button type="submit" className="cyber-btn-primary">
                Save New Version
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
