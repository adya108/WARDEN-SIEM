import React, { useEffect, useState } from 'react';
import { BookOpenCheck, CheckCircle2, ClipboardList, Play, ShieldCheck } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge';
import { SourceTag } from '../components/DataModeBadge';

export function PlaybookManagementPage() {
  const { user } = useAuth();
  const canExecute = user?.role === 'admin' || user?.role === 'soc_analyst';

  const [playbooks, setPlaybooks] = useState([]);
  const [executions, setExecutions] = useState([]);
  const [selectedPlaybook, setSelectedPlaybook] = useState(null);
  const [activeExecution, setActiveExecution] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [selectedAlertId, setSelectedAlertId] = useState('');
  const [stepNote, setStepNote] = useState({});
  const [msg, setMsg] = useState('');

  const loadData = async () => {
    try {
      const [pbs, exs, als] = await Promise.all([
        api.listPlaybooks(),
        api.listPlaybookExecutions(),
        api.listAlerts(),
      ]);
      setPlaybooks(pbs);
      setExecutions(exs);
      setAlerts(als);
      if (pbs.length > 0 && !selectedPlaybook) setSelectedPlaybook(pbs[0]);
      if (exs.length > 0 && !activeExecution) setActiveExecution(exs[0]);
    } catch (err) {
      setMsg(err.message);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleStartPlaybook = async () => {
    if (!selectedPlaybook) return;
    try {
      const ex = await api.executePlaybook(selectedPlaybook.id, {
        alert_id: selectedAlertId ? Number(selectedAlertId) : null,
      });
      setActiveExecution(ex);
      setMsg(`Initiated playbook '${ex.playbook_name}' (${ex.execution_uid}).`);
      await loadData();
    } catch (err) {
      setMsg(err.message);
    }
  };

  const handleUpdateStep = async (stepId, status) => {
    try {
      const updated = await api.updatePlaybookStep(stepId, {
        status,
        analyst_notes: stepNote[stepId] || undefined,
      });
      setActiveExecution(updated);
      await loadData();
    } catch (err) {
      setMsg(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">SOC Investigation Playbooks</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Analyst-approved step-by-step triage checklists with automatic evidence collection (non-destructive)
          </p>
        </div>
        <span className="px-3 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 text-xs font-mono">
          ANALYST-APPROVED ONLY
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

      {/* Playbook Cards + Launch Bar */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="cyber-panel p-4 space-y-2.5 max-h-[420px] overflow-y-auto">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-cyan-300 mb-2">
            Available Playbooks ({playbooks.length})
          </h2>
          {playbooks.map((pb) => (
            <button
              key={pb.id}
              onClick={() => setSelectedPlaybook(pb)}
              className={`w-full text-left p-3 rounded-lg border transition ${
                selectedPlaybook?.id === pb.id
                  ? 'bg-cyan-500/10 border-cyan-500/50'
                  : 'bg-[#0c1427] border-[#1a2744] hover:border-cyan-500/30'
              }`}
            >
              <div className="flex items-center justify-between gap-2 mb-1">
                <span className="font-mono text-[10px] text-cyan-400">{pb.mitre_technique}</span>
                <SeverityBadge severity={pb.severity} />
              </div>
              <div className="text-xs font-semibold text-white">{pb.name}</div>
              <div className="text-[11px] text-slate-400 mt-1 line-clamp-2">{pb.description}</div>
            </button>
          ))}
        </div>

        {/* Selected Playbook Template Preview & Launcher */}
        <div className="lg:col-span-2 cyber-panel p-5 space-y-4">
          {selectedPlaybook ? (
            <>
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-[#1a2744]">
                <div>
                  <div className="flex items-center gap-2">
                    <BookOpenCheck className="w-4 h-4 text-cyan-400" />
                    <h2 className="text-base font-bold text-white">{selectedPlaybook.name}</h2>
                  </div>
                  <p className="text-xs text-slate-300 mt-1">{selectedPlaybook.description}</p>
                </div>
                {canExecute && (
                  <div className="flex items-center gap-2">
                    <select
                      value={selectedAlertId}
                      onChange={(e) => setSelectedAlertId(e.target.value)}
                      className="cyber-input text-xs max-w-[200px]"
                    >
                      <option value="">Auto-match recent alert</option>
                      {alerts.map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.alert_uid} — {a.title.slice(0, 26)}
                        </option>
                      ))}
                    </select>
                    <button onClick={handleStartPlaybook} className="cyber-btn-primary text-xs shrink-0">
                      <Play className="w-3.5 h-3.5" />
                      Execute Playbook
                    </button>
                  </div>
                )}
              </div>

              <div className="space-y-2 max-h-64 overflow-y-auto">
                {(selectedPlaybook.steps || []).map((st) => (
                  <div key={st.step_order} className="p-2.5 rounded-lg bg-[#0c1427] border border-[#1a2744] text-xs">
                    <div className="font-semibold text-white">
                      Step {st.step_order}: {st.title}
                    </div>
                    <p className="text-slate-300 mt-0.5">{st.description}</p>
                  </div>
                ))}
              </div>
            </>
          ) : null}
        </div>
      </div>

      {/* Active Playbook Execution Workspace */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div className="cyber-panel p-4 space-y-2 max-h-[520px] overflow-y-auto">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
            Investigation History ({executions.length})
          </h2>
          {executions.map((ex) => (
            <button
              key={ex.id}
              onClick={() => setActiveExecution(ex)}
              className={`w-full text-left p-3 rounded-lg border transition ${
                activeExecution?.id === ex.id
                  ? 'bg-cyan-500/10 border-cyan-500/50'
                  : 'bg-[#0c1427] border-[#1a2744]'
              }`}
            >
              <div className="flex justify-between items-center text-[11px]">
                <span className="font-mono text-cyan-300">{ex.execution_uid}</span>
                <StatusBadge status={ex.status} />
              </div>
              <div className="text-xs font-semibold text-white mt-1">{ex.playbook_name}</div>
              <div className="mt-1.5 w-full bg-[#070c18] h-1.5 rounded-full overflow-hidden">
                <div className="bg-cyan-400 h-full" style={{ width: `${ex.progress_percent}%` }} />
              </div>
              <div className="text-[10px] text-slate-400 mt-1">
                {ex.completed_steps}/{ex.total_steps} steps · by {ex.executed_by}
              </div>
            </button>
          ))}
          {executions.length === 0 && (
            <p className="text-xs text-slate-500 py-6 text-center">No playbook executions yet.</p>
          )}
        </div>

        <div className="xl:col-span-2 cyber-panel p-5 space-y-4">
          {!activeExecution ? (
            <p className="text-xs text-slate-400 py-10 text-center">
              Execute a playbook above or select an investigation run to work through the checklist.
            </p>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#1a2744]">
                <div>
                  <span className="font-mono text-xs text-cyan-400">{activeExecution.execution_uid}</span>
                  <h2 className="text-base font-bold text-white">{activeExecution.playbook_name}</h2>
                </div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs text-cyan-300">
                    {activeExecution.progress_percent}% Complete
                  </span>
                  <StatusBadge status={activeExecution.status} />
                </div>
              </div>

              {/* Checklist Steps */}
              <div className="space-y-2.5 max-h-80 overflow-y-auto">
                {(activeExecution.steps || []).map((st) => (
                  <div key={st.id} className="p-3 rounded-lg bg-[#0c1427] border border-[#1a2744] text-xs space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="font-semibold text-white flex items-center gap-1.5">
                          {st.status === 'completed' && <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />}
                          Step {st.step_order}: {st.title}
                        </div>
                        <p className="text-slate-300 mt-0.5">{st.description}</p>
                        {st.guidance && <p className="text-[11px] text-cyan-300/80 mt-0.5">Guidance: {st.guidance}</p>}
                      </div>
                      <StatusBadge status={st.status} />
                    </div>

                    {canExecute && st.status !== 'completed' && (
                      <div className="flex flex-wrap gap-2 pt-1">
                        <input
                          placeholder="Add step analyst notes..."
                          value={stepNote[st.id] || ''}
                          onChange={(e) => setStepNote({ ...stepNote, [st.id]: e.target.value })}
                          className="cyber-input flex-1 py-1 text-xs"
                        />
                        <button
                          onClick={() => handleUpdateStep(st.id, 'completed')}
                          className="cyber-btn-primary py-1 px-3 text-xs"
                        >
                          Complete Step
                        </button>
                      </div>
                    )}
                    {st.analyst_notes && (
                      <div className="text-[11px] text-emerald-300 bg-emerald-500/10 p-2 rounded">
                        Notes: {st.analyst_notes}
                      </div>
                    )}
                  </div>
                ))}
              </div>

              {/* Auto-collected Event Evidence */}
              <div className="pt-3 border-t border-[#1a2744]">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-blue-300 mb-2 flex items-center gap-1.5">
                  <ClipboardList className="w-3.5 h-3.5" />
                  Collected Evidence ({activeExecution.evidence_summary?.length || 0})
                </h3>
                <div className="space-y-1.5 max-h-40 overflow-y-auto">
                  {(activeExecution.evidence_summary || []).map((ev) => (
                    <div key={ev.event_uid} className="p-2 rounded bg-[#080e1d] border border-[#15203b] text-xs flex justify-between gap-2">
                      <div className="truncate">
                        <span className="font-mono text-cyan-300">{ev.event_uid}</span> ·{' '}
                        <span className="text-slate-200">{ev.description}</span>
                      </div>
                      <SourceTag dataSource={ev.data_source} />
                    </div>
                  ))}
                  {activeExecution.evidence_summary?.length === 0 && (
                    <p className="text-xs text-slate-500">No linked events found for this playbook run.</p>
                  )}
                </div>
              </div>

              {/* Recommended Next Steps */}
              {activeExecution.recommended_next_steps?.length > 0 && (
                <div className="p-3 rounded-lg bg-[#080e1d] border border-[#1a2744] text-xs">
                  <div className="font-semibold text-cyan-300 mb-1 flex items-center gap-1.5">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    Recommended Next Steps (Requires Analyst Approval)
                  </div>
                  <ul className="list-disc pl-4 text-slate-300 space-y-0.5">
                    {activeExecution.recommended_next_steps.map((ns, i) => (
                      <li key={i}>{ns}</li>
                    ))}
                  </ul>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
