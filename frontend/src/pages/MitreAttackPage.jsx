import React, { useEffect, useState } from 'react';
import { ShieldCheck, Crosshair, Layers, CheckCircle2, AlertTriangle } from 'lucide-react';
import { api } from '../services/api';
import { SeverityBadge } from '../components/SeverityBadge';

export function MitreAttackPage({ onNavigate }) {
  const [matrix, setMatrix] = useState(null);
  const [selectedTech, setSelectedTech] = useState(null);
  const [tacticFilter, setTacticFilter] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    api
      .getMitreMatrix()
      .then((res) => {
        setMatrix(res);
        if (res.techniques?.length > 0) {
          setSelectedTech(res.techniques[0]);
        }
      })
      .catch((err) => setError(err.message));
  }, []);

  if (!matrix) {
    return (
      <div className="cyber-panel p-8 text-center text-xs font-mono text-slate-400">
        {error || 'Loading MITRE ATT&CK Enterprise Coverage Matrix...'}
      </div>
    );
  }

  const visibleTechniques = (matrix.techniques || []).filter(
    (t) => !tacticFilter || t.tactic_name === tacticFilter
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">MITRE ATT&amp;CK Enterprise Coverage</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Detection rule mapping across MITRE ATT&amp;CK Enterprise tactics, techniques, and SOC playbooks
          </p>
        </div>
        <div className="flex items-center gap-3">
          <div className="px-3 py-1.5 rounded-lg bg-cyan-500/10 border border-cyan-500/40 text-xs font-mono text-cyan-300">
            Coverage: {matrix.covered_techniques}/{matrix.total_techniques_mapped} Techniques ({matrix.coverage_percent}%)
          </div>
          <button onClick={() => onNavigate('detection')} className="cyber-btn-secondary text-xs">
            Tune Detection Rules →
          </button>
        </div>
      </div>

      {/* Tactic Summary Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
        {(matrix.tactics || []).map((tactic) => {
          const active = tacticFilter === tactic.tactic_name;
          return (
            <button
              key={tactic.tactic_id}
              onClick={() => setTacticFilter(active ? '' : tactic.tactic_name)}
              className={`text-left p-3.5 rounded-xl border transition ${
                active
                  ? 'bg-cyan-500/15 border-cyan-400 shadow-neon'
                  : 'bg-[#0e1629]/90 border-[#1d2d4e] hover:border-cyan-500/40'
              }`}
            >
              <div className="flex items-center justify-between text-[10px] font-mono text-cyan-400">
                <span>{tactic.tactic_id}</span>
                <span>{tactic.alerts_triggered} hits</span>
              </div>
              <div className="text-xs font-bold text-white mt-1">{tactic.tactic_name}</div>
              <div className="text-[11px] text-slate-400 mt-1">
                {tactic.covered_count}/{tactic.techniques_count} covered
              </div>
            </button>
          );
        })}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        {/* Techniques Grid */}
        <div className="xl:col-span-2 grid grid-cols-1 md:grid-cols-2 gap-4">
          {visibleTechniques.map((tech) => {
            const isSelected = selectedTech?.technique_id === tech.technique_id;
            return (
              <button
                key={tech.technique_id}
                onClick={() => setSelectedTech(tech)}
                className={`text-left cyber-card p-4 space-y-2.5 ${
                  isSelected ? 'border-cyan-400 shadow-neon' : ''
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="px-2 py-0.5 rounded bg-[#070c18] border border-[#1e2d4d] font-mono text-xs text-cyan-300">
                    {tech.technique_id}
                  </span>
                  {tech.covered ? (
                    <span className="inline-flex items-center gap-1 text-[11px] font-mono text-emerald-400">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      ACTIVE
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-[11px] font-mono text-amber-400">
                      <AlertTriangle className="w-3.5 h-3.5" />
                      DISABLED
                    </span>
                  )}
                </div>

                <div>
                  <h3 className="text-sm font-semibold text-white">{tech.technique_name}</h3>
                  <p className="text-[11px] font-mono text-blue-300 mt-0.5">
                    {tech.tactic_id} · {tech.tactic_name}
                  </p>
                </div>

                <p className="text-xs text-slate-400 line-clamp-2">{tech.description}</p>

                <div className="pt-2 border-t border-[#1a2744] flex items-center justify-between text-[11px]">
                  <span className="text-slate-400">
                    Rules: <strong className="text-slate-200">{tech.covering_rules?.length || 0}</strong>
                  </span>
                  <span className="font-mono text-cyan-300">{tech.alerts_triggered} alert(s)</span>
                </div>
              </button>
            );
          })}
        </div>

        {/* Selected Technique Inspector */}
        <div className="cyber-panel p-5 space-y-4 h-fit">
          {selectedTech ? (
            <>
              <div className="pb-3 border-b border-[#1a2744]">
                <div className="flex items-center gap-2 text-xs font-mono text-cyan-400">
                  <Crosshair className="w-4 h-4" />
                  <span>{selectedTech.technique_id}</span>
                  <span>·</span>
                  <span>{selectedTech.tactic_name}</span>
                </div>
                <h2 className="text-base font-bold text-white mt-1">{selectedTech.technique_name}</h2>
                <p className="text-xs text-slate-300 mt-2 leading-relaxed">{selectedTech.description}</p>
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5 flex items-center gap-1.5">
                  <Layers className="w-3.5 h-3.5 text-cyan-400" />
                  Telemetry Data Sources
                </h3>
                <div className="flex flex-wrap gap-1.5">
                  {(selectedTech.data_sources || []).map((ds) => (
                    <span
                      key={ds}
                      className="px-2 py-0.5 rounded bg-[#070c18] border border-[#1e2d4d] text-[11px] font-mono text-slate-200"
                    >
                      {ds}
                    </span>
                  ))}
                </div>
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                  Covering Detection Rules
                </h3>
                <div className="space-y-2">
                  {(selectedTech.covering_rules || []).map((rule) => (
                    <div key={rule.rule_key} className="p-2.5 rounded-lg bg-[#0c1427] border border-[#1a2744] text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-white">{rule.name}</span>
                        <SeverityBadge severity={rule.severity} />
                      </div>
                      <div className="mt-1 flex justify-between text-[11px] font-mono text-slate-400">
                        <span>Threshold: {rule.threshold} / {rule.time_window_minutes}m</span>
                        <span className="text-cyan-300">{rule.alerts_triggered} alerts</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400 mb-1.5">
                  SOC Investigation Recommendations
                </h3>
                <ul className="space-y-1.5 text-xs text-slate-300 list-disc pl-4">
                  {(selectedTech.investigation_recommendations || []).map((rec, idx) => (
                    <li key={idx}>{rec}</li>
                  ))}
                </ul>
              </div>
            </>
          ) : null}
        </div>
      </div>
    </div>
  );
}
