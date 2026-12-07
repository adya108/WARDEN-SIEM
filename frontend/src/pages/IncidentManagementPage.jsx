import React, { useEffect, useState } from 'react';
import { Plus, CheckCircle2, Clock, MessageSquare, X, Check, ShieldAlert, ScrollText } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge';
import { SourceTag } from '../components/DataModeBadge';

export function IncidentManagementPage({ onDataUpdated }) {
  const { user } = useAuth();
  const canModify = user?.role === 'admin' || user?.role === 'soc_analyst';

  const [incidents, setIncidents] = useState([]);
  const [selected, setSelected] = useState(null);
  const [evidence, setEvidence] = useState({ linked_alerts: [], related_events: [] });
  const [noteText, setNoteText] = useState('');
  const [resolutionText, setResolutionText] = useState('');
  const [createOpen, setCreateOpen] = useState(false);
  const [createForm, setCreateForm] = useState({
    title: '',
    severity: 'high',
    assigned_to: 'analyst',
    summary: '',
  });
  const [banner, setBanner] = useState('');

  const loadEvidence = async (incId) => {
    if (!incId) {
      setEvidence({ linked_alerts: [], related_events: [] });
      return;
    }
    try {
      const ev = await api.getIncidentEvidence(incId);
      setEvidence(ev);
    } catch {
      setEvidence({ linked_alerts: [], related_events: [] });
    }
  };

  const loadIncidents = async () => {
    try {
      const res = await api.listIncidents();
      setIncidents(res);
      if (selected) {
        const updated = res.find((i) => i.id === selected.id) || res[0] || null;
        setSelected(updated);
        if (updated) await loadEvidence(updated.id);
      } else if (res.length > 0) {
        setSelected(res[0]);
        await loadEvidence(res[0].id);
      }
    } catch (err) {
      setBanner(err.message);
    }
  };

  useEffect(() => {
    loadIncidents();
  }, []);

  const handleSelectIncident = async (inc) => {
    setSelected(inc);
    await loadEvidence(inc.id);
  };

  const handleCreate = async (e) => {
    e.preventDefault();
    try {
      const created = await api.createIncident(createForm);
      setCreateOpen(false);
      setCreateForm({ title: '', severity: 'high', assigned_to: 'analyst', summary: '' });
      setBanner(`Created incident ${created.incident_uid}`);
      await loadIncidents();
      setSelected(created);
      if (onDataUpdated) onDataUpdated();
    } catch (err) {
      setBanner(err.message);
    }
  };

  const handleUpdateField = async (patch) => {
    if (!selected) return;
    try {
      const updated = await api.updateIncident(selected.id, patch);
      setSelected(updated);
      setBanner(`Updated incident ${updated.incident_uid}`);
      await loadIncidents();
      if (onDataUpdated) onDataUpdated();
    } catch (err) {
      setBanner(err.message);
    }
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!selected || !noteText.trim()) return;
    try {
      await api.addIncidentNote(selected.id, noteText.trim());
      setNoteText('');
      await loadIncidents();
    } catch (err) {
      setBanner(err.message);
    }
  };

  const handleAcknowledge = async () => {
    if (!selected) return;
    try {
      const updated = await api.acknowledgeIncident(selected.id);
      setSelected(updated);
      setBanner(`Acknowledged incident ${updated.incident_uid}`);
      await loadIncidents();
      if (onDataUpdated) onDataUpdated();
    } catch (err) {
      setBanner(err.message);
    }
  };

  const handleResolve = async () => {
    if (!selected) return;
    await handleUpdateField({
      status: 'resolved',
      resolution_notes: resolutionText || 'Containment verified and endpoint cleared by SOC analyst.',
    });
    setResolutionText('');
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white">SOC Incident Management</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Coordinate investigations, record analyst notes, track chronological timelines, and close resolved incidents
          </p>
        </div>
        {canModify && (
          <button onClick={() => setCreateOpen(true)} className="cyber-btn-primary text-xs">
            <Plus className="w-3.5 h-3.5" />
            New Incident
          </button>
        )}
      </div>

      {banner && (
        <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/40 text-cyan-200 text-xs flex justify-between">
          <span>{banner}</span>
          <button onClick={() => setBanner('')} className="text-cyan-400 hover:underline">
            Dismiss
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        {/* Incident Queue */}
        <div className="cyber-panel p-4 space-y-2.5 max-h-[75vh] overflow-y-auto">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
            Incident Queue ({incidents.length})
          </h2>
          {incidents.map((inc) => (
            <button
              key={inc.id}
              onClick={() => handleSelectIncident(inc)}
              className={`w-full text-left p-3 rounded-lg border transition ${
                selected?.id === inc.id
                  ? 'bg-cyan-500/10 border-cyan-500/50'
                  : 'bg-[#0c1427] border-[#1a2744] hover:border-cyan-500/30'
              }`}
            >
              <div className="flex items-center justify-between gap-2 mb-1">
                <span className="text-[11px] font-mono text-cyan-400">{inc.incident_uid}</span>
                <SeverityBadge severity={inc.severity} />
              </div>
              <p className="text-xs font-semibold text-white line-clamp-2">{inc.title}</p>
              <div className="flex items-center justify-between mt-2 text-[11px] text-slate-400">
                <StatusBadge status={inc.status} />
                <span>{inc.assigned_to || 'Unassigned'}</span>
              </div>
            </button>
          ))}
          {incidents.length === 0 && (
            <p className="text-xs text-slate-400 py-8 text-center">No incidents recorded.</p>
          )}
        </div>

        {/* Incident Investigation Workspace */}
        <div className="xl:col-span-2 cyber-panel p-5 space-y-5">
          {!selected ? (
            <p className="text-xs text-slate-400 text-center py-12">Select an incident to begin investigation.</p>
          ) : (
            <>
              <div className="flex flex-col md:flex-row md:items-start justify-between gap-4 pb-4 border-b border-[#1a2744]">
                <div>
                  <div className="flex items-center gap-2.5">
                    <span className="text-xs font-mono text-cyan-400">{selected.incident_uid}</span>
                    <SeverityBadge severity={selected.severity} />
                    <StatusBadge status={selected.status} />
                  </div>
                  <h2 className="text-base font-bold text-white mt-1">{selected.title}</h2>
                  <p className="text-xs text-slate-300 mt-1.5">{selected.summary}</p>
                </div>
                {canModify && selected.status !== 'resolved' && selected.status !== 'closed' && (
                  <div className="flex gap-2 shrink-0">
                    {!selected.acknowledged_at && (
                      <button onClick={handleAcknowledge} className="cyber-btn-secondary text-xs">
                        <Check className="w-3.5 h-3.5 text-cyan-400" />
                        Acknowledge
                      </button>
                    )}
                    <button onClick={handleResolve} className="cyber-btn-primary text-xs">
                      <CheckCircle2 className="w-4 h-4" />
                      Mark Resolved
                    </button>
                  </div>
                )}
              </div>

              {/* Incident Controls */}
              {canModify && (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div>
                    <label className="block text-[10px] uppercase text-slate-400 mb-1">Severity</label>
                    <select
                      value={selected.severity}
                      onChange={(e) => handleUpdateField({ severity: e.target.value })}
                      className="cyber-input w-full text-xs"
                    >
                      <option value="critical">Critical</option>
                      <option value="high">High</option>
                      <option value="medium">Medium</option>
                      <option value="low">Low</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-[10px] uppercase text-slate-400 mb-1">Status</label>
                    <select
                      value={selected.status}
                      onChange={(e) => handleUpdateField({ status: e.target.value })}
                      className="cyber-input w-full text-xs"
                    >
                      <option value="open">Open</option>
                      <option value="investigating">Investigating</option>
                      <option value="contained">Contained</option>
                      <option value="resolved">Resolved</option>
                      <option value="closed">Closed</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-[10px] uppercase text-slate-400 mb-1">Assignee</label>
                    <input
                      defaultValue={selected.assigned_to || ''}
                      onBlur={(e) => {
                        if (e.target.value !== (selected.assigned_to || '')) {
                          handleUpdateField({ assigned_to: e.target.value });
                        }
                      }}
                      className="cyber-input w-full text-xs"
                      placeholder="analyst"
                    />
                  </div>
                </div>
              )}

              {selected.resolution_notes && (
                <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-200">
                  <strong>Resolution Summary:</strong> {selected.resolution_notes}
                </div>
              )}

              {canModify && selected.status !== 'resolved' && (
                <div>
                  <label className="block text-[10px] uppercase text-slate-400 mb-1">
                    Resolution Notes (optional before resolving)
                  </label>
                  <input
                    value={resolutionText}
                    onChange={(e) => setResolutionText(e.target.value)}
                    placeholder="Document root cause, host containment, and remediation..."
                    className="cyber-input w-full text-xs"
                  />
                </div>
              )}

              {/* Notes & Timeline Split */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 pt-2">
                {/* Investigation Notes */}
                <div className="space-y-3">
                  <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-300">
                    <MessageSquare className="w-3.5 h-3.5" />
                    Investigation Notes ({selected.notes?.length || 0})
                  </div>

                  {canModify && (
                    <form onSubmit={handleAddNote} className="space-y-2">
                      <textarea
                        rows={2}
                        value={noteText}
                        onChange={(e) => setNoteText(e.target.value)}
                        placeholder="Add analyst investigation findings..."
                        className="cyber-input w-full text-xs"
                        required
                      />
                      <button type="submit" className="cyber-btn-secondary text-xs">
                        Add Investigation Note
                      </button>
                    </form>
                  )}

                  <div className="space-y-2 max-h-60 overflow-y-auto">
                    {(selected.notes || []).map((n) => (
                      <div key={n.id} className="p-2.5 rounded-lg bg-[#0c1427] border border-[#1a2744] text-xs">
                        <div className="flex justify-between text-[11px] text-slate-400 mb-1">
                          <span className="font-mono text-cyan-300">{n.author}</span>
                          <span>{new Date(n.created_at).toISOString().slice(0, 16).replace('T', ' ')}</span>
                        </div>
                        <p className="text-slate-200">{n.content}</p>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Chronological Timeline */}
                <div className="space-y-3">
                  <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-blue-300">
                    <Clock className="w-3.5 h-3.5" />
                    Incident Timeline ({selected.timeline?.length || 0})
                  </div>
                  <div className="space-y-2 max-h-72 overflow-y-auto">
                    {(selected.timeline || []).map((t) => (
                      <div key={t.id} className="p-2.5 rounded-lg bg-[#080e1d] border-l-2 border-cyan-500 text-xs">
                        <div className="flex justify-between text-[11px] text-slate-400">
                          <span className="font-semibold text-slate-200">{t.action}</span>
                          <span className="font-mono">{new Date(t.timestamp).toISOString().slice(11, 19)} UTC</span>
                        </div>
                        <p className="text-slate-400 mt-0.5">{t.details}</p>
                        <p className="text-[10px] font-mono text-cyan-400 mt-1">Actor: {t.actor}</p>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              {/* Correlated Alerts & Security Events Evidence */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 pt-4 border-t border-[#1a2744]">
                <div className="space-y-2">
                  <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-orange-300">
                    <ShieldAlert className="w-3.5 h-3.5" />
                    Linked Alerts ({evidence.linked_alerts?.length || 0})
                  </div>
                  <div className="space-y-2 max-h-48 overflow-y-auto">
                    {(evidence.linked_alerts || []).map((a) => (
                      <div key={a.id} className="p-2.5 rounded-lg bg-[#0c1427] border border-[#1a2744] text-xs">
                        <div className="flex justify-between items-center mb-1">
                          <span className="font-mono text-cyan-300">{a.alert_uid}</span>
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-[10px] text-slate-300">{a.confidence_score}%</span>
                            <SeverityBadge severity={a.severity} />
                          </div>
                        </div>
                        <p className="text-slate-200">{a.title}</p>
                      </div>
                    ))}
                    {evidence.linked_alerts?.length === 0 && (
                      <p className="text-xs text-slate-500">No alerts directly linked.</p>
                    )}
                  </div>
                </div>

                <div className="space-y-2">
                  <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-emerald-300">
                    <ScrollText className="w-3.5 h-3.5" />
                    Related Security Events ({evidence.related_events?.length || 0})
                  </div>
                  <div className="space-y-2 max-h-48 overflow-y-auto">
                    {(evidence.related_events || []).map((ev) => (
                      <div key={ev.event_uid} className="p-2.5 rounded-lg bg-[#080e1d] border border-[#1a2744] text-xs">
                        <div className="flex justify-between items-center mb-1">
                          <span className="font-mono text-cyan-300">
                            {ev.event_uid} (ID {ev.event_id})
                          </span>
                          <SourceTag dataSource={ev.data_source} />
                        </div>
                        <p className="text-slate-300 truncate">{ev.command_line || ev.description}</p>
                      </div>
                    ))}
                    {evidence.related_events?.length === 0 && (
                      <p className="text-xs text-slate-500">No raw event references attached.</p>
                    )}
                  </div>
                </div>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Create Incident Modal */}
      {createOpen && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <form onSubmit={handleCreate} className="w-full max-w-md cyber-panel p-5 space-y-4">
            <div className="flex items-center justify-between pb-2 border-b border-[#1a2744]">
              <h3 className="text-sm font-bold text-white">Create New Security Incident</h3>
              <button type="button" onClick={() => setCreateOpen(false)} className="text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div>
              <label className="block text-xs text-slate-300 mb-1">Incident Title</label>
              <input
                value={createForm.title}
                onChange={(e) => setCreateForm({ ...createForm, title: e.target.value })}
                className="cyber-input w-full"
                placeholder="e.g. Suspected Credential Compromise on WIN-DC-01"
                required
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-slate-300 mb-1">Severity</label>
                <select
                  value={createForm.severity}
                  onChange={(e) => setCreateForm({ ...createForm, severity: e.target.value })}
                  className="cyber-input w-full"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">Assign To</label>
                <input
                  value={createForm.assigned_to}
                  onChange={(e) => setCreateForm({ ...createForm, assigned_to: e.target.value })}
                  className="cyber-input w-full"
                />
              </div>
            </div>
            <div>
              <label className="block text-xs text-slate-300 mb-1">Summary</label>
              <textarea
                rows={3}
                value={createForm.summary}
                onChange={(e) => setCreateForm({ ...createForm, summary: e.target.value })}
                className="cyber-input w-full"
                placeholder="Initial triage details and affected hosts..."
                required
              />
            </div>
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setCreateOpen(false)} className="cyber-btn-secondary">
                Cancel
              </button>
              <button type="submit" className="cyber-btn-primary">
                Create Incident
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
