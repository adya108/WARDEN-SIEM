import React, { useEffect, useState } from 'react';
import { Cloud, Database, HardDriveDownload, HeartPulse, KeyRound, RefreshCw, Send, Shield, UserPlus } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';

export function SettingsPage({ onDataUpdated }) {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const canOperate = isAdmin || user?.role === 'soc_analyst';

  const [splunkStatus, setSplunkStatus] = useState(null);
  const [sysInfo, setSysInfo] = useState(null);
  const [healthMonitor, setHealthMonitor] = useState(null);
  const [backups, setBackups] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [users, setUsers] = useState([]);
  const [newUser, setNewUser] = useState({
    username: '',
    email: '',
    full_name: '',
    password: '',
    role: 'soc_analyst',
  });
  const [feedback, setFeedback] = useState('');

  const loadAll = async () => {
    try {
      const [sp, st, hm] = await Promise.all([
        api.getSplunkStatus(),
        api.getSettings(),
        api.getHealthMonitor(),
      ]);
      setSplunkStatus(sp);
      setSysInfo(st);
      setHealthMonitor(hm);
      if (canOperate) {
        const [logs, usrList] = await Promise.all([api.getAuditLogs(), api.listUsers()]);
        setAuditLogs(logs);
        setUsers(usrList);
      }
      if (isAdmin) {
        const bkp = await api.listBackups();
        setBackups(bkp);
      }
    } catch (err) {
      setFeedback(err.message);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleCreateBackup = async () => {
    try {
      const res = await api.createBackup();
      setFeedback(`Database backup created: ${res.filename} (${res.size_bytes} bytes).`);
      await loadAll();
    } catch (err) {
      setFeedback(err.message);
    }
  };

  const handleValidateBackup = async (filename) => {
    try {
      const res = await api.validateBackup(filename);
      setFeedback(
        res.valid
          ? `Backup '${filename}' validated successfully (${res.tables_count ?? 'JSON'} verified).`
          : `Backup '${filename}' validation failed.`
      );
    } catch (err) {
      setFeedback(err.message);
    }
  };

  const handleRestoreBackup = async (filename) => {
    const ok = window.confirm(
      `Restore database from '${filename}'? A pre-restore safety backup will be created automatically before overwriting.`
    );
    if (!ok) return;
    try {
      const res = await api.restoreBackup({ backup_filename: filename, confirm_overwrite: true });
      setFeedback(`Database restored from ${res.restored_from}. Safety backup: ${res.safety_backup}`);
      await loadAll();
    } catch (err) {
      setFeedback(err.message);
    }
  };

  const handleSyncSplunk = async () => {
    try {
      const res = await api.syncSplunkEvents();
      setFeedback(res.message);
      if (onDataUpdated) onDataUpdated();
    } catch (err) {
      setFeedback(err.message);
    }
  };

  const handleTestHec = async () => {
    try {
      const res = await api.testSplunkHec();
      setFeedback(res.message);
    } catch (err) {
      setFeedback(err.message);
    }
  };

  const handleCreateUser = async (e) => {
    e.preventDefault();
    try {
      await api.createUser(newUser);
      setNewUser({ username: '', email: '', full_name: '', password: '', role: 'soc_analyst' });
      setFeedback('Created SOC user account.');
      await loadAll();
    } catch (err) {
      setFeedback(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-white">SIEM Settings, Splunk Cloud &amp; Audit Logs</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Inspect Splunk Cloud connectivity, backend integrations, RBAC accounts, and security audit trail
        </p>
      </div>

      {feedback && (
        <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/40 text-cyan-200 text-xs flex justify-between">
          <span>{feedback}</span>
          <button onClick={() => setFeedback('')} className="text-cyan-400 hover:underline">
            Dismiss
          </button>
        </div>
      )}

      {/* Splunk Cloud & Integration Status */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="cyber-panel p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Cloud className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-semibold text-white">Splunk Cloud SIEM Integration</h2>
            </div>
            <span
              className={`px-2 py-0.5 rounded text-[11px] font-mono ${
                splunkStatus?.connected
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
                  : 'bg-amber-500/15 text-amber-300 border border-amber-500/40'
              }`}
            >
              {splunkStatus?.connected ? 'CONNECTED' : 'DEMO MODE'}
            </span>
          </div>

          <div className="space-y-2 text-xs">
            <div className="flex justify-between p-2 rounded bg-[#0c1427] border border-[#1a2744]">
              <span className="text-slate-400">Splunk Host</span>
              <span className="font-mono text-white">{splunkStatus?.splunk_host || 'Not Configured'}</span>
            </div>
            <div className="flex justify-between p-2 rounded bg-[#0c1427] border border-[#1a2744]">
              <span className="text-slate-400">Target Index</span>
              <span className="font-mono text-cyan-300">{splunkStatus?.splunk_index || 'windows_security'}</span>
            </div>
            <div className="flex justify-between p-2 rounded bg-[#0c1427] border border-[#1a2744]">
              <span className="text-slate-400">HEC Configured</span>
              <span className="font-mono text-slate-200">{splunkStatus?.hec_configured ? 'Yes' : 'No'}</span>
            </div>
          </div>

          <p className="text-xs text-slate-300">{splunkStatus?.message}</p>

          {canOperate && (
            <div className="flex flex-wrap gap-2 pt-1">
              <button onClick={handleSyncSplunk} className="cyber-btn-primary text-xs">
                <RefreshCw className="w-3.5 h-3.5" />
                Sync Splunk Events
              </button>
              <button onClick={handleTestHec} className="cyber-btn-secondary text-xs">
                <Send className="w-3.5 h-3.5 text-cyan-400" />
                Test HEC Delivery
              </button>
            </div>
          )}
        </div>

        {/* Backend & Environment Security Summary */}
        <div className="cyber-panel p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">Platform &amp; Security Configuration</h2>
          </div>

          <div className="space-y-2 text-xs">
            <div className="flex justify-between p-2 rounded bg-[#0c1427] border border-[#1a2744]">
              <span className="text-slate-400">Database Engine</span>
              <span className="font-mono text-cyan-300">{sysInfo?.integrations?.database_backend || 'SQLite'}</span>
            </div>
            <div className="flex justify-between p-2 rounded bg-[#0c1427] border border-[#1a2744]">
              <span className="text-slate-400">VirusTotal API Key (Env)</span>
              <span className="font-mono text-slate-200">
                {sysInfo?.integrations?.virustotal_configured ? 'Configured (Backend Only)' : 'Not Set (Local Intel)'}
              </span>
            </div>
            <div className="flex justify-between p-2 rounded bg-[#0c1427] border border-[#1a2744]">
              <span className="text-slate-400">Authentication</span>
              <span className="font-mono text-emerald-300">JWT + bcrypt + RBAC</span>
            </div>
          </div>

          <div className="p-3 rounded-lg bg-[#080e1d] border border-[#1a2744] text-[11px] text-slate-400 flex items-start gap-2">
            <KeyRound className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
            <span>
              All Splunk credentials, JWT signing keys, and VirusTotal API keys are loaded strictly from backend environment variables (`backend/.env`) and never exposed to the React client.
            </span>
          </div>
        </div>
      </div>

      {/* Integration Health Monitor & Database Backups */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="cyber-panel p-5 space-y-3">
          <div className="flex items-center gap-2">
            <HeartPulse className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-white">Integration Health Monitor</h2>
          </div>
          {healthMonitor && (
            <div className="space-y-2 text-xs">
              <div className="flex justify-between p-2 rounded bg-[#0c1427] border border-[#1a2744]">
                <span className="text-slate-400">Database ({healthMonitor.database?.backend})</span>
                <span className="font-mono text-emerald-300">
                  {healthMonitor.database?.status?.toUpperCase()} ({healthMonitor.database?.latency_ms} ms)
                </span>
              </div>
              <div className="flex justify-between p-2 rounded bg-[#0c1427] border border-[#1a2744]">
                <span className="text-slate-400">Splunk Cloud Mode</span>
                <span className="font-mono text-cyan-300">{healthMonitor.splunk?.mode}</span>
              </div>
              <div className="flex justify-between p-2 rounded bg-[#0c1427] border border-[#1a2744]">
                <span className="text-slate-400">Tracked Endpoints</span>
                <span className="font-mono text-white">{healthMonitor.telemetry?.endpoints_tracked}</span>
              </div>
            </div>
          )}
        </div>

        {isAdmin && (
          <div className="cyber-panel p-5 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <HardDriveDownload className="w-4 h-4 text-cyan-400" />
                <h2 className="text-sm font-semibold text-white">Database Backup Manager</h2>
              </div>
              <button onClick={handleCreateBackup} className="cyber-btn-primary text-xs">
                Create Backup Now
              </button>
            </div>
            <div className="space-y-1.5 max-h-40 overflow-y-auto text-xs">
              {backups.map((b) => (
                <div key={b.filename} className="flex items-center justify-between gap-2 p-2 rounded bg-[#0c1427] border border-[#1a2744]">
                  <div>
                    <div className="font-mono text-cyan-300">{b.filename}</div>
                    <div className="font-mono text-[10px] text-slate-400">{b.size_bytes} bytes</div>
                  </div>
                  <div className="flex gap-1.5">
                    <button
                      onClick={() => handleValidateBackup(b.filename)}
                      className="px-2 py-1 rounded bg-[#111b33] hover:bg-[#19284b] text-emerald-300 border border-[#24365f] text-[11px]"
                    >
                      Validate
                    </button>
                    <button
                      onClick={() => handleRestoreBackup(b.filename)}
                      className="px-2 py-1 rounded bg-[#111b33] hover:bg-amber-500/20 text-amber-300 border border-[#24365f] text-[11px]"
                    >
                      Restore
                    </button>
                  </div>
                </div>
              ))}
              {backups.length === 0 && (
                <p className="text-slate-500">No backups created yet.</p>
              )}
            </div>
          </div>
        )}
      </div>

      {/* RBAC User Management (Admin) */}
      {isAdmin && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          <form onSubmit={handleCreateUser} className="cyber-panel p-5 space-y-3">
            <div className="flex items-center gap-2 pb-2 border-b border-[#1a2744]">
              <UserPlus className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-semibold text-white">Provision SOC User</h2>
            </div>
            <input
              placeholder="Username"
              value={newUser.username}
              onChange={(e) => setNewUser({ ...newUser, username: e.target.value })}
              className="cyber-input w-full"
              required
            />
            <input
              type="email"
              placeholder="Email"
              value={newUser.email}
              onChange={(e) => setNewUser({ ...newUser, email: e.target.value })}
              className="cyber-input w-full"
              required
            />
            <input
              placeholder="Full Name"
              value={newUser.full_name}
              onChange={(e) => setNewUser({ ...newUser, full_name: e.target.value })}
              className="cyber-input w-full"
              required
            />
            <input
              type="password"
              placeholder="Password (min 8 chars)"
              value={newUser.password}
              onChange={(e) => setNewUser({ ...newUser, password: e.target.value })}
              className="cyber-input w-full"
              minLength={8}
              required
            />
            <select
              value={newUser.role}
              onChange={(e) => setNewUser({ ...newUser, role: e.target.value })}
              className="cyber-input w-full"
            >
              <option value="soc_analyst">SOC Analyst</option>
              <option value="admin">Admin</option>
              <option value="viewer">Viewer (Read-Only)</option>
            </select>
            <button type="submit" className="cyber-btn-primary w-full">
              Create User
            </button>
          </form>

          <div className="lg:col-span-2 cyber-panel p-5">
            <h2 className="text-sm font-semibold text-white mb-3">SOC Personnel ({users.length})</h2>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-slate-400 border-b border-[#1a2744]">
                  <tr>
                    <th className="py-2">Username</th>
                    <th className="py-2">Full Name</th>
                    <th className="py-2">Role</th>
                    <th className="py-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#15203b]">
                  {users.map((u) => (
                    <tr key={u.id}>
                      <td className="py-2.5 font-mono text-cyan-300">{u.username}</td>
                      <td className="py-2.5 text-slate-200">{u.full_name}</td>
                      <td className="py-2.5 font-mono uppercase text-slate-300">{u.role}</td>
                      <td className="py-2.5 text-emerald-400">{u.is_active ? 'Active' : 'Disabled'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Security Audit Log */}
      {canOperate && (
        <div className="cyber-panel p-5">
          <div className="flex items-center gap-2 mb-3">
            <Shield className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">Security Audit Log</h2>
          </div>
          <div className="overflow-x-auto max-h-72 overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-[#1a2744] sticky top-0 bg-[#0a1020]">
                <tr>
                  <th className="py-2">Timestamp</th>
                  <th className="py-2">Actor</th>
                  <th className="py-2">Action</th>
                  <th className="py-2">Details</th>
                  <th className="py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#15203b]">
                {auditLogs.map((log) => (
                  <tr key={log.id}>
                    <td className="py-2 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                      {new Date(log.timestamp).toISOString().replace('T', ' ').slice(0, 19)}
                    </td>
                    <td className="py-2 font-mono text-cyan-300">{log.username}</td>
                    <td className="py-2 font-mono text-slate-200">{log.action}</td>
                    <td className="py-2 text-slate-300">{log.details}</td>
                    <td className="py-2 font-mono uppercase text-emerald-400">{log.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
