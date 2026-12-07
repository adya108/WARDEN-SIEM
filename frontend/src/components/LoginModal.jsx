import React, { useState } from 'react';
import { ShieldAlert, Lock, User, AlertCircle, Terminal } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export function LoginModal() {
  const { login } = useAuth();
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('WardenAdmin#2026');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await login(username, password);
    } catch (err) {
      setError(err.message || 'Authentication failed');
    } finally {
      setSubmitting(false);
    }
  };

  const quickSelect = (u, p) => {
    setUsername(u);
    setPassword(p);
    setError('');
  };

  return (
    <div className="min-h-screen flex items-center justify-center p-4">
      <div className="w-full max-w-md cyber-panel p-7 shadow-neon-strong border-cyan-500/30">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-cyan-400 to-blue-600 flex items-center justify-center shadow-neon">
            <ShieldAlert className="w-6 h-6 text-slate-950" />
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-wider text-white">WARDEN</h1>
            <p className="text-xs font-mono text-cyan-400">
              Windows Activity &amp; Real-time Detection Engine
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">SOC Username</label>
            <div className="relative">
              <User className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="cyber-input w-full pl-9"
                placeholder="Enter username"
                required
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="cyber-input w-full pl-9"
                placeholder="Enter password"
                required
              />
            </div>
          </div>

          {error && (
            <div className="flex items-center gap-2 p-2.5 rounded-lg bg-red-500/15 border border-red-500/40 text-red-300 text-xs">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <button type="submit" disabled={submitting} className="cyber-btn-primary w-full py-2.5">
            {submitting ? 'Authenticating...' : 'Authenticate to SOC Console'}
          </button>
        </form>

        <div className="mt-6 pt-5 border-t border-[#1a2744]">
          <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-slate-400 mb-2.5">
            <Terminal className="w-3.5 h-3.5 text-cyan-400" />
            <span>Demo Lab Accounts (RBAC)</span>
          </div>
          <div className="grid grid-cols-3 gap-2 text-xs">
            <button
              type="button"
              onClick={() => quickSelect('admin', 'WardenAdmin#2026')}
              className="cyber-btn-secondary py-1.5 px-2 text-xs"
            >
              Admin
            </button>
            <button
              type="button"
              onClick={() => quickSelect('analyst', 'WardenAnalyst#2026')}
              className="cyber-btn-secondary py-1.5 px-2 text-xs"
            >
              SOC Analyst
            </button>
            <button
              type="button"
              onClick={() => quickSelect('viewer', 'WardenViewer#2026')}
              className="cyber-btn-secondary py-1.5 px-2 text-xs"
            >
              Viewer
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
