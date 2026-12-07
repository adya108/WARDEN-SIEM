import React, { useState } from 'react';
import {
  LayoutDashboard,
  ScrollText,
  Radar,
  Bell,
  Siren,
  Globe,
  FileBarChart2,
  Settings,
  Shield,
  LogOut,
  Menu,
  X,
  Activity,
  UserCheck,
  Crosshair,
  Terminal,
  Cpu,
  Sliders,
  FlaskConical,
  BookOpenCheck,
  Wifi,
  WifiOff,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useRealtime } from '../context/RealtimeContext';
import { DataModeBadge } from './DataModeBadge';
import { NotificationDropdown } from './NotificationDropdown';

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'events', label: 'Security Events', icon: ScrollText },
  { id: 'detection', label: 'Threat Detection', icon: Radar },
  { id: 'rule-lifecycle', label: 'Rule Lifecycle', icon: Sliders },
  { id: 'simulation', label: 'Attack Simulation', icon: FlaskConical },
  { id: 'playbooks', label: 'Playbooks', icon: BookOpenCheck },
  { id: 'mitre', label: 'MITRE ATT&CK', icon: Crosshair },
  { id: 'hunting', label: 'Threat Hunting', icon: Terminal },
  { id: 'alerts', label: 'Security Alerts', icon: Siren },
  { id: 'incidents', label: 'Incident Management', icon: Shield },
  { id: 'endpoints', label: 'Endpoint Assets', icon: Cpu },
  { id: 'intel', label: 'Threat Intelligence', icon: Globe },
  { id: 'reports', label: 'Reports', icon: FileBarChart2 },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export function Layout({
  activeTab,
  onTabChange,
  splunkStatus,
  notifications = [],
  children,
}) {
  const { user, logout } = useAuth();
  const realtime = useRealtime();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);

  const unreadCount = notifications.filter((n) => n.status === 'new').length;
  const connState = realtime?.connectionState || 'DISCONNECTED';

  return (
    <div className="min-h-screen flex flex-col lg:flex-row">
      {/* Mobile Sidebar Backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 bg-black/60 z-30 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Left Sidebar */}
      <aside
        className={`fixed lg:static inset-y-0 left-0 z-40 w-64 bg-[#070c18]/95 border-r border-[#1a2744] flex flex-col transition-transform duration-200 ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        }`}
      >
        <div className="h-16 px-5 flex items-center justify-between border-b border-[#1a2744]">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-cyan-400 to-blue-600 flex items-center justify-center shadow-neon">
              <Shield className="w-4 h-4 text-slate-950" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-wider text-white">WARDEN</div>
              <div className="text-[10px] font-mono text-cyan-400">SOC SIEM v2.0</div>
            </div>
          </div>
          <button
            className="lg:hidden text-slate-400 hover:text-white"
            onClick={() => setSidebarOpen(false)}
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => {
                  onTabChange(item.id);
                  setSidebarOpen(false);
                }}
                className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-lg text-sm font-medium transition-all ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40 shadow-neon'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-[#111b33]/70 border border-transparent'
                }`}
              >
                <span className="flex items-center gap-3">
                  <Icon className={`w-4 h-4 ${active ? 'text-cyan-400' : 'text-slate-400'}`} />
                  {item.label}
                </span>
                {item.id === 'alerts' && unreadCount > 0 && (
                  <span className="px-1.5 py-0.5 text-[10px] font-mono rounded-full bg-red-500/25 text-red-300 border border-red-500/40">
                    {unreadCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-[#1a2744] text-xs text-slate-400 space-y-1.5">
          <div className="flex items-center justify-between">
            <span>Architecture</span>
            <span className="font-mono text-cyan-400">UF → Splunk → API</span>
          </div>
          <div className="flex items-center justify-between">
            <span>Telemetry</span>
            <span className="font-mono text-slate-200">WinSec + Sysmon</span>
          </div>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar */}
        <header className="h-16 px-4 lg:px-6 bg-[#070c18]/90 backdrop-blur-md border-b border-[#1a2744] flex items-center justify-between gap-4 sticky top-0 z-20">
          <div className="flex items-center gap-3">
            <button
              className="lg:hidden p-2 rounded-lg bg-[#111b33] text-slate-200"
              onClick={() => setSidebarOpen(true)}
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="hidden sm:flex items-center gap-2.5">
              <span className="text-sm font-bold tracking-wider text-white">WARDEN</span>
              <span className="text-slate-600">|</span>
              <span className="text-xs font-mono text-slate-400">
                Windows Activity &amp; Real-time Detection Engine
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {/* Real-Time Stream Status */}
            <div
              title={
                realtime?.lastSplunkSyncAt
                  ? `Last Splunk Sync: ${realtime.lastSplunkSyncAt}`
                  : 'WebSocket Telemetry Stream Status'
              }
              className={`hidden md:flex items-center gap-1.5 px-3 py-1 rounded-full border text-xs font-mono ${
                connState === 'LIVE'
                  ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                  : connState === 'SIMULATED'
                  ? 'bg-cyan-500/10 border-cyan-500/30 text-cyan-300'
                  : 'bg-slate-800/70 border-slate-600 text-slate-400'
              }`}
            >
              {connState === 'DISCONNECTED' ? (
                <WifiOff className="w-3.5 h-3.5" />
              ) : (
                <Wifi className="w-3.5 h-3.5 animate-pulse" />
              )}
              <span>WS: {connState}</span>
            </div>

            <DataModeBadge
              mode={splunkStatus?.mode}
              connected={splunkStatus?.connected}
            />

            {/* Notifications */}
            <NotificationDropdown
              open={notifOpen}
              onToggle={() => {
                setNotifOpen((v) => !v);
                setProfileOpen(false);
              }}
              liveNotifications={realtime?.notifications || []}
              alertNotifications={notifications}
              unreadCount={realtime?.unreadCount || 0}
              onMarkAllRead={realtime?.markAllRead}
              onNavigateAlerts={() => {
                setNotifOpen(false);
                onTabChange('alerts');
              }}
            />

            {/* Analyst Profile */}
            <div className="relative">
              <button
                onClick={() => {
                  setProfileOpen((v) => !v);
                  setNotifOpen(false);
                }}
                className="flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-[#10192e] border border-[#1f2f52] hover:border-cyan-500/40 transition"
              >
                <div className="w-6 h-6 rounded-full bg-cyan-500/20 border border-cyan-500/50 flex items-center justify-center text-cyan-300">
                  <UserCheck className="w-3.5 h-3.5" />
                </div>
                <div className="hidden sm:block text-left">
                  <div className="text-xs font-semibold text-slate-100 leading-none">{user?.username}</div>
                  <div className="text-[10px] font-mono text-cyan-400 uppercase mt-0.5">{user?.role}</div>
                </div>
              </button>

              {profileOpen && (
                <div className="absolute right-0 mt-2 w-56 cyber-panel shadow-neon-strong p-3 z-50">
                  <div className="pb-2 mb-2 border-b border-[#1a2744]">
                    <p className="text-xs font-semibold text-white">{user?.full_name}</p>
                    <p className="text-[11px] text-slate-400">{user?.email}</p>
                  </div>
                  <button
                    onClick={logout}
                    className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-xs text-red-300 hover:bg-red-500/15 transition"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                    Sign Out
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        {/* Page Body */}
        <main className="flex-1 p-4 lg:p-6 overflow-x-hidden">{children}</main>
      </div>
    </div>
  );
}
