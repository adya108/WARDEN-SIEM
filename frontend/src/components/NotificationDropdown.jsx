import React from 'react';
import { Bell, CheckCheck } from 'lucide-react';
import { SeverityBadge } from './SeverityBadge';
import { SourceTag } from './DataModeBadge';

export function NotificationDropdown({
  open,
  onToggle,
  liveNotifications = [],
  alertNotifications = [],
  unreadCount = 0,
  onMarkAllRead,
  onNavigateAlerts,
}) {
  const totalUnread = unreadCount + alertNotifications.filter((n) => n.status === 'new').length;

  return (
    <div className="relative">
      <button
        onClick={onToggle}
        className="relative p-2 rounded-lg bg-[#10192e] border border-[#1f2f52] hover:border-cyan-500/40 text-slate-300 hover:text-cyan-300 transition"
        title="SOC Real-Time Notifications"
      >
        <Bell className="w-4 h-4" />
        {totalUnread > 0 && (
          <span className="absolute -top-1 -right-1 min-w-[16px] h-4 px-1 rounded-full bg-red-500 text-[10px] font-bold text-white flex items-center justify-center">
            {totalUnread > 99 ? '99+' : totalUnread}
          </span>
        )}
      </button>

      {open && (
        <div className="absolute right-0 mt-2 w-96 cyber-panel shadow-neon-strong p-3 z-50">
          <div className="flex items-center justify-between pb-2 mb-2 border-b border-[#1a2744]">
            <span className="text-xs font-semibold uppercase tracking-wider text-cyan-300">
              SOC Notifications ({liveNotifications.length + alertNotifications.length})
            </span>
            <div className="flex items-center gap-2">
              {unreadCount > 0 && onMarkAllRead && (
                <button
                  onClick={onMarkAllRead}
                  className="text-[11px] text-slate-400 hover:text-cyan-300 flex items-center gap-1"
                >
                  <CheckCheck className="w-3 h-3" />
                  Mark read
                </button>
              )}
              <button onClick={onNavigateAlerts} className="text-xs text-cyan-400 hover:underline">
                Alerts
              </button>
            </div>
          </div>

          <div className="space-y-2 max-h-80 overflow-y-auto">
            {liveNotifications.map((item) => (
              <button
                key={item.id}
                onClick={onNavigateAlerts}
                className={`w-full text-left p-2 rounded-lg border transition ${
                  item.read
                    ? 'bg-[#0a1020] border-[#1a2744]'
                    : 'bg-cyan-500/10 border-cyan-500/40'
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <span className="text-[10px] font-mono text-cyan-300 uppercase">{item.event}</span>
                  <SourceTag dataSource={item.data?.data_source || 'simulated'} />
                </div>
                <p className="text-xs text-slate-100 line-clamp-1">
                  {item.data?.title || item.data?.description || item.data?.hostname || item.data?.incident_uid || 'SOC telemetry update'}
                </p>
                <p className="text-[10px] font-mono text-slate-400 mt-0.5">
                  {new Date(item.timestamp).toISOString().slice(11, 19)} UTC
                </p>
              </button>
            ))}

            {alertNotifications.slice(0, 6).map((a) => (
              <button
                key={`al-${a.id}`}
                onClick={onNavigateAlerts}
                className="w-full text-left p-2 rounded-lg bg-[#0d1528] hover:bg-[#13203b] border border-[#1a2744] transition"
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <SeverityBadge severity={a.severity} />
                  <span className="text-[10px] font-mono text-slate-400">{a.hostname}</span>
                </div>
                <p className="text-xs text-slate-200 line-clamp-1">{a.title}</p>
              </button>
            ))}

            {liveNotifications.length === 0 && alertNotifications.length === 0 && (
              <p className="text-xs text-slate-400 py-4 text-center">No notifications yet</p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
