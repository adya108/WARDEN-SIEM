import React from 'react';

const SEVERITY_STYLES = {
  critical: 'bg-red-500/15 text-red-400 border-red-500/40',
  high: 'bg-orange-500/15 text-orange-400 border-orange-500/40',
  medium: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  low: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
};

const STATUS_STYLES = {
  new: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  open: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  acknowledged: 'bg-blue-500/15 text-blue-300 border-blue-500/40',
  investigating: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  contained: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/40',
  resolved: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  closed: 'bg-slate-500/20 text-slate-300 border-slate-500/40',
  false_positive: 'bg-slate-600/20 text-slate-400 border-slate-500/30',
  malicious: 'bg-red-500/15 text-red-400 border-red-500/40',
  suspicious: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  clean: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  unknown: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
};

export function SeverityBadge({ severity }) {
  const key = (severity || 'low').toLowerCase();
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-semibold uppercase tracking-wider border ${
        SEVERITY_STYLES[key] || SEVERITY_STYLES.low
      }`}
    >
      {key}
    </span>
  );
}

export function StatusBadge({ status }) {
  const key = (status || 'new').toLowerCase();
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-medium capitalize border ${
        STATUS_STYLES[key] || STATUS_STYLES.new
      }`}
    >
      {key.replace('_', ' ')}
    </span>
  );
}
