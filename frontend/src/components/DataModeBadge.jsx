import React from 'react';
import { Cloud, FlaskConical } from 'lucide-react';

export function DataModeBadge({ mode, connected }) {
  const isLive = mode === 'splunk_live' && connected;
  if (isLive) {
    return (
      <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-emerald-500/15 text-emerald-300 border border-emerald-500/40">
        <Cloud className="w-3.5 h-3.5" />
        SPLUNK CLOUD LIVE
      </span>
    );
  }
  return (
    <span
      title="Splunk Cloud credentials are not configured; operating with synthetic Windows/Sysmon demo telemetry."
      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-amber-500/15 text-amber-300 border border-amber-500/40"
    >
      <FlaskConical className="w-3.5 h-3.5" />
      DEMO / SIMULATED DATA
    </span>
  );
}

export function SourceTag({ dataSource }) {
  if (dataSource === 'splunk_live') {
    return (
      <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
        SPLUNK LIVE
      </span>
    );
  }
  return (
    <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono bg-amber-500/10 text-amber-300 border border-amber-500/30">
      SIMULATED
    </span>
  );
}
