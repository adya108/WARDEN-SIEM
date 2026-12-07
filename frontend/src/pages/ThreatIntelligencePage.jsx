import React, { useEffect, useState } from 'react';
import { Globe, Plus, Search, Trash2, ShieldAlert } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { StatusBadge } from '../components/SeverityBadge';

export function ThreatIntelligencePage() {
  const { user } = useAuth();
  const canModify = user?.role === 'admin' || user?.role === 'soc_analyst';

  const [iocs, setIocs] = useState([]);
  const [lookupInput, setLookupInput] = useState('185.220.101.47');
  const [lookupType, setLookupType] = useState('ip');
  const [lookupResult, setLookupResult] = useState(null);
  const [lookingUp, setLookingUp] = useState(false);

  const [newIoc, setNewIoc] = useState({
    indicator: '',
    ioc_type: 'ip',
    threat_level: 'malicious',
    category: 'Command & Control',
    confidence: 85,
    description: '',
  });
  const [msg, setMsg] = useState('');

  const loadIocs = async () => {
    try {
      const res = await api.listIOCs();
      setIocs(res);
    } catch (err) {
      setMsg(err.message);
    }
  };

  useEffect(() => {
    loadIocs();
  }, []);

  const handleLookup = async (e) => {
    e.preventDefault();
    setLookingUp(true);
    setMsg('');
    try {
      const res = await api.lookupReputation(lookupInput, lookupType);
      setLookupResult(res);
    } catch (err) {
      setMsg(err.message);
    } finally {
      setLookingUp(false);
    }
  };

  const handleAddIoc = async (e) => {
    e.preventDefault();
    try {
      await api.addIOC({
        ...newIoc,
        confidence: Number(newIoc.confidence),
      });
      setNewIoc({
        indicator: '',
        ioc_type: 'ip',
        threat_level: 'malicious',
        category: 'Command & Control',
        confidence: 85,
        description: '',
      });
      setMsg('IOC indicator added to WARDEN watchlist.');
      await loadIocs();
    } catch (err) {
      setMsg(err.message);
    }
  };

  const handleDeleteIoc = async (id) => {
    try {
      await api.deleteIOC(id);
      await loadIocs();
    } catch (err) {
      setMsg(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-white">Threat Intelligence &amp; IOC Management</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Check IP/domain reputation (server-side VirusTotal v3 + local feeds) and manage malicious indicators
        </p>
      </div>

      {msg && (
        <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/40 text-cyan-200 text-xs flex justify-between">
          <span>{msg}</span>
          <button onClick={() => setMsg('')} className="text-cyan-400 hover:underline">
            Dismiss
          </button>
        </div>
      )}

      {/* Reputation Lookup */}
      <div className="cyber-panel p-5 space-y-4">
        <div className="flex items-center gap-2">
          <Globe className="w-4 h-4 text-cyan-400" />
          <h2 className="text-sm font-semibold text-white">IP &amp; Domain Reputation Lookup</h2>
        </div>

        <form onSubmit={handleLookup} className="flex flex-col sm:flex-row gap-3">
          <select
            value={lookupType}
            onChange={(e) => setLookupType(e.target.value)}
            className="cyber-input sm:w-36"
          >
            <option value="ip">IP Address</option>
            <option value="domain">Domain</option>
          </select>
          <input
            value={lookupInput}
            onChange={(e) => setLookupInput(e.target.value)}
            placeholder="Enter IP (e.g. 185.220.101.47) or domain..."
            className="cyber-input flex-1 font-mono"
            required
          />
          <button type="submit" disabled={lookingUp} className="cyber-btn-primary">
            <Search className="w-4 h-4" />
            {lookingUp ? 'Checking...' : 'Check Reputation'}
          </button>
        </form>

        {lookupResult && (
          <div className="p-4 rounded-xl bg-[#0c1427] border border-[#1e2d4d] grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div>
              <div className="text-slate-400 mb-1">Indicator</div>
              <div className="font-mono text-sm font-bold text-white">{lookupResult.indicator}</div>
              <div className="mt-2 flex items-center gap-2">
                <StatusBadge status={lookupResult.threat_level} />
                <span className="font-mono text-cyan-300">Confidence: {lookupResult.confidence}%</span>
              </div>
            </div>
            <div>
              <div className="text-slate-400 mb-1">Category &amp; Telemetry Hits</div>
              <div className="text-slate-100 font-medium">{lookupResult.category}</div>
              <div className="text-slate-400 mt-1">
                Observed in local events:{' '}
                <span className="font-mono text-cyan-300">{lookupResult.observed_in_events}</span>
              </div>
              {lookupResult.local_description && (
                <p className="text-slate-300 mt-1">{lookupResult.local_description}</p>
              )}
            </div>
            <div>
              <div className="text-slate-400 mb-1">VirusTotal API Integration</div>
              {lookupResult.virustotal_enabled ? (
                <pre className="p-2 rounded bg-[#050811] text-[11px] font-mono text-cyan-200 overflow-x-auto">
                  {JSON.stringify(lookupResult.virustotal, null, 2)}
                </pre>
              ) : (
                <p className="text-amber-300">
                  VIRUSTOTAL_API_KEY not configured on backend; evaluated using local IOC feed &amp; telemetry heuristics.
                </p>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Add IOC + IOC Watchlist */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        {canModify && (
          <form onSubmit={handleAddIoc} className="cyber-panel p-5 space-y-3 h-fit">
            <div className="flex items-center gap-2 pb-2 border-b border-[#1a2744]">
              <Plus className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-semibold text-white">Add Threat IOC</h2>
            </div>
            <input
              value={newIoc.indicator}
              onChange={(e) => setNewIoc({ ...newIoc, indicator: e.target.value })}
              placeholder="IP, Domain, or SHA256 Hash"
              className="cyber-input w-full font-mono"
              required
            />
            <div className="grid grid-cols-2 gap-2">
              <select
                value={newIoc.ioc_type}
                onChange={(e) => setNewIoc({ ...newIoc, ioc_type: e.target.value })}
                className="cyber-input"
              >
                <option value="ip">IP</option>
                <option value="domain">Domain</option>
                <option value="hash">Hash</option>
              </select>
              <select
                value={newIoc.threat_level}
                onChange={(e) => setNewIoc({ ...newIoc, threat_level: e.target.value })}
                className="cyber-input"
              >
                <option value="malicious">Malicious</option>
                <option value="suspicious">Suspicious</option>
                <option value="clean">Clean</option>
              </select>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <input
                value={newIoc.category}
                onChange={(e) => setNewIoc({ ...newIoc, category: e.target.value })}
                placeholder="Category"
                className="cyber-input"
                required
              />
              <input
                type="number"
                min={0}
                max={100}
                value={newIoc.confidence}
                onChange={(e) => setNewIoc({ ...newIoc, confidence: e.target.value })}
                placeholder="Confidence %"
                className="cyber-input"
              />
            </div>
            <textarea
              rows={2}
              value={newIoc.description}
              onChange={(e) => setNewIoc({ ...newIoc, description: e.target.value })}
              placeholder="Threat intelligence context..."
              className="cyber-input w-full"
              required
            />
            <button type="submit" className="cyber-btn-primary w-full">
              Add to Watchlist
            </button>
          </form>
        )}

        <div className={`${canModify ? 'xl:col-span-2' : 'xl:col-span-3'} cyber-panel overflow-hidden`}>
          <div className="p-4 border-b border-[#1a2744] flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">Tracked Indicators of Compromise ({iocs.length})</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#080e1d] text-slate-400 border-b border-[#1a2744]">
                <tr>
                  <th className="px-4 py-3">Indicator</th>
                  <th className="px-4 py-3">Type</th>
                  <th className="px-4 py-3">Verdict</th>
                  <th className="px-4 py-3">Category</th>
                  <th className="px-4 py-3">Hits</th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#15203b]">
                {iocs.map((ioc) => (
                  <tr key={ioc.id} className="hover:bg-[#101a32]/70">
                    <td className="px-4 py-3">
                      <div className="font-mono font-semibold text-cyan-300">{ioc.indicator}</div>
                      <div className="text-[11px] text-slate-400 truncate max-w-xs">{ioc.description}</div>
                    </td>
                    <td className="px-4 py-3 font-mono uppercase text-slate-300">{ioc.ioc_type}</td>
                    <td className="px-4 py-3">
                      <StatusBadge status={ioc.threat_level} />
                    </td>
                    <td className="px-4 py-3 text-slate-300">{ioc.category}</td>
                    <td className="px-4 py-3 font-mono text-white">{ioc.hit_count}</td>
                    <td className="px-4 py-3 text-right">
                      {canModify && (
                        <button
                          onClick={() => handleDeleteIoc(ioc.id)}
                          className="p-1.5 rounded text-red-400 hover:bg-red-500/15"
                          title="Remove IOC"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
