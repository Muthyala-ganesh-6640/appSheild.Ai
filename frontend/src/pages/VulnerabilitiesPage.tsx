import React, { useEffect, useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import { api, extractApiError } from '../services/api';
import type { Finding, Scan } from '../types';
import { SeverityBadge, StatusBadge } from '../components/Badges';

interface EnrichedFinding extends Finding {
  domain: string;
}

export const VulnerabilitiesPage: React.FC = () => {
  const [findings, setFindings] = useState<EnrichedFinding[]>([]);
  const [severityFilter, setSeverityFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('issues');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    const load = async () => {
      try {
        const scansRes = await api.get<{ items: Scan[] }>('/scans?status=completed&page_size=20');
        // Keep latest completed scan per website
        const latestBySite = new Map<string, Scan>();
        for (const s of scansRes.data.items) {
          if (!latestBySite.has(s.website_id)) latestBySite.set(s.website_id, s);
        }
        const details = await Promise.all(
          Array.from(latestBySite.values()).map((s) => api.get(`/scans/${s.id}`))
        );
        const all: EnrichedFinding[] = [];
        for (const d of details) {
          const dom = d.data.website_domain || `Site #${d.data.website_id}`;
          for (const f of d.data.findings) {
            all.push({ ...f, domain: dom });
          }
        }
        setFindings(all);
      } catch (err) {
        setError(extractApiError(err, 'Failed to load vulnerabilities.'));
      } finally {
        setLoading(false);
      }
    };
    load();
  }, []);

  const visible = findings.filter((f) => {
    if (statusFilter === 'issues' && !['failed', 'warning'].includes(f.status)) return false;
    if (statusFilter !== 'all' && statusFilter !== 'issues' && f.status !== statusFilter) return false;
    if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
    return true;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Vulnerabilities & Findings</h1>
          <p className="text-sm text-slate-400">Confirmed configuration weaknesses across latest website scans</p>
        </div>

        <div className="flex flex-wrap gap-2">
          <select
            aria-label="Filter by check status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded-xl border border-slate-700 bg-[#0D152B] px-3 py-2 text-xs text-slate-200"
          >
            <option value="issues">Failed & Warnings Only</option>
            <option value="all">All Check Results</option>
            <option value="failed">Failed Only</option>
            <option value="warning">Warnings Only</option>
            <option value="unknown">Unknown / Unchecked</option>
          </select>

          <select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="rounded-xl border border-slate-700 bg-[#0D152B] px-3 py-2 text-xs text-slate-200"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
        </div>
      </div>

      {error && <div role="alert" className="rounded-xl border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">{error}</div>}

      {loading ? (
        <div className="py-16 text-center text-sm text-slate-400">Loading findings...</div>
      ) : visible.length === 0 ? (
        <div className="cyber-card p-10 text-center">
          <ShieldAlert className="mx-auto mb-3 h-10 w-10 text-emerald-400" aria-hidden="true" />
          <p className="text-base font-medium text-white">No matching findings</p>
          <p className="mt-1 text-sm text-slate-400">Adjust filters or run a security scan on a verified website.</p>
        </div>
      ) : (
        <div className="space-y-3">
          {visible.map((f) => (
            <div key={`${f.scan_id}-${f.id}`} className="cyber-card p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2.5">
                  <SeverityBadge severity={f.severity} />
                  <StatusBadge status={f.status} />
                  <h2 className="text-sm font-semibold text-white">{f.title}</h2>
                </div>
                <span className="rounded-lg bg-slate-800 px-2.5 py-1 text-xs font-medium text-cyan-300">
                  {f.domain}
                </span>
              </div>
              <p className="mt-2 text-sm text-slate-300">{f.description}</p>
              {f.recommendation && (
                <p className="mt-2 rounded-lg border border-cyan-500/20 bg-cyan-500/5 p-2.5 text-xs text-cyan-200">
                  <strong>Recommended Fix:</strong> {f.recommendation}
                </p>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
