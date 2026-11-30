import React, { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Bot, Download, FileJson, Lock, Play, Shield } from 'lucide-react';
import { api, extractApiError } from '../services/api';
import type { Scan, ScanDetail, Website } from '../types';
import { ScoreGauge } from '../components/ScoreGauge';
import { SeverityBadge, StatusBadge } from '../components/Badges';

import { useAuth } from '../context/AuthContext';

export const ScansPage: React.FC = () => {
  const { user } = useAuth();
  const isDemo = Boolean(user?.is_demo);
  const [searchParams, setSearchParams] = useSearchParams();
  const scanIdParam = searchParams.get('scanId');

  const [websites, setWebsites] = useState<Website[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [selectedScan, setSelectedScan] = useState<ScanDetail | null>(null);
  const [selectedSiteId, setSelectedSiteId] = useState<string>('');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState('');

  const loadScanDetail = useCallback(async (id: string) => {
    try {
      const res = await api.get<ScanDetail>(`/scans/${id}`);
      setSelectedScan(res.data);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load scan details.'));
    }
  }, []);

  const loadList = useCallback(async () => {
    try {
      const [wRes, sRes] = await Promise.all([
        api.get<Website[]>('/websites'),
        api.get<{ items: Scan[] }>('/scans?page_size=25'),
      ]);
      setWebsites(wRes.data);
      setScans(sRes.data.items);
      const verified = wRes.data.find((w) => w.verification_status === 'verified');
      if (verified && !selectedSiteId) setSelectedSiteId(verified.id);

      const targetId = scanIdParam || sRes.data.items[0]?.id;
      if (targetId) await loadScanDetail(targetId);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load security scans.'));
    }
  }, [loadScanDetail, scanIdParam, selectedSiteId]);

  useEffect(() => {
    loadList();
  }, [loadList]);

  const handleTriggerScan = async () => {
    if (!selectedSiteId) return;
    setRunning(true);
    setError('');
    try {
      const res = await api.post<Scan>(`/scans/${selectedSiteId}?sync=true`);
      setSearchParams({ scanId: String(res.data.id) });
      await loadList();
      await loadScanDetail(res.data.id);
    } catch (err) {
      setError(extractApiError(err, 'Scan execution failed.'));
    } finally {
      setRunning(false);
    }
  };

  const verifiedSites = websites.filter((w) => w.verification_status === 'verified');
  const summary = selectedScan?.summary_data || {};
  const ssl = summary.ssl || {};
  const headersList: any[] = summary.headers || [];
  const dns = summary.dns || {};
  const cookiesList: any[] = summary.cookies || [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Scans</h1>
          <p className="text-sm text-slate-400">
            Run passive SSL/TLS, security header, cookie, HTTP configuration, and DNS checks
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            aria-label="Select verified website to scan"
            value={selectedSiteId}
            onChange={(e) => setSelectedSiteId(e.target.value)}
            className="rounded-xl border border-slate-700 bg-[#0D152B] px-3 py-2 text-sm text-slate-100"
          >
            <option value="">Select verified domain...</option>
            {verifiedSites.map((w) => (
              <option key={w.id} value={w.id}>
                {w.domain}
              </option>
            ))}
          </select>
          <button
            type="button"
            disabled={!selectedSiteId || running || isDemo}
            title={isDemo ? 'Live scanning is disabled in Demo Mode' : 'Run Security Scan'}
            onClick={handleTriggerScan}
            className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-purple-600 px-4 py-2 text-sm font-semibold text-white disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Play className="h-4 w-4" aria-hidden="true" />
            {isDemo ? 'Simulated Scans Only' : running ? 'Running Scan...' : 'Run Security Scan'}
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="rounded-xl border border-red-500/40 bg-red-500/10 p-3.5 text-sm text-red-300">
          {error}
        </div>
      )}

      {scans.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {scans.slice(0, 8).map((s) => (
            <button
              key={s.id}
              type="button"
              onClick={() => {
                setSearchParams({ scanId: String(s.id) });
                loadScanDetail(s.id);
              }}
              className={`rounded-xl border px-3 py-1.5 text-xs font-medium transition ${
                selectedScan?.id === s.id
                  ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-300'
                  : 'border-slate-800 bg-[#0D152B] text-slate-400 hover:text-white'
              }`}
            >
              {s.website_domain} #{s.id} ({s.security_score ?? '—'})
            </button>
          ))}
        </div>
      )}

      {!selectedScan ? (
        <div className="cyber-card p-10 text-center">
          <Shield className="mx-auto mb-3 h-10 w-10 text-cyan-400" aria-hidden="true" />
          <p className="text-base font-medium text-white">No scan selected</p>
          <p className="mt-1 text-sm text-slate-400">Verify a website under My Websites and run your first assessment.</p>
        </div>
      ) : (
        <div className="space-y-6">
          {/* Top Score + Category Breakdown */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="cyber-card flex flex-col items-center justify-center p-6 lg:col-span-4">
              <p className="mb-1 text-xs uppercase tracking-wider text-slate-400">
                {selectedScan.website_domain} — Scan #{selectedScan.id}
              </p>
              <ScoreGauge
                score={selectedScan.security_score}
                grade={selectedScan.score_grade}
                coverage={selectedScan.coverage_percentage}
                size={164}
              />
              {selectedScan.coverage_percentage !== null && selectedScan.coverage_percentage < 100 && (
                <p className="mt-3 text-center text-xs text-amber-300">
                  Incomplete assessment ({selectedScan.coverage_percentage}% coverage). Unchecked items were awarded 0 points.
                </p>
              )}
              <div className="mt-4 flex flex-wrap justify-center gap-2">
                <Link
                  to={`/advisor?scanId=${selectedScan.id}&websiteId=${selectedScan.website_id}`}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-purple-500/40 bg-purple-500/15 px-3 py-1.5 text-xs font-semibold text-purple-300 hover:bg-purple-500/25"
                >
                  <Bot className="h-3.5 w-3.5" aria-hidden="true" />
                  Explain with AI
                </Link>
                <Link
                  to="/reports"
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:bg-slate-700"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  Reports
                </Link>
              </div>
            </div>

            <div className="cyber-card p-6 lg:col-span-8">
              <h2 className="mb-4 text-base font-semibold text-white">Weighted Category Breakdown (100 Points)</h2>
              <div className="space-y-3">
                {Object.entries(selectedScan.category_scores || {}).map(([key, cat]) => (
                  <div key={key} className="rounded-xl border border-slate-800 bg-[#080D1B] p-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
                      <span className="font-medium text-white">
                        {cat.label} <span className="text-xs text-slate-400">({cat.target_weight} pts weight)</span>
                      </span>
                      <span className="font-semibold text-cyan-300">
                        {cat.percentage !== null ? `${cat.percentage}%` : 'Skipped (N/A)'}
                      </span>
                    </div>
                    <div className="mt-2 h-2 overflow-hidden rounded-full bg-slate-800">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-purple-500"
                        style={{ width: `${cat.percentage ?? 0}%` }}
                      />
                    </div>
                    <div className="mt-2 flex flex-wrap gap-3 text-xs text-slate-400">
                      <span className="text-emerald-400">Passed: {cat.passed}</span>
                      <span className="text-amber-400">Warnings: {cat.warning}</span>
                      <span className="text-red-400">Failed: {cat.failed}</span>
                      <span>Skipped: {cat.skipped}</span>
                      <span>Unknown: {cat.unknown}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Scan Comparison vs Previous */}
          {selectedScan.comparison && (
            <div className="cyber-card border-purple-500/30 p-5">
              <h2 className="text-sm font-semibold text-white">
                Changes Since Previous Scan (#{selectedScan.comparison.previous_scan_id})
              </h2>
              <div className="mt-2 flex flex-wrap gap-4 text-xs text-slate-300">
                <span>
                  Score Delta:{' '}
                  <strong className={selectedScan.comparison.score_delta >= 0 ? 'text-emerald-400' : 'text-red-400'}>
                    {selectedScan.comparison.score_delta > 0 ? '+' : ''}
                    {selectedScan.comparison.score_delta ?? 0}
                  </strong>
                </span>
                <span>New Issues: {(selectedScan.comparison.newly_introduced_issues || []).length}</span>
                <span>Resolved Issues: {(selectedScan.comparison.resolved_issues || []).length}</span>
                <span>Header Changes: {(selectedScan.comparison.header_changes || []).length}</span>
                <span>Certificate Changed: {selectedScan.comparison.certificate_changed ? 'Yes' : 'No'}</span>
              </div>
            </div>
          )}

          {/* SSL + DNS + Cookies Grid */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
            <div className="cyber-card p-5">
              <h2 className="mb-3 flex items-center gap-2 text-base font-semibold text-white">
                <Lock className="h-4 w-4 text-cyan-400" aria-hidden="true" />
                SSL/TLS Certificate
              </h2>
              <dl className="space-y-2 text-xs">
                <div className="flex justify-between gap-2"><dt className="text-slate-400">HTTPS Available</dt><dd className="font-medium text-white">{String(ssl.https_available ?? 'Unknown')}</dd></div>
                <div className="flex justify-between gap-2"><dt className="text-slate-400">TLS Version</dt><dd className="font-medium text-cyan-300">{ssl.tls_version || 'N/A'}</dd></div>
                <div className="flex justify-between gap-2"><dt className="text-slate-400">Chain Valid</dt><dd className="font-medium text-white">{String(ssl.chain_valid ?? false)}</dd></div>
                <div className="flex justify-between gap-2"><dt className="text-slate-400">Hostname Matched</dt><dd className="font-medium text-white">{String(ssl.hostname_matched ?? false)}</dd></div>
                <div className="flex justify-between gap-2"><dt className="text-slate-400">Days Until Expiry</dt><dd className="font-medium text-amber-300">{ssl.days_until_expiry ?? 'N/A'}</dd></div>
                <div><dt className="text-slate-400">Issuer</dt><dd className="mt-0.5 break-all text-slate-200">{ssl.issuer || 'N/A'}</dd></div>
              </dl>
            </div>

            <div className="cyber-card p-5">
              <h2 className="mb-3 text-base font-semibold text-white">DNS Security Records</h2>
              <dl className="space-y-2 text-xs">
                <div><dt className="text-slate-400">A / AAAA Records</dt><dd className="mt-0.5 font-mono text-slate-200">{[...(dns.A || []), ...(dns.AAAA || [])].join(', ') || 'None'}</dd></div>
                <div><dt className="text-slate-400">MX Records</dt><dd className="mt-0.5 font-mono text-slate-200">{(dns.MX || []).join(', ') || 'None'}</dd></div>
                <div><dt className="text-slate-400">DMARC</dt><dd className="mt-0.5 break-all font-mono text-cyan-300">{(dns.DMARC || []).join(' | ') || 'Not found'}</dd></div>
                <div><dt className="text-slate-400">DKIM</dt><dd className="mt-0.5 break-all font-mono text-slate-300">{(dns.DKIM || []).join(' | ') || 'Not discovered / skipped'}</dd></div>
              </dl>
            </div>

            <div className="cyber-card p-5">
              <h2 className="mb-3 text-base font-semibold text-white">Cookie Security</h2>
              {cookiesList.length === 0 ? (
                <p className="text-xs text-slate-400">
                  No cookies were set in the inspected HTTP response. Missing cookies are not reported as vulnerabilities.
                </p>
              ) : (
                <ul className="space-y-2 text-xs">
                  {cookiesList.map((c, idx) => (
                    <li key={idx} className="rounded-lg border border-slate-800 bg-[#080D1B] p-2.5">
                      <p className="font-semibold text-white">{c.name}</p>
                      <p className="mt-1 text-slate-400">
                        Secure: {c.secure ? 'Yes' : 'No'} | HttpOnly: {c.httponly ? 'Yes' : 'No'} | SameSite: {c.samesite || 'Unset'}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {/* HTTP Security Header Analyzer Table */}
          <div className="cyber-card overflow-hidden">
            <div className="border-b border-slate-800 px-5 py-4">
              <h2 className="text-base font-semibold text-white">HTTP Security Header Analyzer</h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-[#0A1124] uppercase text-slate-400">
                  <tr>
                    <th scope="col" className="px-4 py-3">Header</th>
                    <th scope="col" className="px-4 py-3">Status</th>
                    <th scope="col" className="px-4 py-3">Observed Value</th>
                    <th scope="col" className="px-4 py-3">Why It Matters & Recommended Fix</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {headersList.map((h, i) => (
                    <tr key={i}>
                      <td className="px-4 py-3 font-mono font-semibold text-white">{h.header_name}</td>
                      <td className="px-4 py-3"><StatusBadge status={h.status || (h.present ? 'passed' : 'failed')} /></td>
                      <td className="max-w-xs break-all px-4 py-3 font-mono text-slate-300">{h.current_value || 'Missing'}</td>
                      <td className="px-4 py-3 text-slate-300">
                        <p>{h.why_it_matters}</p>
                        {h.recommended_fix && <p className="mt-1 text-cyan-400">Fix: {h.recommended_fix}</p>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* All Findings */}
          <div className="cyber-card p-6">
            <h2 className="mb-4 text-base font-semibold text-white">All Executed Security Checks ({selectedScan.findings.length})</h2>
            <div className="space-y-3">
              {selectedScan.findings.map((f) => (
                <div key={f.id} className="rounded-xl border border-slate-800 bg-[#080D1B] p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <SeverityBadge severity={f.severity} />
                      <StatusBadge status={f.status} />
                      <h3 className="text-sm font-semibold text-white">{f.title}</h3>
                    </div>
                    <span className="text-xs uppercase tracking-wider text-slate-500">{f.category}</span>
                  </div>
                  <p className="mt-2 text-xs text-slate-300">{f.description}</p>
                  {f.evidence?.security_impact && (
                    <p className="mt-1.5 text-xs text-amber-300">
                      <strong>Security Impact:</strong> {String(f.evidence.security_impact)}
                    </p>
                  )}
                  {f.recommendation && (
                    <p className="mt-2 text-xs text-cyan-300">
                      <strong>Remediation:</strong> {f.recommendation}
                    </p>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
