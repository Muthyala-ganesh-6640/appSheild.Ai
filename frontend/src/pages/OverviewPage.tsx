import React, { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertOctagon,
  ArrowRight,
  BellRing,
  CheckCircle2,
  Globe,
  Play,
  Plus,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { api, extractApiError } from '../services/api';
import type { DashboardSummary, DashboardTrends } from '../types';
import { ScoreGauge } from '../components/ScoreGauge';
import { SeverityBadge, StatusBadge } from '../components/Badges';
import {
  CheckDistributionChart,
  ScanActivityChart,
  SecurityScoreTrendChart,
  SeverityBarChart,
  WebsiteComparisonChart,
} from '../charts/DashboardCharts';

export const OverviewPage: React.FC = () => {
  const navigate = useNavigate();
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [trends, setTrends] = useState<DashboardTrends | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [scanningId, setScanningId] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    try {
      const [sumRes, trRes] = await Promise.all([
        api.get<DashboardSummary>('/dashboard/summary'),
        api.get<DashboardTrends>('/dashboard/trends'),
      ]);
      setSummary(sumRes.data);
      setTrends(trRes.data);
      setError('');
    } catch (err) {
      setError(extractApiError(err, 'Failed to load dashboard data.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleQuickScan = async (websiteId: string) => {
    setScanningId(websiteId);
    try {
      const res = await api.post(`/scans/${websiteId}?sync=true`);
      navigate(`/scans?scanId=${res.data.id}`);
    } catch (err) {
      setError(extractApiError(err, 'Could not start scan.'));
    } finally {
      setScanningId(null);
    }
  };

  if (loading) {
    return <div className="py-20 text-center text-sm text-slate-400">Loading AppShield AI security telemetry...</div>;
  }

  const isFreshAccount = summary && summary.total_websites === 0;
  const isDemo = Boolean(summary?.is_demo);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-bold tracking-tight text-white">Security Overview</h1>
            {isDemo && (
              <span className="rounded-full border border-purple-500/40 bg-purple-500/15 px-3 py-0.5 text-xs font-semibold text-purple-300">
                Simulated Sample Data
              </span>
            )}
          </div>
          <p className="text-sm text-slate-400">
            {isDemo
              ? 'Illustrative demo posture metrics from isolated simulated sample scans'
              : 'Real-time posture metrics derived strictly from verified website assessments'}
          </p>
        </div>
        <div className="flex items-center gap-3">
          {!isDemo && (
            <Link
              to="/websites"
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-purple-600 px-4 py-2 text-sm font-semibold text-white shadow-lg shadow-cyan-500/20 transition hover:brightness-110"
            >
              <Plus className="h-4 w-4" aria-hidden="true" />
              Add Website
            </Link>
          )}
        </div>
      </div>

      {error && (
        <div role="alert" className="rounded-xl border border-red-500/40 bg-red-500/10 p-3.5 text-sm text-red-300">
          {error}
        </div>
      )}

      {isFreshAccount ? (
        <section className="cyber-card border-cyan-500/30 p-8 text-center">
          <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-cyan-500/15 text-cyan-400">
            <Globe className="h-7 w-7" aria-hidden="true" />
          </div>
          <h2 className="text-xl font-semibold text-white">Welcome to AppShield AI</h2>
          <p className="mx-auto mt-2 max-w-xl text-sm text-slate-400">
            Your workspace has no registered websites yet. To maintain strict authorization and prevent unauthorized
            scanning, follow these steps to run your first assessment:
          </p>
          <ol className="mx-auto mt-5 grid max-w-2xl gap-3 text-left text-sm sm:grid-cols-3">
            <li className="rounded-xl border border-slate-800 bg-[#080D1B] p-4">
              <span className="text-xs font-bold uppercase text-cyan-400">Step 1</span>
              <p className="mt-1 font-medium text-white">Register a Domain</p>
              <p className="mt-1 text-xs text-slate-400">Add a domain you own or are authorized to assess.</p>
            </li>
            <li className="rounded-xl border border-slate-800 bg-[#080D1B] p-4">
              <span className="text-xs font-bold uppercase text-purple-400">Step 2</span>
              <p className="mt-1 font-medium text-white">Verify Ownership</p>
              <p className="mt-1 text-xs text-slate-400">Publish the generated DNS TXT token or .well-known file.</p>
            </li>
            <li className="rounded-xl border border-slate-800 bg-[#080D1B] p-4">
              <span className="text-xs font-bold uppercase text-emerald-400">Step 3</span>
              <p className="mt-1 font-medium text-white">Run Security Scan</p>
              <p className="mt-1 text-xs text-slate-400">Inspect SSL, headers, cookies, HTTP config, and DNS.</p>
            </li>
          </ol>
          <Link
            to="/websites"
            className="mt-6 inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-purple-600 px-5 py-2.5 text-sm font-semibold text-white"
          >
            Add Your First Website <ArrowRight className="h-4 w-4" aria-hidden="true" />
          </Link>
        </section>
      ) : (
        <>
          {/* 6 KPI Cards */}
          <section aria-label="Key security indicators" className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-6">
            <div className="cyber-card p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Total Websites</span>
                <Globe className="h-4 w-4 text-cyan-400" aria-hidden="true" />
              </div>
              <p className="mt-2 text-2xl font-bold text-white">{summary?.total_websites ?? 0}</p>
            </div>
            <div className="cyber-card p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Verified Websites</span>
                <ShieldCheck className="h-4 w-4 text-emerald-400" aria-hidden="true" />
              </div>
              <p className="mt-2 text-2xl font-bold text-emerald-400">{summary?.verified_websites ?? 0}</p>
            </div>
            <div className="cyber-card p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Total Security Scans</span>
                <Activity className="h-4 w-4 text-purple-400" aria-hidden="true" />
              </div>
              <p className="mt-2 text-2xl font-bold text-white">{summary?.total_scans ?? 0}</p>
            </div>
            <div className="cyber-card p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Avg Security Score</span>
                <CheckCircle2 className="h-4 w-4 text-cyan-400" aria-hidden="true" />
              </div>
              <p className="mt-2 text-2xl font-bold text-cyan-300">
                {summary?.average_security_score !== null && summary?.average_security_score !== undefined
                  ? `${summary.average_security_score}/100`
                  : '—'}
              </p>
            </div>
            <div className="cyber-card p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Critical / High / Med</span>
                <AlertOctagon className="h-4 w-4 text-red-400" aria-hidden="true" />
              </div>
              <p className="mt-2 text-2xl font-bold text-red-400">
                {summary?.critical_issues ?? 0}
                <span className="ml-1.5 text-sm font-semibold text-orange-400">/ {summary?.high_issues ?? 0}</span>
                <span className="ml-1.5 text-sm font-semibold text-amber-300">/ {summary?.medium_issues ?? 0}</span>
              </p>
            </div>
            <div className="cyber-card p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Open Alerts</span>
                <BellRing className="h-4 w-4 text-amber-400" aria-hidden="true" />
              </div>
              <p className="mt-2 text-2xl font-bold text-amber-400">{summary?.open_alerts ?? 0}</p>
            </div>
          </section>

          {/* Average Score Gauge + Trend + Recommendations */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="cyber-card flex flex-col items-center justify-center p-6 lg:col-span-3">
              <h2 className="mb-3 text-sm font-semibold text-slate-200">Fleet Average Score</h2>
              <ScoreGauge
                score={summary?.average_security_score ?? null}
                grade={
                  summary?.average_security_score !== null && summary?.average_security_score !== undefined
                    ? summary.average_security_score >= 90
                      ? 'Excellent'
                      : summary.average_security_score >= 75
                      ? 'Good'
                      : summary.average_security_score >= 50
                      ? 'Needs Improvement'
                      : 'At Risk'
                    : 'Not Scanned'
                }
              />
            </div>

            <div className="cyber-card p-6 lg:col-span-5">
              <h2 className="mb-3 text-sm font-semibold text-slate-200">Security Score Trend</h2>
              <SecurityScoreTrendChart data={trends?.score_trend || []} />
            </div>

            <div className="cyber-card p-6 lg:col-span-4">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-200">
                  <Sparkles className="h-4 w-4 text-purple-400" aria-hidden="true" />
                  Top Recommendations
                </h2>
                <Link to="/advisor" className="text-xs font-medium text-cyan-400 hover:text-cyan-300">
                  Ask AI
                </Link>
              </div>
              {summary?.recommendations.length ? (
                <ul className="space-y-2.5 text-xs text-slate-300">
                  {summary.recommendations.map((rec, i) => (
                    <li key={i} className="rounded-xl border border-slate-800 bg-[#080D1B] p-3">
                      {rec}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-sm text-slate-400">Run a scan on a verified website to receive evidence-based recommendations.</p>
              )}
            </div>
          </div>

          {/* Visualizations Row */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2 xl:grid-cols-4">
            <div className="cyber-card p-5">
              <h2 className="mb-3 text-sm font-semibold text-slate-200">Vulnerabilities by Severity</h2>
              <SeverityBarChart data={trends?.vulnerabilities_by_severity || []} />
            </div>
            <div className="cyber-card p-5">
              <h2 className="mb-3 text-sm font-semibold text-slate-200">Check Distribution</h2>
              <CheckDistributionChart data={trends?.check_distribution || []} />
            </div>
            <div className="cyber-card p-5">
              <h2 className="mb-3 text-sm font-semibold text-slate-200">Website Security Comparison</h2>
              <WebsiteComparisonChart data={trends?.website_comparison || []} />
            </div>
            <div className="cyber-card p-5">
              <h2 className="mb-3 text-sm font-semibold text-slate-200">Scan Activity Over Time</h2>
              <ScanActivityChart data={trends?.scan_activity || []} />
            </div>
          </div>

          {/* Website Overview + Recent Scans & Alerts */}
          <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
            <div className="cyber-card p-6 xl:col-span-6">
              <div className="mb-4 flex items-center justify-between">
                <h2 className="text-base font-semibold text-white">Website Security Overview</h2>
                <Link to="/websites" className="text-xs font-medium text-cyan-400 hover:text-cyan-300">
                  Manage all
                </Link>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-slate-800 text-xs uppercase text-slate-400">
                      <th scope="col" className="pb-2">Domain</th>
                      <th scope="col" className="pb-2">Status</th>
                      <th scope="col" className="pb-2">Score</th>
                      <th scope="col" className="pb-2 text-right">Quick Scan</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {summary?.website_overview.map((w) => (
                      <tr key={w.website_id}>
                        <td className="py-3 font-medium text-slate-200">{w.domain}</td>
                        <td className="py-3">
                          <StatusBadge status={w.verification_status} />
                        </td>
                        <td className="py-3 font-semibold text-cyan-300">
                          {w.latest_score !== null ? `${w.latest_score}/100` : '—'}
                        </td>
                        <td className="py-3 text-right">
                          {w.verification_status === 'verified' || isDemo ? (
                            isDemo ? (
                              <Link to="/scans" className="text-xs font-semibold text-purple-300 hover:underline">
                                View Simulated
                              </Link>
                            ) : (
                              <button
                                type="button"
                                disabled={scanningId === w.website_id}
                                onClick={() => handleQuickScan(w.website_id)}
                                className="inline-flex items-center gap-1 rounded-lg bg-cyan-500/15 px-2.5 py-1 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/25 disabled:opacity-50"
                              >
                                <Play className="h-3 w-3" aria-hidden="true" />
                                {scanningId === w.website_id ? 'Scanning...' : 'Scan'}
                              </button>
                            )
                          ) : (
                            <Link to="/websites" className="text-xs text-amber-400 hover:underline">
                              Verify first
                            </Link>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="space-y-6 xl:col-span-6">
              <div className="cyber-card p-6">
                <div className="mb-3 flex items-center justify-between">
                  <h2 className="text-base font-semibold text-white">Recent Scans</h2>
                  <Link to="/history" className="text-xs text-cyan-400 hover:underline">View history</Link>
                </div>
                {summary?.recent_scans.length ? (
                  <ul className="space-y-2 text-sm">
                    {summary.recent_scans.map((s) => (
                      <li key={s.id} className="flex items-center justify-between rounded-xl border border-slate-800 bg-[#080D1B] px-3.5 py-2.5">
                        <div>
                          <Link to={`/scans?scanId=${s.id}`} className="font-medium text-white hover:text-cyan-400">
                            {s.domain} <span className="text-xs text-slate-500">#{s.id}</span>
                          </Link>
                          <p className="text-xs text-slate-400">{new Date(s.started_at).toLocaleString()}</p>
                        </div>
                        <div className="flex items-center gap-3">
                          {s.security_score !== null && <span className="text-sm font-bold text-cyan-300">{s.security_score}</span>}
                          <StatusBadge status={s.status} />
                        </div>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-sm text-slate-400">No scans executed yet.</p>
                )}
              </div>

              <div className="cyber-card p-6">
                <div className="mb-3 flex items-center justify-between">
                  <h2 className="text-base font-semibold text-white">Recent Alerts</h2>
                  <Link to="/alerts" className="text-xs text-cyan-400 hover:underline">View all alerts</Link>
                </div>
                {summary?.recent_alerts.length ? (
                  <ul className="space-y-2 text-sm">
                    {summary.recent_alerts.map((a) => (
                      <li key={a.id} className="flex items-start justify-between gap-3 rounded-xl border border-slate-800 bg-[#080D1B] px-3.5 py-2.5">
                        <div>
                          <p className="font-medium text-slate-200">{a.title}</p>
                          <p className="text-xs text-slate-400">{a.message}</p>
                        </div>
                        <SeverityBadge severity={a.severity} />
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-sm text-slate-400">No active alerts.</p>
                )}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
