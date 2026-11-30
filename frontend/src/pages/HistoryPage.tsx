import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { CalendarClock, History, Plus, Trash2 } from 'lucide-react';
import { api, extractApiError } from '../services/api';
import type { Scan, ScanScheduleItem, Website } from '../types';
import { StatusBadge } from '../components/Badges';

import { useAuth } from '../context/AuthContext';

export const HistoryPage: React.FC = () => {
  const { user } = useAuth();
  const isDemo = Boolean(user?.is_demo);
  const [scans, setScans] = useState<Scan[]>([]);
  const [schedules, setSchedules] = useState<ScanScheduleItem[]>([]);
  const [websites, setWebsites] = useState<Website[]>([]);
  const [siteId, setSiteId] = useState<string>('');
  const [frequency, setFrequency] = useState<'daily' | 'weekly' | 'monthly' | 'manual'>('weekly');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadAll = useCallback(async () => {
    try {
      const [sRes, schRes, wRes] = await Promise.all([
        api.get<{ items: Scan[] }>('/scans?page_size=50'),
        api.get<ScanScheduleItem[]>('/schedules'),
        api.get<Website[]>('/websites'),
      ]);
      setScans(sRes.data.items);
      setSchedules(schRes.data);
      setWebsites(wRes.data);
      const firstVerified = wRes.data.find((w) => w.verification_status === 'verified');
      if (firstVerified && !siteId) setSiteId(firstVerified.id);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load scan history & schedules.'));
    } finally {
      setLoading(false);
    }
  }, [siteId]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleSaveSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!siteId) return;
    setError('');
    try {
      await api.post('/schedules', { website_id: siteId, frequency, enabled: frequency !== 'manual' });
      await loadAll();
    } catch (err) {
      setError(extractApiError(err, 'Could not configure schedule.'));
    }
  };

  const toggleSchedule = async (sch: ScanScheduleItem) => {
    try {
      await api.patch(`/schedules/${sch.id}`, { enabled: !sch.enabled });
      await loadAll();
    } catch (err) {
      setError(extractApiError(err, 'Could not update schedule.'));
    }
  };

  const deleteSchedule = async (id: string) => {
    try {
      await api.delete(`/schedules/${id}`);
      await loadAll();
    } catch (err) {
      setError(extractApiError(err, 'Could not delete schedule.'));
    }
  };

  const verifiedWebsites = websites.filter((w) => w.verification_status === 'verified');

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Scan History & Automatic Monitoring</h1>
        <p className="text-sm text-slate-400">Configure recurring daily, weekly, or monthly assessments and review historical runs</p>
      </div>

      {error && <div role="alert" className="rounded-xl border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">{error}</div>}

      {/* Monitoring Schedule Configuration */}
      <section className="cyber-card p-6">
        <h2 className="mb-4 flex items-center gap-2 text-base font-semibold text-white">
          <CalendarClock className="h-4 w-4 text-cyan-400" aria-hidden="true" />
          Automated Monitoring Schedules
        </h2>

        <form onSubmit={handleSaveSchedule} className="mb-5 flex flex-wrap items-end gap-3">
          <div>
            <label htmlFor="sched-site" className="mb-1 block text-xs text-slate-400">Verified Website</label>
            <select
              id="sched-site"
              value={siteId}
              onChange={(e) => setSiteId(e.target.value)}
              className="rounded-xl border border-slate-700 bg-[#080D1B] px-3 py-2 text-sm text-white"
            >
              <option value="">Select verified website...</option>
              {verifiedWebsites.map((w) => (
                <option key={w.id} value={w.id}>{w.domain}</option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="sched-freq" className="mb-1 block text-xs text-slate-400">Frequency</label>
            <select
              id="sched-freq"
              value={frequency}
              onChange={(e) => setFrequency(e.target.value as any)}
              className="rounded-xl border border-slate-700 bg-[#080D1B] px-3 py-2 text-sm text-white"
            >
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
              <option value="monthly">Monthly</option>
              <option value="manual">Manual Only</option>
            </select>
          </div>
          <button
            type="submit"
            disabled={!siteId || isDemo}
            title={isDemo ? 'Read-only in Demo Mode' : 'Save Schedule'}
            className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-cyan-500 to-purple-600 px-4 py-2 text-sm font-semibold text-white disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Plus className="h-4 w-4" aria-hidden="true" />
            {isDemo ? 'Read-Only (Demo)' : 'Save Schedule'}
          </button>
        </form>

        {schedules.length === 0 ? (
          <p className="text-xs text-slate-400">No monitoring schedules configured yet.</p>
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
            {schedules.map((sch) => (
              <div key={sch.id} className="flex items-center justify-between rounded-xl border border-slate-800 bg-[#080D1B] p-4 text-xs">
                <div>
                  <p className="font-semibold text-white">{sch.website_domain}</p>
                  <p className="mt-0.5 capitalize text-cyan-300">{sch.frequency} • {sch.enabled ? 'Enabled' : 'Paused'}</p>
                  <p className="mt-1 text-slate-500">
                    Next: {sch.next_scan_at ? new Date(sch.next_scan_at).toLocaleString() : 'Manual'}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => toggleSchedule(sch)}
                    className="rounded-lg border border-slate-700 px-2.5 py-1 text-slate-200 hover:bg-slate-800"
                  >
                    {sch.enabled ? 'Pause' : 'Resume'}
                  </button>
                  <button
                    type="button"
                    onClick={() => deleteSchedule(sch.id)}
                    aria-label={`Delete schedule for ${sch.website_domain}`}
                    className="rounded-lg p-1.5 text-slate-400 hover:text-red-400"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Scan History Table */}
      <section className="cyber-card overflow-hidden">
        <div className="flex items-center gap-2 border-b border-slate-800 px-5 py-4">
          <History className="h-4 w-4 text-purple-400" aria-hidden="true" />
          <h2 className="text-base font-semibold text-white">Historical Scan Log</h2>
        </div>
        {loading ? (
          <div className="py-12 text-center text-sm text-slate-400">Loading scan history...</div>
        ) : scans.length === 0 ? (
          <div className="py-12 text-center text-sm text-slate-400">No scans recorded yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 bg-[#0A1124] text-xs uppercase text-slate-400">
                <tr>
                  <th scope="col" className="px-4 py-3">Scan ID</th>
                  <th scope="col" className="px-4 py-3">Domain</th>
                  <th scope="col" className="px-4 py-3">Status</th>
                  <th scope="col" className="px-4 py-3">Score</th>
                  <th scope="col" className="px-4 py-3">Coverage</th>
                  <th scope="col" className="px-4 py-3">Started</th>
                  <th scope="col" className="px-4 py-3 text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {scans.map((s) => (
                  <tr key={s.id}>
                    <td className="px-4 py-3 font-mono text-slate-300">#{s.id}</td>
                    <td className="px-4 py-3 font-semibold text-white">{s.website_domain}</td>
                    <td className="px-4 py-3"><StatusBadge status={s.status} /></td>
                    <td className="px-4 py-3 font-bold text-cyan-300">{s.security_score !== null ? `${s.security_score}/100` : '—'}</td>
                    <td className="px-4 py-3 text-slate-300">{s.coverage_percentage !== null ? `${s.coverage_percentage}%` : '—'}</td>
                    <td className="px-4 py-3 text-xs text-slate-400">{new Date(s.started_at).toLocaleString()}</td>
                    <td className="px-4 py-3 text-right">
                      <Link to={`/scans?scanId=${s.id}`} className="text-xs font-semibold text-cyan-400 hover:underline">
                        Inspect
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
