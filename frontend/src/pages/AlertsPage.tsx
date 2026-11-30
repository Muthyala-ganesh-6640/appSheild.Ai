import React, { useCallback, useEffect, useState } from 'react';
import { Bell, CheckCheck } from 'lucide-react';
import { api, extractApiError } from '../services/api';
import type { AlertItem } from '../types';
import { SeverityBadge } from '../components/Badges';

export const AlertsPage: React.FC = () => {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadAlerts = useCallback(async () => {
    try {
      const res = await api.get<AlertItem[]>(`/alerts?unread_only=${unreadOnly}`);
      setAlerts(res.data);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load alerts.'));
    } finally {
      setLoading(false);
    }
  }, [unreadOnly]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  const markRead = async (id: string) => {
    try {
      await api.patch(`/alerts/${id}/read`);
      await loadAlerts();
    } catch (err) {
      setError(extractApiError(err, 'Failed to update alert.'));
    }
  };

  const markAllRead = async () => {
    try {
      await api.patch('/alerts/read-all');
      await loadAlerts();
    } catch (err) {
      setError(extractApiError(err, 'Failed to mark all alerts read.'));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Alerts</h1>
          <p className="text-sm text-slate-400">
            Notifications for SSL expiration, score drops, critical findings, configuration drift, and scan failures
          </p>
        </div>
        <div className="flex items-center gap-3">
          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input type="checkbox" checked={unreadOnly} onChange={(e) => setUnreadOnly(e.target.checked)} />
            Unread only
          </label>
          <button
            type="button"
            onClick={markAllRead}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-[#0D152B] px-3.5 py-2 text-xs font-semibold text-slate-200 hover:bg-slate-800"
          >
            <CheckCheck className="h-4 w-4 text-cyan-400" aria-hidden="true" />
            Mark All Read
          </button>
        </div>
      </div>

      {error && <div role="alert" className="rounded-xl border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">{error}</div>}

      {loading ? (
        <div className="py-16 text-center text-sm text-slate-400">Loading alerts...</div>
      ) : alerts.length === 0 ? (
        <div className="cyber-card p-10 text-center">
          <Bell className="mx-auto mb-3 h-10 w-10 text-cyan-400" aria-hidden="true" />
          <p className="text-base font-medium text-white">No alerts to display</p>
          <p className="mt-1 text-sm text-slate-400">Alerts will appear here when meaningful security changes occur.</p>
        </div>
      ) : (
        <div className="space-y-3">
          {alerts.map((a) => (
            <div
              key={a.id}
              className={`cyber-card flex flex-wrap items-start justify-between gap-4 p-5 ${
                a.is_read ? 'opacity-75' : 'border-cyan-500/40'
              }`}
            >
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2.5">
                  <SeverityBadge severity={a.severity} />
                  {!a.is_read && <span className="rounded-full bg-cyan-500/20 px-2 py-0.5 text-[11px] font-semibold text-cyan-300">Unread</span>}
                  <h2 className="text-sm font-semibold text-white">{a.title}</h2>
                </div>
                <p className="text-sm text-slate-300">{a.message}</p>
                <p className="text-xs text-slate-500">
                  {a.website_domain} • {new Date(a.created_at).toLocaleString()}
                </p>
              </div>
              {!a.is_read && (
                <button
                  type="button"
                  onClick={() => markRead(a.id)}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
                >
                  Mark Read
                </button>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
