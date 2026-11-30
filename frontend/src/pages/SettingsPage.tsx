import React, { useEffect, useState } from 'react';
import { Save, Shield } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { api, extractApiError } from '../services/api';
import type { NotificationPreferences } from '../types';

export const SettingsPage: React.FC = () => {
  const { user, refreshUser } = useAuth();
  const [name, setName] = useState(user?.name || '');
  const [prefs, setPrefs] = useState<NotificationPreferences>(
    user?.notification_preferences || {
      in_app_enabled: true,
      email_enabled: false,
      alert_on_ssl_expiry: true,
      alert_on_score_drop: true,
      alert_on_critical_finding: true,
      alert_on_config_change: true,
      alert_on_schedule_failure: true,
    }
  );
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [aiStatus, setAiStatus] = useState<any>(null);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  useEffect(() => {
    if (user) {
      setName(user.name);
      setPrefs(user.notification_preferences);
    }
    api.get('/ai/status').then((r) => setAiStatus(r.data)).catch(() => {});
  }, [user]);

  const handleProfileSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg('');
    setErr('');
    try {
      await api.patch('/auth/me', { name: name.trim(), notification_preferences: prefs });
      await refreshUser();
      setMsg('Profile and notification preferences saved.');
    } catch (error) {
      setErr(extractApiError(error, 'Failed to save preferences.'));
    }
  };

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg('');
    setErr('');
    try {
      await api.post('/auth/change-password', { current_password: currentPassword, new_password: newPassword });
      setCurrentPassword('');
      setNewPassword('');
      setMsg('Password updated successfully.');
    } catch (error) {
      setErr(extractApiError(error, 'Password update failed.'));
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Account & Platform Settings</h1>
        <p className="text-sm text-slate-400">Manage profile, notification rules, password security, and AI provider status</p>
      </div>

      {msg && <div role="status" className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-300">{msg}</div>}
      {err && <div role="alert" className="rounded-xl border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">{err}</div>}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <form onSubmit={handleProfileSave} className="cyber-card space-y-4 p-6">
          <h2 className="text-base font-semibold text-white">Profile & Alert Preferences</h2>
          <div>
            <label htmlFor="prof-name" className="mb-1 block text-xs text-slate-300">Display Name</label>
            <input
              id="prof-name"
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full rounded-xl border border-slate-700 bg-[#080D1B] px-3 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label htmlFor="prof-email" className="mb-1 block text-xs text-slate-300">Email</label>
            <input
              id="prof-email"
              type="email"
              disabled
              value={user?.email || ''}
              className="w-full rounded-xl border border-slate-800 bg-slate-900/60 px-3 py-2 text-sm text-slate-400"
            />
          </div>

          <fieldset className="space-y-2 pt-2">
            <legend className="text-xs font-semibold uppercase text-slate-400">Notification Triggers</legend>
            {(
              [
                ['in_app_enabled', 'In-app security notifications'],
                ['email_enabled', 'Email notifications (requires SMTP config on backend)'],
                ['alert_on_ssl_expiry', 'SSL certificate expiring / expired'],
                ['alert_on_score_drop', 'Security score decrease (>= 5 pts)'],
                ['alert_on_critical_finding', 'New critical finding detected'],
                ['alert_on_config_change', 'Security header or certificate change'],
                ['alert_on_schedule_failure', 'Scheduled scan failure'],
              ] as const
            ).map(([key, label]) => (
              <label key={key} className="flex items-center gap-2.5 text-sm text-slate-300">
                <input
                  type="checkbox"
                  checked={Boolean(prefs[key])}
                  onChange={(e) => setPrefs((p) => ({ ...p, [key]: e.target.checked }))}
                />
                <span>{label}</span>
              </label>
            ))}
          </fieldset>

          <button
            type="submit"
            disabled={Boolean(user?.is_demo)}
            className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-purple-600 px-4 py-2 text-sm font-semibold text-white disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Save className="h-4 w-4" aria-hidden="true" />
            {user?.is_demo ? 'Read-Only in Demo Mode' : 'Save Settings'}
          </button>
        </form>

        <div className="space-y-6">
          <form onSubmit={handlePasswordChange} className="cyber-card space-y-4 p-6">
            <h2 className="text-base font-semibold text-white">Change Password</h2>
            <div>
              <label htmlFor="cur-pwd" className="mb-1 block text-xs text-slate-300">Current Password</label>
              <input
                id="cur-pwd"
                type="password"
                autoComplete="current-password"
                required
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="w-full rounded-xl border border-slate-700 bg-[#080D1B] px-3 py-2 text-sm text-white"
              />
            </div>
            <div>
              <label htmlFor="new-pwd" className="mb-1 block text-xs text-slate-300">New Password</label>
              <input
                id="new-pwd"
                type="password"
                autoComplete="new-password"
                required
                minLength={8}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="w-full rounded-xl border border-slate-700 bg-[#080D1B] px-3 py-2 text-sm text-white"
              />
            </div>
            <button
              type="submit"
              disabled={Boolean(user?.is_demo)}
              className="rounded-xl border border-slate-700 bg-slate-800 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {user?.is_demo ? 'Password Locked (Demo)' : 'Update Password'}
            </button>
          </form>

          <div className="cyber-card p-6 text-sm">
            <h2 className="mb-2 flex items-center gap-2 text-base font-semibold text-white">
              <Shield className="h-4 w-4 text-cyan-400" aria-hidden="true" />
              AI Provider Configuration
            </h2>
            {aiStatus ? (
              <dl className="space-y-1.5 text-xs">
                <div className="flex justify-between"><dt className="text-slate-400">Provider</dt><dd className="text-white">{aiStatus.provider}</dd></div>
                <div className="flex justify-between"><dt className="text-slate-400">Model</dt><dd className="text-cyan-300">{aiStatus.model || 'N/A'}</dd></div>
                <div className="flex justify-between"><dt className="text-slate-400">Endpoint</dt><dd className="font-mono text-slate-300">{aiStatus.endpoint || 'N/A'}</dd></div>
                <div className="flex justify-between"><dt className="text-slate-400">Status</dt><dd className={aiStatus.reachable ? 'text-emerald-400' : 'text-amber-300'}>{aiStatus.detail}</dd></div>
              </dl>
            ) : (
              <p className="text-xs text-slate-400">Loading AI status...</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
