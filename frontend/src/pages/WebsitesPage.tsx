import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Check,
  Copy,
  Globe,
  Play,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { api, extractApiError } from '../services/api';
import type { Website } from '../types';
import { StatusBadge } from '../components/Badges';
import { ModalDialog } from '../components/ModalDialog';

import { useAuth } from '../context/AuthContext';

export const WebsitesPage: React.FC = () => {
  const { user } = useAuth();
  const isDemo = Boolean(user?.is_demo);
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const initialQuery = searchParams.get('q') || '';

  const [websites, setWebsites] = useState<Website[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [banner, setBanner] = useState('');

  // Add Website Modal
  const [addOpen, setAddOpen] = useState(false);
  const [urlInput, setUrlInput] = useState('');
  const [method, setMethod] = useState<'dns_txt' | 'http_well_known'>('dns_txt');
  const [adding, setAdding] = useState(false);

  // Verify Modal
  const [verifySite, setVerifySite] = useState<Website | null>(null);
  const [verifyMethod, setVerifyMethod] = useState<'dns_txt' | 'http_well_known'>('dns_txt');
  const [verifying, setVerifying] = useState(false);
  const [regenerating, setRegenerating] = useState(false);
  const [verifyMsg, setVerifyMsg] = useState<{
    ok: boolean;
    text: string;
    statusLabel?: string;
    checkedUrl?: string;
    httpStatus?: number | null;
    contentType?: string | null;
  } | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [scanningId, setScanningId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const loadWebsites = useCallback(async () => {
    try {
      const res = await api.get<Website[]>('/websites', {
        headers: { 'Cache-Control': 'no-cache', Pragma: 'no-cache' },
      });
      setWebsites(res.data);
      setError('');
    } catch (err) {
      setError(extractApiError(err, 'Failed to load websites.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadWebsites();
  }, [loadWebsites]);

  const filtered = websites.filter((w) =>
    initialQuery ? w.domain.toLowerCase().includes(initialQuery.toLowerCase()) : true
  );

  const handleAddWebsite = async (e: React.FormEvent) => {
    e.preventDefault();
    setAdding(true);
    setError('');
    setBanner('');
    try {
      const res = await api.post<Website>('/websites', { url: urlInput.trim(), verification_method: method });
      setUrlInput('');
      setAddOpen(false);
      await loadWebsites();
      setVerifySite(res.data);
      setVerifyMethod(res.data.verification_method);
      setVerifyMsg(null);
    } catch (err) {
      setError(extractApiError(err, 'Failed to add website.'));
    } finally {
      setAdding(false);
    }
  };

  const handleVerify = async () => {
    if (!verifySite) return;
    setVerifying(true);
    setVerifyMsg(null);
    setBanner('');
    try {
      const res = await api.post(`/websites/${verifySite.id}/verify`, { method: verifyMethod });
      setVerifyMsg({
        ok: res.data.verified,
        text: res.data.message,
        statusLabel: res.data.status_label,
        checkedUrl: res.data.checked_url,
        httpStatus: res.data.http_status,
        contentType: res.data.content_type,
      });
      await loadWebsites();
      setVerifySite(res.data.website);
    } catch (err) {
      setVerifyMsg({ ok: false, text: extractApiError(err, 'Verification request failed.'), statusLabel: 'Verification Failed' });
    } finally {
      setVerifying(false);
    }
  };

  const handleRegenerateToken = async () => {
    if (!verifySite) return;
    setRegenerating(true);
    setVerifyMsg(null);
    setBanner('');
    try {
      const res = await api.post<Website>(`/websites/${verifySite.id}/regenerate-token`);
      setVerifySite(res.data);
      await loadWebsites();
      setVerifyMsg({
        ok: false,
        text: 'Generated a new verification token. Previous tokens are no longer valid.',
        statusLabel: res.data.verification_status_label ?? undefined,
      });
    } catch (err) {
      setVerifyMsg({
        ok: false,
        text: extractApiError(err, 'Failed to regenerate verification token.'),
        statusLabel: 'Verification Failed',
      });
    } finally {
      setRegenerating(false);
    }
  };

  const handleStartScan = async (site: Website) => {
    setScanningId(site.id);
    setError('');
    setBanner('');
    try {
      const res = await api.post(`/scans/${site.id}?sync=true`);
      navigate(`/scans?scanId=${res.data.id}`);
    } catch (err) {
      setError(extractApiError(err, `Failed to scan ${site.domain}.`));
    } finally {
      setScanningId(null);
    }
  };

  const handleDelete = async (site: Website) => {
    if (!window.confirm(`Delete ${site.domain} and all associated scans and reports?`)) return;
    setDeletingId(site.id);
    setError('');
    setBanner('');
    try {
      const res = await api.delete(`/websites/${site.id}`);
      if (res.status !== 200 || res.data?.deleted !== true) {
        throw new Error('Server did not confirm deletion.');
      }
      setWebsites((prev) => prev.filter((w) => w.id !== site.id));
      if (verifySite?.id === site.id) {
        setVerifySite(null);
      }
      await loadWebsites();
      setBanner(`Deleted ${site.domain}.`);
    } catch (err) {
      setError(extractApiError(err, `Failed to delete ${site.domain}.`));
    } finally {
      setDeletingId(null);
    }
  };

  const copyText = (key: string, value: string) => {
    navigator.clipboard.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">My Websites</h1>
          <p className="text-sm text-slate-400">
            Register authorized domains, verify ownership via DNS TXT or .well-known, and trigger assessments
          </p>
        </div>
        <button
          type="button"
          disabled={isDemo}
          title={isDemo ? 'Read-only in Demo Mode' : 'Add Website'}
          onClick={() => setAddOpen(true)}
          className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-purple-600 px-4 py-2 text-sm font-semibold text-white shadow-lg shadow-cyan-500/20 hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Plus className="h-4 w-4" aria-hidden="true" />
          Add Website
        </button>
      </div>

      {error && (
        <div role="alert" className="rounded-xl border border-red-500/40 bg-red-500/10 p-3.5 text-sm text-red-300">
          {error}
        </div>
      )}
      {banner && (
        <div role="status" className="flex items-center justify-between rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3.5 text-sm text-emerald-300">
          <span>{banner}</span>
          <button type="button" onClick={() => setBanner('')} aria-label="Dismiss message" className="text-xs text-emerald-200 hover:underline">
            Dismiss
          </button>
        </div>
      )}

      {loading ? (
        <div className="py-16 text-center text-sm text-slate-400">Loading registered websites...</div>
      ) : filtered.length === 0 ? (
        <div className="cyber-card p-10 text-center">
          <Globe className="mx-auto mb-3 h-10 w-10 text-cyan-400" aria-hidden="true" />
          <h2 className="text-lg font-semibold text-white">No websites found</h2>
          <p className="mt-1 text-sm text-slate-400">
            Click &ldquo;Add Website&rdquo; to register your domain and verify ownership.
          </p>
        </div>
      ) : (
        <div className="cyber-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Registered websites and verification status</caption>
              <thead className="border-b border-slate-800 bg-[#0A1124] text-xs uppercase text-slate-400">
                <tr>
                  <th scope="col" className="px-5 py-3.5">Domain</th>
                  <th scope="col" className="px-5 py-3.5">Verification</th>
                  <th scope="col" className="px-5 py-3.5">Latest Score</th>
                  <th scope="col" className="px-5 py-3.5">Last Scan</th>
                  <th scope="col" className="px-5 py-3.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filtered.map((site) => (
                  <tr key={site.id} className="hover:bg-slate-800/20">
                    <td className="px-5 py-4">
                      <div className="flex items-center gap-2">
                        <p className="font-semibold text-white">{site.domain}</p>
                        {site.is_simulated && (
                          <span className="rounded bg-purple-500/20 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-purple-300">
                            Simulated
                          </span>
                        )}
                      </div>
                      <p className="text-xs text-slate-400">{site.display_url}</p>
                    </td>
                    <td className="px-5 py-4">
                      <StatusBadge
                        status={site.demo_status_label || site.verification_status}
                        label={site.demo_status_label || site.verification_status_label}
                      />
                      {site.verification_error && site.verification_status !== 'verified' && (
                        <p className="mt-1 max-w-xs truncate text-[11px] text-red-400" title={site.verification_error}>
                          {site.verification_error}
                        </p>
                      )}
                    </td>
                    <td className="px-5 py-4">
                      {site.latest_score !== null ? (
                        <span className="font-bold text-cyan-300">
                          {site.latest_score}/100 <span className="text-xs font-normal text-slate-400">({site.latest_grade})</span>
                        </span>
                      ) : (
                        <span className="text-slate-500">Not scanned</span>
                      )}
                    </td>
                    <td className="px-5 py-4 text-xs text-slate-400">
                      {site.last_scan_at ? new Date(site.last_scan_at).toLocaleString() : 'Never'}
                    </td>
                    <td className="px-5 py-4">
                      <div className="flex items-center justify-end gap-2">
                        {site.is_simulated ? (
                          <button
                            type="button"
                            onClick={() => navigate('/scans')}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-purple-500/40 bg-purple-500/15 px-3 py-1.5 text-xs font-semibold text-purple-200 hover:bg-purple-500/25"
                          >
                            View Simulated Scan
                          </button>
                        ) : site.verification_status !== 'verified' ? (
                          <button
                            type="button"
                            onClick={() => {
                              setVerifySite(site);
                              setVerifyMethod(site.verification_method);
                              setVerifyMsg(null);
                            }}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-xs font-semibold text-amber-300 hover:bg-amber-500/20"
                          >
                            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                            {site.verification_status === 'pending' ? 'Verify Domain' : 'Retry Verification'}
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={scanningId === site.id}
                            onClick={() => handleStartScan(site)}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/25 disabled:opacity-50"
                          >
                            <Play className="h-3.5 w-3.5" aria-hidden="true" />
                            {scanningId === site.id ? 'Scanning...' : 'Start Scan'}
                          </button>
                        )}
                        {!site.is_simulated && (
                          <button
                            type="button"
                            disabled={deletingId === site.id}
                            onClick={() => handleDelete(site)}
                            aria-label={`Delete ${site.domain}`}
                            className="rounded-lg p-1.5 text-slate-400 hover:bg-red-500/15 hover:text-red-400 disabled:opacity-50"
                          >
                            <Trash2 className="h-4 w-4" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Add Website Modal */}
      <ModalDialog open={addOpen} onClose={() => setAddOpen(false)} title="Add Website for Security Monitoring">
        <form onSubmit={handleAddWebsite} className="space-y-4">
          <div>
            <label htmlFor="website-url" className="mb-1.5 block text-sm font-medium text-slate-200">
              Domain or URL <span className="text-red-400">*</span>
            </label>
            <p id="website-url-hint" className="mb-2 text-xs text-slate-400">
              Enter a public domain you own or are authorized to test (e.g., https://example.com). Localhost and private IPs are blocked.
            </p>
            <input
              id="website-url"
              type="text"
              required
              aria-describedby="website-url-hint"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://yourdomain.com"
              className="w-full rounded-xl border border-slate-700 bg-[#080D1B] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <fieldset>
            <legend className="mb-2 text-sm font-medium text-slate-200">Preferred Verification Method</legend>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <label className="flex cursor-pointer items-center gap-2 rounded-xl border border-slate-700 bg-[#080D1B] p-3 text-sm">
                <input
                  type="radio"
                  name="ver_method"
                  value="dns_txt"
                  checked={method === 'dns_txt'}
                  onChange={() => setMethod('dns_txt')}
                />
                <span>DNS TXT Record</span>
              </label>
              <label className="flex cursor-pointer items-center gap-2 rounded-xl border border-slate-700 bg-[#080D1B] p-3 text-sm">
                <input
                  type="radio"
                  name="ver_method"
                  value="http_well_known"
                  checked={method === 'http_well_known'}
                  onChange={() => setMethod('http_well_known')}
                />
                <span>HTTP .well-known File</span>
              </label>
            </div>
          </fieldset>

          <div className="flex justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={() => setAddOpen(false)}
              className="rounded-xl border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={adding}
              className="rounded-xl bg-gradient-to-r from-cyan-500 to-purple-600 px-4 py-2 text-sm font-semibold text-white disabled:opacity-60"
            >
              {adding ? 'Adding...' : 'Register Website'}
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* Ownership Verification Modal */}
      <ModalDialog
        open={Boolean(verifySite)}
        onClose={() => setVerifySite(null)}
        title={`Verify Domain Ownership: ${verifySite?.domain || ''}`}
      >
        {verifySite && (
          <div className="space-y-4 text-sm">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-[#080D1B] px-3.5 py-2.5 text-xs">
              <div className="flex items-center gap-2">
                <span className="text-slate-400">Status:</span>
                <StatusBadge
                  status={verifySite.verification_status}
                  label={verifyMsg?.statusLabel || verifySite.verification_status_label}
                />
              </div>
              <div className="text-right text-slate-400">
                <span>
                  Method: <strong className="text-slate-200">{verifyMethod === 'dns_txt' ? 'DNS TXT Record' : 'HTTPS .well-known File'}</strong>
                </span>
                <p className="text-[11px] text-slate-400">
                  Last attempt:{' '}
                  {verifySite.last_verification_attempt
                    ? new Date(verifySite.last_verification_attempt).toLocaleString()
                    : 'Not attempted yet'}
                </p>
              </div>
            </div>

            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => setVerifyMethod('dns_txt')}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold ${
                  verifyMethod === 'dns_txt' ? 'bg-cyan-500/20 text-cyan-300 ring-1 ring-cyan-500/40' : 'bg-slate-800 text-slate-400'
                }`}
              >
                DNS TXT Verification
              </button>
              <button
                type="button"
                onClick={() => setVerifyMethod('http_well_known')}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold ${
                  verifyMethod === 'http_well_known' ? 'bg-cyan-500/20 text-cyan-300 ring-1 ring-cyan-500/40' : 'bg-slate-800 text-slate-400'
                }`}
              >
                HTTP .well-known File
              </button>
            </div>

            {verifyMethod === 'dns_txt' && verifySite.verification_instructions && (
              <div className="space-y-3 rounded-xl border border-slate-800 bg-[#080D1B] p-4">
                <p className="text-xs text-slate-300">
                  Add the following TXT record in your DNS provider (you may place it on{' '}
                  <code className="text-cyan-300">{verifySite.verification_instructions.dns_txt_host}</code> or the root domain):
                </p>
                <div>
                  <span className="text-xs text-slate-400">Record Host / Name:</span>
                  <div className="mt-1 flex items-center justify-between rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-cyan-300">
                    <span className="truncate">{verifySite.verification_instructions.dns_txt_host}</span>
                    <button
                      type="button"
                      onClick={() => copyText('host', verifySite.verification_instructions!.dns_txt_host)}
                      aria-label="Copy DNS TXT host"
                      className="ml-2 inline-flex items-center gap-1 text-slate-400 hover:text-white"
                    >
                      {copiedKey === 'host' ? <Check className="h-4 w-4 text-emerald-400" /> : <Copy className="h-4 w-4" />}
                      <span className="text-[10px]">Copy</span>
                    </button>
                  </div>
                </div>
                <div>
                  <span className="text-xs text-slate-400">TXT Value (Exact Token):</span>
                  <div className="mt-1 flex items-center justify-between rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-emerald-300">
                    <span className="truncate">{verifySite.verification_instructions.dns_txt_value}</span>
                    <button
                      type="button"
                      onClick={() => copyText('val', verifySite.verification_instructions!.dns_txt_value)}
                      aria-label="Copy DNS TXT value"
                      className="ml-2 inline-flex items-center gap-1 text-slate-400 hover:text-white"
                    >
                      {copiedKey === 'val' ? <Check className="h-4 w-4 text-emerald-400" /> : <Copy className="h-4 w-4" />}
                      <span className="text-[10px]">Copy</span>
                    </button>
                  </div>
                </div>
              </div>
            )}

            {verifyMethod === 'http_well_known' && verifySite.verification_instructions && (
              <div className="space-y-3 rounded-xl border border-slate-800 bg-[#080D1B] p-4">
                <p className="text-xs text-slate-300">
                  Upload the verification file to your website&apos;s <code className="text-cyan-300">public/.well-known</code> directory and redeploy your website before retrying.
                </p>
                <div>
                  <span className="text-xs text-slate-400">Exact Verification URL (GET request target):</span>
                  <div className="mt-1 flex items-center justify-between rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-cyan-300">
                    <span className="truncate">{verifySite.verification_instructions.http_well_known_url}</span>
                    <button
                      type="button"
                      onClick={() => copyText('wk-url', verifySite.verification_instructions!.http_well_known_url)}
                      aria-label="Copy verification URL"
                      className="ml-2 inline-flex items-center gap-1 text-slate-400 hover:text-white"
                    >
                      {copiedKey === 'wk-url' ? <Check className="h-4 w-4 text-emerald-400" /> : <Copy className="h-4 w-4" />}
                      <span className="text-[10px]">Copy URL</span>
                    </button>
                  </div>
                </div>
                <div>
                  <span className="text-xs text-slate-400">Required File Contents (Exact Token):</span>
                  <div className="mt-1 flex items-center justify-between rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-emerald-300">
                    <span className="truncate">{verifySite.verification_instructions.http_well_known_content}</span>
                    <button
                      type="button"
                      onClick={() => copyText('wk', verifySite.verification_instructions!.http_well_known_content)}
                      aria-label="Copy verification token"
                      className="ml-2 inline-flex items-center gap-1 text-slate-400 hover:text-white"
                    >
                      {copiedKey === 'wk' ? <Check className="h-4 w-4 text-emerald-400" /> : <Copy className="h-4 w-4" />}
                      <span className="text-[10px]">Copy Token</span>
                    </button>
                  </div>
                </div>
              </div>
            )}

            {(verifyMsg || verifySite.verification_error) && (
              <div
                role="status"
                className={`space-y-1 rounded-xl border p-3 text-xs ${
                  verifyMsg?.ok || verifySite.verification_status === 'verified'
                    ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                    : 'border-red-500/40 bg-red-500/10 text-red-200'
                }`}
              >
                <p className="font-semibold">
                  {verifyMsg?.statusLabel || verifySite.verification_status_label}: {verifyMsg?.text || verifySite.verification_error}
                </p>
                {(verifyMsg?.checkedUrl || verifySite.verification_url) && (
                  <p className="font-mono text-[11px] opacity-85">
                    Checked Target: {verifyMsg?.checkedUrl || verifySite.verification_url}
                  </p>
                )}
                {(verifyMsg?.httpStatus || verifyMsg?.contentType) && (
                  <p className="font-mono text-[11px] opacity-85">
                    Response Diagnostics: HTTP {verifyMsg.httpStatus ?? 'N/A'} | Content-Type: {verifyMsg.contentType || 'N/A'}
                  </p>
                )}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
              <button
                type="button"
                disabled={verifying || regenerating}
                onClick={handleRegenerateToken}
                className="rounded-xl border border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800 disabled:opacity-60"
              >
                {regenerating ? 'Regenerating...' : 'Regenerate Token'}
              </button>
              <div className="flex gap-3">
                <button
                  type="button"
                  onClick={() => setVerifySite(null)}
                  className="rounded-xl border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800"
                >
                  Close
                </button>
                <button
                  type="button"
                  disabled={verifying || regenerating}
                  onClick={handleVerify}
                  className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-purple-600 px-4 py-2 text-sm font-semibold text-white disabled:opacity-60"
                >
                  <RefreshCw className={`h-4 w-4 ${verifying ? 'animate-spin' : ''}`} aria-hidden="true" />
                  {verifying
                    ? 'Checking...'
                    : verifySite.verification_status !== 'pending' && verifySite.verification_status !== 'verified'
                    ? 'Retry Verification'
                    : 'Verify Ownership'}
                </button>
              </div>
            </div>
          </div>
        )}
      </ModalDialog>
    </div>
  );
};
