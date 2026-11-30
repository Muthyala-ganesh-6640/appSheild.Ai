import React from 'react';
import { AlertOctagon, AlertTriangle, CheckCircle2, HelpCircle, Info, MinusCircle, ShieldAlert } from 'lucide-react';

export const StatusBadge: React.FC<{ status: string; label?: string | null }> = ({ status, label }) => {
  const s = status.toLowerCase();
  const display = label || status.replace(/_/g, ' ');
  if (s === 'passed' || s === 'verified' || s === 'completed' || s.startsWith('verified (')) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-400">
        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
        <span className="capitalize">{display}</span>
      </span>
    );
  }
  if (s === 'demo') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-purple-500/40 bg-purple-500/15 px-2.5 py-0.5 text-xs font-medium text-purple-300">
        <Info className="h-3.5 w-3.5" aria-hidden="true" />
        <span>Demo (Simulated)</span>
      </span>
    );
  }
  if (s === 'warning' || s === 'pending' || s === 'queued' || s === 'running' || s === 'dns_not_propagated') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/30 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-400">
        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
        <span className="capitalize">{display}</span>
      </span>
    );
  }
  if (
    s === 'failed' ||
    s === 'file_not_found' ||
    s === 'token_mismatch' ||
    s === 'invalid_verification_response' ||
    s === 'connection_failed' ||
    s === 'verification_failed'
  ) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-red-500/30 bg-red-500/10 px-2.5 py-0.5 text-xs font-medium text-red-400">
        <AlertOctagon className="h-3.5 w-3.5" aria-hidden="true" />
        <span className="capitalize">{display}</span>
      </span>
    );
  }
  if (s === 'skipped') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-500/30 bg-slate-500/10 px-2.5 py-0.5 text-xs font-medium text-slate-300">
        <MinusCircle className="h-3.5 w-3.5" aria-hidden="true" />
        <span className="capitalize">Skipped (N/A)</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-xs font-medium text-cyan-300">
      <HelpCircle className="h-3.5 w-3.5" aria-hidden="true" />
      <span className="capitalize">{status}</span>
    </span>
  );
};

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const sev = severity.toLowerCase();
  const styles: Record<string, string> = {
    critical: 'border-red-500/40 bg-red-500/15 text-red-400',
    high: 'border-orange-500/40 bg-orange-500/15 text-orange-400',
    medium: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
    low: 'border-cyan-500/40 bg-cyan-500/15 text-cyan-300',
    info: 'border-slate-500/40 bg-slate-500/15 text-slate-300',
  };
  const Icon = sev === 'critical' || sev === 'high' ? ShieldAlert : sev === 'medium' ? AlertTriangle : Info;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-semibold uppercase tracking-wide ${styles[sev] || styles.info}`}
    >
      <Icon className="h-3 w-3" aria-hidden="true" />
      {severity}
    </span>
  );
};
