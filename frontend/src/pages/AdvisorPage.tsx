import React, { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Bot, Send, ShieldAlert, Sparkles } from 'lucide-react';
import { api, extractApiError } from '../services/api';
import type { AIConversationItem, Scan, Website } from '../types';

const SUGGESTED_PROMPTS = [
  'Why is my security score low?',
  'How do I fix missing security headers?',
  'What is an SSL certificate?',
  'How can I improve my website security?',
  'Explain my critical vulnerabilities.',
];

export const AdvisorPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const [websites, setWebsites] = useState<Website[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [websiteId, setWebsiteId] = useState<string>(searchParams.get('websiteId') || '');
  const [scanId, setScanId] = useState<string>(searchParams.get('scanId') || '');
  const [question, setQuestion] = useState('');
  const [history, setHistory] = useState<AIConversationItem[]>([]);
  const [aiStatus, setAiStatus] = useState<{ provider: string; model: string; reachable: boolean; detail: string } | null>(null);
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState('');

  const loadInitial = useCallback(async () => {
    try {
      const [wRes, sRes, hRes, stRes] = await Promise.all([
        api.get<Website[]>('/websites'),
        api.get<{ items: Scan[] }>('/scans?status=completed&page_size=30'),
        api.get<AIConversationItem[]>('/ai/history'),
        api.get('/ai/status'),
      ]);
      setWebsites(wRes.data);
      setScans(sRes.data.items);
      setHistory(hRes.data);
      setAiStatus(stRes.data);
      if (!websiteId && wRes.data.length > 0) setWebsiteId(wRes.data[0].id);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load AI Security Advisor.'));
    }
  }, [websiteId]);

  useEffect(() => {
    loadInitial();
  }, [loadInitial]);

  const askQuestion = async (promptText: string) => {
    const q = promptText.trim();
    if (!q) return;
    setAsking(true);
    setError('');
    try {
      const res = await api.post<AIConversationItem>('/ai/ask', {
        website_id: websiteId || null,
        scan_id: scanId || null,
        question: q,
      });
      setHistory((prev) => [res.data, ...prev]);
      setQuestion('');
    } catch (err) {
      setError(extractApiError(err, 'Failed to query AI Security Advisor.'));
    } finally {
      setAsking(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    askQuestion(question);
  };

  const siteScans = scans.filter((s) => !websiteId || s.website_id === websiteId);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">AI Security Advisor</h1>
          <p className="text-sm text-slate-400">
            Evidence-grounded explanations, business impact analysis, and remediation plans powered by Ollama / configurable AI
          </p>
        </div>

        {aiStatus && (
          <div
            className={`inline-flex items-center gap-2 rounded-full border px-3.5 py-1.5 text-xs font-medium ${
              aiStatus.reachable
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                : 'border-amber-500/40 bg-amber-500/10 text-amber-300'
            }`}
          >
            <Bot className="h-3.5 w-3.5" aria-hidden="true" />
            <span>
              {aiStatus.provider} ({aiStatus.model || 'default'}): {aiStatus.detail}
            </span>
          </div>
        )}
      </div>

      <div className="rounded-xl border border-cyan-500/25 bg-cyan-500/5 p-3.5 text-xs text-cyan-200 flex items-start gap-2.5">
        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" aria-hidden="true" />
        <span>
          AppShield AI only cites real recorded scan evidence and distinguishes confirmed findings from recommendations.
          Automated passive checks do not replace a professional manual penetration test.
        </span>
      </div>

      {error && <div role="alert" className="rounded-xl border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">{error}</div>}

      <div className="cyber-card p-6">
        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="ai-site" className="mb-1 block text-xs font-medium text-slate-300">
                Website Context
              </label>
              <select
                id="ai-site"
                value={websiteId}
                onChange={(e) => {
                  setWebsiteId(e.target.value);
                  setScanId('');
                }}
                className="w-full rounded-xl border border-slate-700 bg-[#080D1B] px-3 py-2 text-sm text-white"
              >
                <option value="">All / General</option>
                {websites.map((w) => (
                  <option key={w.id} value={w.id}>
                    {w.domain} ({w.verification_status})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="ai-scan" className="mb-1 block text-xs font-medium text-slate-300">
                Specific Scan (optional — defaults to latest completed)
              </label>
              <select
                id="ai-scan"
                value={scanId}
                onChange={(e) => setScanId(e.target.value)}
                className="w-full rounded-xl border border-slate-700 bg-[#080D1B] px-3 py-2 text-sm text-white"
              >
                <option value="">Latest Completed Scan</option>
                {siteScans.map((s) => (
                  <option key={s.id} value={s.id}>
                    Scan #{s.id} — {s.website_domain} (Score: {s.security_score})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            {SUGGESTED_PROMPTS.map((p) => (
              <button
                key={p}
                type="button"
                disabled={asking}
                onClick={() => askQuestion(p)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#080D1B] px-3 py-1.5 text-xs text-slate-300 hover:border-purple-500/40 hover:text-white"
              >
                <Sparkles className="h-3 w-3 text-purple-400" aria-hidden="true" />
                {p}
              </button>
            ))}
          </div>

          <div>
            <label htmlFor="ai-question" className="mb-1.5 block text-sm font-medium text-slate-200">
              Ask the Security Advisor
            </label>
            <div className="flex flex-col gap-2 sm:flex-row">
              <input
                id="ai-question"
                type="text"
                required
                minLength={2}
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder="e.g., Why is my website security score low and what should I fix first?"
                className="flex-1 rounded-xl border border-slate-700 bg-[#080D1B] px-4 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={asking}
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-purple-600 px-5 py-2.5 text-sm font-semibold text-white disabled:opacity-60"
              >
                <Send className="h-4 w-4" aria-hidden="true" />
                {asking ? 'Analyzing...' : 'Ask AI'}
              </button>
            </div>
          </div>
        </form>
      </div>

      <div className="space-y-4">
        {history.length === 0 ? (
          <div className="cyber-card p-8 text-center text-sm text-slate-400">
            Ask a question above to get real-evidence explanations and remediation steps.
          </div>
        ) : (
          history.map((item) => (
            <article key={item.id} className="cyber-card p-6">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                <p className="text-sm font-semibold text-cyan-300">Q: {item.question}</p>
                <span className="rounded-md bg-slate-800 px-2 py-0.5 text-[11px] text-slate-400">
                  {item.provider_used} • {new Date(item.created_at).toLocaleString()}
                </span>
              </div>
              <div className="mt-3 whitespace-pre-wrap text-sm leading-relaxed text-slate-200">{item.answer}</div>
            </article>
          ))
        )}
      </div>
    </div>
  );
};
