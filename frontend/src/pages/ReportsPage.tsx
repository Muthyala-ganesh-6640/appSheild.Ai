import React, { useCallback, useEffect, useState } from 'react';
import { Download, Eye, FileJson, FileText, Sparkles } from 'lucide-react';
import { api, extractApiError } from '../services/api';
import type { ReportItem } from '../types';
import { ModalDialog } from '../components/ModalDialog';

export const ReportsPage: React.FC = () => {
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [selectedReport, setSelectedReport] = useState<ReportItem | null>(null);
  const [compareIds, setCompareIds] = useState<string[]>([]);
  const [compareData, setCompareData] = useState<ReportItem[]>([]);
  const [generatingId, setGeneratingId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadReports = useCallback(async () => {
    try {
      const res = await api.get<ReportItem[]>('/reports');
      setReports(res.data);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load reports.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadReports();
  }, [loadReports]);

  const handleViewReport = async (id: string) => {
    try {
      const res = await api.get<ReportItem>(`/reports/${id}`);
      setSelectedReport(res.data);
    } catch (err) {
      setError(extractApiError(err, 'Could not load report details.'));
    }
  };

  const handleGenerateAiSummary = async (scanId: string, reportId: string) => {
    setGeneratingId(reportId);
    setError('');
    try {
      await api.post('/ai/generate-report', { scan_id: scanId });
      await loadReports();
      if (selectedReport?.id === reportId) await handleViewReport(reportId);
    } catch (err) {
      setError(extractApiError(err, 'Failed to generate AI summary.'));
    } finally {
      setGeneratingId(null);
    }
  };

  const handleDownload = async (report: ReportItem, format: 'pdf' | 'json') => {
    try {
      const res = await api.get(`/reports/${report.id}/download?format=${format}`, {
        responseType: 'blob',
      });
      const blob = new Blob([res.data], { type: format === 'pdf' ? 'application/pdf' : 'application/json' });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `appshield-${report.website_domain || 'site'}-scan-${report.scan_id}.${format}`;
      a.click();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      setError(extractApiError(err, `Failed to download ${format.toUpperCase()} report.`));
    }
  };

  const toggleCompare = (id: string) => {
    setCompareIds((prev) => {
      if (prev.includes(id)) return prev.filter((x) => x !== id);
      if (prev.length >= 2) return [prev[1], id];
      return [...prev, id];
    });
  };

  const runComparison = async () => {
    if (compareIds.length !== 2) return;
    try {
      const [r1, r2] = await Promise.all(compareIds.map((id) => api.get<ReportItem>(`/reports/${id}`)));
      setCompareData([r1.data, r2.data]);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load reports for comparison.'));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Reports</h1>
          <p className="text-sm text-slate-400">View, compare, and export PDF or JSON security assessment reports</p>
        </div>
        {compareIds.length === 2 && (
          <button
            type="button"
            onClick={runComparison}
            className="rounded-xl bg-purple-600 px-4 py-2 text-sm font-semibold text-white hover:bg-purple-500"
          >
            Compare Selected ({compareIds.length}/2)
          </button>
        )}
      </div>

      {error && <div role="alert" className="rounded-xl border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">{error}</div>}

      {loading ? (
        <div className="py-16 text-center text-sm text-slate-400">Loading reports...</div>
      ) : reports.length === 0 ? (
        <div className="cyber-card p-10 text-center">
          <FileText className="mx-auto mb-3 h-10 w-10 text-cyan-400" aria-hidden="true" />
          <p className="text-base font-medium text-white">No reports available yet</p>
          <p className="mt-1 text-sm text-slate-400">Reports are generated automatically whenever a security scan completes.</p>
        </div>
      ) : (
        <div className="cyber-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 bg-[#0A1124] text-xs uppercase text-slate-400">
                <tr>
                  <th scope="col" className="px-4 py-3">Compare</th>
                  <th scope="col" className="px-4 py-3">Website</th>
                  <th scope="col" className="px-4 py-3">Scan ID</th>
                  <th scope="col" className="px-4 py-3">Score</th>
                  <th scope="col" className="px-4 py-3">Coverage</th>
                  <th scope="col" className="px-4 py-3">Generated</th>
                  <th scope="col" className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {reports.map((r) => (
                  <tr key={r.id}>
                    <td className="px-4 py-3">
                      <input
                        type="checkbox"
                        aria-label={`Select report #${r.id} for comparison`}
                        checked={compareIds.includes(r.id)}
                        onChange={() => toggleCompare(r.id)}
                      />
                    </td>
                    <td className="px-4 py-3 font-semibold text-white">{r.website_domain}</td>
                    <td className="px-4 py-3 text-slate-300">#{r.scan_id}</td>
                    <td className="px-4 py-3 font-bold text-cyan-300">{r.security_score ?? '—'}/100</td>
                    <td className="px-4 py-3 text-slate-300">{r.coverage_percentage ?? 0}%</td>
                    <td className="px-4 py-3 text-xs text-slate-400">{new Date(r.created_at).toLocaleString()}</td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={() => handleViewReport(r.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800"
                        >
                          <Eye className="h-3.5 w-3.5" aria-hidden="true" /> View
                        </button>
                        <button
                          type="button"
                          disabled={generatingId === r.id}
                          onClick={() => handleGenerateAiSummary(r.scan_id, r.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-purple-500/40 bg-purple-500/15 px-2.5 py-1 text-xs text-purple-300 hover:bg-purple-500/25 disabled:opacity-50"
                        >
                          <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                          {generatingId === r.id ? 'Summarizing...' : 'AI Summary'}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDownload(r, 'pdf')}
                          className="inline-flex items-center gap-1 rounded-lg bg-cyan-500/15 px-2.5 py-1 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/25"
                        >
                          <Download className="h-3.5 w-3.5" aria-hidden="true" /> PDF
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDownload(r, 'json')}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800"
                        >
                          <FileJson className="h-3.5 w-3.5" aria-hidden="true" /> JSON
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Report Detail Modal */}
      <ModalDialog
        open={Boolean(selectedReport)}
        onClose={() => setSelectedReport(null)}
        title={`Security Report — ${selectedReport?.website_domain || ''} (Scan #${selectedReport?.scan_id || ''})`}
        maxWidthClass="max-w-3xl"
      >
        {selectedReport?.report_data && (
          <div className="max-h-[70vh] space-y-4 overflow-y-auto pr-1 text-xs">
            <div className="grid grid-cols-2 gap-3 rounded-xl border border-slate-800 bg-[#080D1B] p-4 sm:grid-cols-4">
              <div><span className="text-slate-400">Domain</span><p className="font-semibold text-white">{selectedReport.report_data.website?.domain}</p></div>
              <div><span className="text-slate-400">Verified</span><p className="font-semibold text-emerald-400">{selectedReport.report_data.website?.verification_status}</p></div>
              <div><span className="text-slate-400">Score</span><p className="font-bold text-cyan-300">{selectedReport.report_data.scan?.security_score}/100 ({selectedReport.report_data.scan?.score_grade})</p></div>
              <div><span className="text-slate-400">Coverage</span><p className="font-semibold text-white">{selectedReport.report_data.scan?.coverage_percentage}%</p></div>
            </div>

            {selectedReport.report_data.is_demo && (
              <div className="rounded-xl border border-red-500/40 bg-red-500/10 p-3 text-xs font-semibold text-red-300">
                DEMO / SIMULATED DATA — Illustrative sample report only; not a real security assessment.
              </div>
            )}

            {selectedReport.ai_summary && (
              <div className="rounded-xl border border-purple-500/30 bg-purple-500/10 p-4">
                <h3 className="mb-1.5 font-semibold text-purple-300">AI Executive Summary</h3>
                <p className="whitespace-pre-wrap text-slate-200">{selectedReport.ai_summary}</p>
              </div>
            )}

            <div>
              <h3 className="mb-2 text-sm font-semibold text-white">Findings ({(selectedReport.report_data.findings || []).length})</h3>
              <div className="space-y-2">
                {(selectedReport.report_data.findings || []).map((f: any) => (
                  <div key={f.id} className="rounded-lg border border-slate-800 bg-[#080D1B] p-3">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white">{f.title}</span>
                      <span className="uppercase text-cyan-400">{f.severity} / {f.status}</span>
                    </div>
                    <p className="mt-1 text-slate-300">{f.description}</p>
                    {f.recommendation && <p className="mt-1 text-cyan-300">Fix: {f.recommendation}</p>}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </ModalDialog>

      {/* Compare Reports Modal */}
      <ModalDialog
        open={compareData.length === 2}
        onClose={() => setCompareData([])}
        title="Compare Security Reports"
        maxWidthClass="max-w-3xl"
      >
        {compareData.length === 2 && (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 text-xs">
            {compareData.map((rep) => (
              <div key={rep.id} className="rounded-xl border border-slate-800 bg-[#080D1B] p-4 space-y-2">
                <h3 className="text-sm font-bold text-white">{rep.website_domain} (Scan #{rep.scan_id})</h3>
                <p className="text-cyan-300 font-semibold">Score: {rep.security_score}/100 ({rep.coverage_percentage}% coverage)</p>
                <p className="text-slate-400">Date: {new Date(rep.created_at).toLocaleString()}</p>
                <div className="space-y-1 pt-2">
                  {(rep.report_data?.findings || [])
                    .filter((f: any) => f.status === 'failed' || f.status === 'warning')
                    .map((f: any) => (
                      <div key={f.id} className="rounded bg-slate-900 p-2 text-slate-200">
                        <span className="font-semibold text-amber-300">[{f.severity.toUpperCase()}]</span> {f.title}
                      </div>
                    ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </ModalDialog>
    </div>
  );
};
