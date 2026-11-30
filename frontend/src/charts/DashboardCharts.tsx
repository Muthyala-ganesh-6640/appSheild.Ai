import React from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { DashboardTrends } from '../types';

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#EF4444',
  high: '#F97316',
  medium: '#F59E0B',
  low: '#06B6D4',
  info: '#64748B',
};

const STATUS_COLORS: Record<string, string> = {
  passed: '#10B981',
  warning: '#F59E0B',
  failed: '#EF4444',
  skipped: '#64748B',
  unknown: '#8B5CF6',
};

const tooltipStyle = {
  backgroundColor: '#0D152B',
  border: '1px solid #1E293B',
  borderRadius: '10px',
  color: '#F1F5F9',
  fontSize: '12px',
};

export const SecurityScoreTrendChart: React.FC<{ data: DashboardTrends['score_trend'] }> = ({ data }) => {
  if (!data.length) {
    return <p className="py-12 text-center text-sm text-slate-400">Run your first scan to populate security score trends.</p>;
  }
  return (
    <div className="h-64 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data}>
          <defs>
            <linearGradient id="scoreGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#06B6D4" stopOpacity={0.45} />
              <stop offset="95%" stopColor="#06B6D4" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
          <XAxis dataKey="date" stroke="#94A3B8" fontSize={11} />
          <YAxis domain={[0, 100]} stroke="#94A3B8" fontSize={11} />
          <Tooltip contentStyle={tooltipStyle} />
          <Area type="monotone" dataKey="average_score" name="Avg Score" stroke="#06B6D4" strokeWidth={2.5} fill="url(#scoreGrad)" />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
};

export const SeverityBarChart: React.FC<{ data: DashboardTrends['vulnerabilities_by_severity'] }> = ({ data }) => {
  const hasAny = data.some((d) => d.count > 0);
  if (!hasAny) {
    return <p className="py-12 text-center text-sm text-slate-400">No active findings recorded yet.</p>;
  }
  return (
    <div className="h-64 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data}>
          <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
          <XAxis dataKey="severity" stroke="#94A3B8" fontSize={11} />
          <YAxis allowDecimals={false} stroke="#94A3B8" fontSize={11} />
          <Tooltip contentStyle={tooltipStyle} />
          <Bar dataKey="count" name="Findings" radius={[6, 6, 0, 0]}>
            {data.map((entry) => (
              <Cell key={entry.severity} fill={SEVERITY_COLORS[entry.severity] || '#8B5CF6'} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
};

export const CheckDistributionChart: React.FC<{ data: DashboardTrends['check_distribution'] }> = ({ data }) => {
  const nonZero = data.filter((d) => d.count > 0);
  if (!nonZero.length) {
    return <p className="py-12 text-center text-sm text-slate-400">No check distribution data yet.</p>;
  }
  return (
    <div className="h-64 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie data={nonZero} dataKey="count" nameKey="status" cx="50%" cy="50%" innerRadius={52} outerRadius={84} paddingAngle={3}>
            {nonZero.map((entry) => (
              <Cell key={entry.status} fill={STATUS_COLORS[entry.status] || '#64748B'} />
            ))}
          </Pie>
          <Tooltip contentStyle={tooltipStyle} />
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
};

export const WebsiteComparisonChart: React.FC<{ data: DashboardTrends['website_comparison'] }> = ({ data }) => {
  const scored = data.filter((d) => d.latest_score !== null);
  if (!scored.length) {
    return <p className="py-12 text-center text-sm text-slate-400">Scan at least one website to compare security scores.</p>;
  }
  return (
    <div className="h-64 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={scored} layout="vertical">
          <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
          <XAxis type="number" domain={[0, 100]} stroke="#94A3B8" fontSize={11} />
          <YAxis type="category" dataKey="domain" width={130} stroke="#94A3B8" fontSize={11} />
          <Tooltip contentStyle={tooltipStyle} />
          <Bar dataKey="latest_score" name="Latest Score" fill="#8B5CF6" radius={[0, 6, 6, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
};

export const ScanActivityChart: React.FC<{ data: DashboardTrends['scan_activity'] }> = ({ data }) => {
  if (!data.length) {
    return <p className="py-12 text-center text-sm text-slate-400">No scan activity recorded yet.</p>;
  }
  return (
    <div className="h-56 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data}>
          <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
          <XAxis dataKey="date" stroke="#94A3B8" fontSize={11} />
          <YAxis allowDecimals={false} stroke="#94A3B8" fontSize={11} />
          <Tooltip contentStyle={tooltipStyle} />
          <Bar dataKey="scan_count" name="Scans Run" fill="#06B6D4" radius={[6, 6, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
};
