import React, { useEffect, useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  Bell,
  BookOpen,
  Bot,
  ChevronLeft,
  ChevronRight,
  FileText,
  FlaskConical,
  Globe,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  RotateCcw,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  Sparkles,
  Sun,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { api, extractApiError } from '../services/api';
import { ModalDialog } from '../components/ModalDialog';

const NAV_ITEMS = [
  { to: '/dashboard', label: 'Overview', icon: LayoutDashboard },
  { to: '/websites', label: 'My Websites', icon: Globe },
  { to: '/scans', label: 'Security Scans', icon: Shield },
  { to: '/vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlert },
  { to: '/advisor', label: 'AI Security Advisor', icon: Bot },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/alerts', label: 'Alerts', icon: Bell },
  { to: '/history', label: 'Scan History', icon: History },
  { to: '/user-guide', label: 'User Guide', icon: BookOpen },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export const DashboardLayout: React.FC = () => {
  const { user, logout, loginDemo } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();

  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [unreadAlerts, setUnreadAlerts] = useState(0);
  const [activeScans, setActiveScans] = useState(0);
  const [resetOpen, setResetOpen] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [demoNotice, setDemoNotice] = useState('');

  useEffect(() => {
    let mounted = true;
    const loadTopStatus = async () => {
      try {
        const res = await api.get('/dashboard/summary');
        if (mounted) {
          setUnreadAlerts(res.data.open_alerts ?? 0);
          setActiveScans(res.data.active_scans ?? 0);
        }
      } catch {
        // ignore background poll failures
      }
    };
    loadTopStatus();
    const interval = setInterval(loadTopStatus, 15000);
    return () => {
      mounted = false;
      clearInterval(interval);
    };
  }, []);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const q = searchQuery.trim();
    if (!q) return;
    navigate(`/websites?q=${encodeURIComponent(q)}`);
  };

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const handleEnterDemo = async () => {
    await loginDemo();
    navigate('/dashboard');
    window.location.reload();
  };

  const handleResetDemo = async () => {
    setResetting(true);
    setDemoNotice('');
    try {
      await api.post('/demo/reset');
      setResetOpen(false);
      setDemoNotice('Demo sample data restored.');
      window.location.reload();
    } catch (err) {
      setDemoNotice(extractApiError(err, 'Failed to reset demo data.'));
    } finally {
      setResetting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#080D1B] text-slate-100 dark:bg-[#080D1B] dark:text-slate-100">
      <a
        href="#content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-lg focus:bg-cyan-500 focus:px-4 focus:py-2 focus:font-semibold focus:text-slate-950"
      >
        Skip to main content
      </a>

      <div className="flex min-h-screen">
        {mobileOpen && (
          <div
            className="fixed inset-0 z-30 bg-black/60 lg:hidden"
            onClick={() => setMobileOpen(false)}
            aria-hidden="true"
          />
        )}

        <aside
          aria-label="Primary Sidebar"
          className={`fixed inset-y-0 left-0 z-40 flex flex-col border-r border-slate-800/80 bg-[#0A1124] transition-all duration-200 lg:static ${
            collapsed ? 'w-20' : 'w-64'
          } ${mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'}`}
        >
          <div className="flex h-16 items-center justify-between border-b border-slate-800/80 px-4">
            <div className="flex items-center gap-2.5 overflow-hidden">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500 to-purple-600 shadow-lg shadow-cyan-500/20">
                <Shield className="h-5 w-5 text-white" aria-hidden="true" />
              </div>
              {!collapsed && (
                <div className="truncate">
                  <span className="block text-sm font-bold tracking-tight text-white">AppShield AI</span>
                  <span className="block text-[10px] text-cyan-400">
                    {user?.is_demo ? 'DEMO SANDBOX' : 'Security Monitor'}
                  </span>
                </div>
              )}
            </div>
            <button
              type="button"
              onClick={() => setCollapsed((c) => !c)}
              aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              className="hidden rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white lg:inline-flex"
            >
              {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
            </button>
          </div>

          <nav aria-label="Main navigation" className="flex-1 space-y-1 overflow-y-auto p-3">
            {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
              <NavLink
                key={to}
                to={to}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition ${
                    isActive
                      ? 'bg-gradient-to-r from-cyan-500/20 to-purple-500/10 text-cyan-300 ring-1 ring-cyan-500/30'
                      : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-100'
                  }`
                }
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                {!collapsed && <span className="truncate">{label}</span>}
                {!collapsed && to === '/alerts' && unreadAlerts > 0 && (
                  <span className="ml-auto rounded-full bg-red-500/20 px-2 py-0.5 text-xs font-semibold text-red-400">
                    {unreadAlerts}
                  </span>
                )}
              </NavLink>
            ))}
          </nav>

          <div className="border-t border-slate-800/80 p-3">
            <button
              type="button"
              onClick={handleLogout}
              className="flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium text-red-400 transition hover:bg-red-500/10"
            >
              <LogOut className="h-4 w-4 shrink-0" aria-hidden="true" />
              {!collapsed && <span>{user?.is_demo ? 'Exit Demo' : 'Logout'}</span>}
            </button>
          </div>
        </aside>

        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-3 border-b border-slate-800/80 bg-[#080D1B]/90 px-4 backdrop-blur-md lg:px-6">
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => setMobileOpen(true)}
                aria-label="Open navigation menu"
                className="rounded-lg p-2 text-slate-300 hover:bg-slate-800 lg:hidden"
              >
                <Menu className="h-5 w-5" />
              </button>

              <form onSubmit={handleSearchSubmit} className="relative hidden sm:block">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" aria-hidden="true" />
                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search monitored domains..."
                  aria-label="Search monitored domains"
                  className="w-64 rounded-xl border border-slate-700/80 bg-[#0D152B] py-1.5 pl-9 pr-3 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none lg:w-80"
                />
              </form>
            </div>

            <div className="flex items-center gap-2.5">
              {!user?.is_demo ? (
                <button
                  type="button"
                  onClick={handleEnterDemo}
                  className="hidden items-center gap-1.5 rounded-full border border-purple-500/40 bg-purple-500/10 px-3 py-1 text-xs font-semibold text-purple-300 hover:bg-purple-500/20 md:inline-flex"
                >
                  <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                  Demo Mode
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => setResetOpen(true)}
                  className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/40 bg-amber-500/15 px-3 py-1 text-xs font-semibold text-amber-300 hover:bg-amber-500/25"
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  Reset Demo Data
                </button>
              )}

              <div
                role="status"
                aria-live="polite"
                className={`hidden items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium md:flex ${
                  activeScans > 0
                    ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300'
                    : 'border-slate-700/80 bg-[#0D152B] text-slate-400'
                }`}
              >
                <Activity className={`h-3.5 w-3.5 ${activeScans > 0 ? 'animate-pulse text-cyan-400' : 'text-emerald-400'}`} aria-hidden="true" />
                <span>{user?.is_demo ? 'Simulated Sandbox' : activeScans > 0 ? `${activeScans} scan active` : 'Scanner idle'}</span>
              </div>

              <button
                type="button"
                onClick={() => navigate('/alerts')}
                aria-label={`Notifications (${unreadAlerts} unread)`}
                className="relative rounded-xl border border-slate-700/80 bg-[#0D152B] p-2 text-slate-300 transition hover:border-cyan-500/40 hover:text-white"
              >
                <Bell className="h-4 w-4" aria-hidden="true" />
                {unreadAlerts > 0 && (
                  <span className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-red-500 px-1 text-[10px] font-bold text-white">
                    {unreadAlerts > 9 ? '9+' : unreadAlerts}
                  </span>
                )}
              </button>

              <button
                type="button"
                onClick={toggleTheme}
                aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
                className="rounded-xl border border-slate-700/80 bg-[#0D152B] p-2 text-slate-300 transition hover:border-cyan-500/40 hover:text-white"
              >
                {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
              </button>

              <button
                type="button"
                onClick={() => navigate('/settings')}
                className="flex items-center gap-2 rounded-xl border border-slate-700/80 bg-[#0D152B] px-3 py-1.5 text-left transition hover:border-purple-500/40"
              >
                <div className="flex h-6 w-6 items-center justify-center rounded-full bg-gradient-to-br from-purple-500 to-cyan-500 text-xs font-bold text-white">
                  {user?.name?.charAt(0).toUpperCase() || 'U'}
                </div>
                <span className="hidden max-w-28 truncate text-xs font-medium text-slate-200 sm:inline">
                  {user?.name || 'User'}
                </span>
                {user?.is_demo && (
                  <span className="rounded bg-purple-500/25 px-1.5 py-0.5 text-[10px] font-bold uppercase text-purple-200">
                    DEMO
                  </span>
                )}
              </button>
            </div>
          </header>

          {user?.is_demo && (
            <div
              role="status"
              className="flex flex-wrap items-center justify-between gap-3 border-b border-purple-500/30 bg-gradient-to-r from-purple-950/60 via-[#0D152B] to-cyan-950/50 px-4 py-2.5 text-xs text-purple-100 lg:px-6"
            >
              <div className="flex items-center gap-2">
                <FlaskConical className="h-4 w-4 shrink-0 text-purple-300" aria-hidden="true" />
                <span>
                  <strong>DEMO MODE (Read-Only Simulated Data):</strong> All websites, scans, findings, scores, reports, and alerts shown here are illustrative sample data isolated from production.
                </span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setResetOpen(true)}
                  className="rounded-lg border border-amber-400/40 bg-amber-500/15 px-2.5 py-1 font-semibold text-amber-200 hover:bg-amber-500/25"
                >
                  Reset Demo Data
                </button>
                <button
                  type="button"
                  onClick={handleLogout}
                  className="rounded-lg border border-cyan-400/40 bg-cyan-500/15 px-2.5 py-1 font-semibold text-cyan-200 hover:bg-cyan-500/25"
                >
                  Sign In / Register Real Account
                </button>
              </div>
            </div>
          )}

          {demoNotice && (
            <div role="status" className="mx-4 mt-4 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-xs text-emerald-300 lg:mx-6">
              {demoNotice}
            </div>
          )}

          <main id="content" tabIndex={-1} className="flex-1 p-4 lg:p-6 focus:outline-none">
            <Outlet />
          </main>
        </div>
      </div>

      <ModalDialog open={resetOpen} onClose={() => setResetOpen(false)} title="Reset Demo Data?">
        <div className="space-y-4 text-sm text-slate-300">
          <p>
            This will restore the sample demo websites (<code>secure-demo.example</code>,{' '}
            <code>warning-demo.example</code>, <code>critical-demo.example</code>), 12 simulated scans, sample findings,
            demo reports, and demo alerts to their initial state.
          </p>
          <p className="text-xs text-emerald-400">
            Real user accounts and production MongoDB collections will not be modified.
          </p>
          <div className="flex justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={() => setResetOpen(false)}
              className="rounded-xl border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={resetting}
              onClick={handleResetDemo}
              className="rounded-xl bg-amber-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-60"
            >
              {resetting ? 'Resetting...' : 'Confirm Reset'}
            </button>
          </div>
        </div>
      </ModalDialog>
    </div>
  );
};
