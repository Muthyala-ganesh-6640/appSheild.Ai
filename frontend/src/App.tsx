import React from 'react';
import { BrowserRouter, Link, Navigate, Outlet, Route, Routes } from 'react-router-dom';
import { Shield } from 'lucide-react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ThemeProvider } from './context/ThemeContext';
import { DashboardLayout } from './layouts/DashboardLayout';
import { LoginPage } from './pages/LoginPage';
import { RegisterPage } from './pages/RegisterPage';
import { OverviewPage } from './pages/OverviewPage';
import { WebsitesPage } from './pages/WebsitesPage';
import { ScansPage } from './pages/ScansPage';
import { VulnerabilitiesPage } from './pages/VulnerabilitiesPage';
import { AdvisorPage } from './pages/AdvisorPage';
import { ReportsPage } from './pages/ReportsPage';
import { AlertsPage } from './pages/AlertsPage';
import { HistoryPage } from './pages/HistoryPage';
import { SettingsPage } from './pages/SettingsPage';
import { UserGuidePage } from './pages/UserGuidePage';

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#080D1B] text-sm text-slate-400">
        Verifying session...
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
};

const PublicOnlyRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading } = useAuth();
  if (loading) return null;
  if (user) return <Navigate to="/dashboard" replace />;
  return <>{children}</>;
};

const PublicGuideShell: React.FC = () => (
  <div className="min-h-screen bg-[#080D1B] text-slate-100">
    <header className="sticky top-0 z-20 flex h-16 items-center justify-between border-b border-slate-800/80 bg-[#080D1B]/95 px-4 backdrop-blur-md lg:px-8">
      <Link to="/login" className="flex items-center gap-2.5">
        <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500 to-purple-600 shadow-lg shadow-cyan-500/20">
          <Shield className="h-5 w-5 text-white" aria-hidden="true" />
        </div>
        <div>
          <span className="block text-sm font-bold text-white">AppShield AI</span>
          <span className="block text-[10px] text-cyan-400">Help Center</span>
        </div>
      </Link>
      <div className="flex items-center gap-2.5">
        <Link
          to="/login"
          className="rounded-xl border border-slate-700 px-3.5 py-1.5 text-xs font-semibold text-slate-200 hover:border-cyan-500/40"
        >
          Login
        </Link>
        <Link
          to="/register"
          className="rounded-xl bg-gradient-to-r from-cyan-500 to-purple-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:brightness-110"
        >
          Create Account
        </Link>
      </div>
    </header>
    <main className="mx-auto max-w-7xl p-4 lg:p-8">
      <Outlet />
    </main>
  </div>
);

const ConditionalGuideRoute: React.FC = () => {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#080D1B] text-sm text-slate-400">
        Loading User Guide...
      </div>
    );
  }
  return user ? <DashboardLayout /> : <PublicGuideShell />;
};

export function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route
              path="/login"
              element={
                <PublicOnlyRoute>
                  <LoginPage />
                </PublicOnlyRoute>
              }
            />
            <Route
              path="/register"
              element={
                <PublicOnlyRoute>
                  <RegisterPage />
                </PublicOnlyRoute>
              }
            />
            <Route element={<ConditionalGuideRoute />}>
              <Route path="/user-guide" element={<UserGuidePage />} />
            </Route>
            <Route
              element={
                <ProtectedRoute>
                  <DashboardLayout />
                </ProtectedRoute>
              }
            >
              <Route path="/dashboard" element={<OverviewPage />} />
              <Route path="/websites" element={<WebsitesPage />} />
              <Route path="/scans" element={<ScansPage />} />
              <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
              <Route path="/advisor" element={<AdvisorPage />} />
              <Route path="/reports" element={<ReportsPage />} />
              <Route path="/alerts" element={<AlertsPage />} />
              <Route path="/history" element={<HistoryPage />} />
              <Route path="/settings" element={<SettingsPage />} />
            </Route>
            <Route path="*" element={<Navigate to="/dashboard" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </ThemeProvider>
  );
}

export default App;
