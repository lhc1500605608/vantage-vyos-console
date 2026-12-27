import { BrowserRouter, Link, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { Compass, RefreshCw, ShieldCheck } from 'lucide-react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ToastProvider } from './context/ToastContext';
import { ChangesProvider } from './context/ChangesContext';
import { AppShell } from './components/AppShell';
import { ErrorBoundary } from './components/ErrorBoundary';
import { LoginPage } from './pages/LoginPage';
import { OverviewPage } from './pages/OverviewPage';
import { InterfacesPage } from './pages/InterfacesPage';
import { RoutingPage } from './pages/RoutingPage';
import { NatPage } from './pages/NatPage';
import { DhcpPage } from './pages/DhcpPage';
import { ClientsPage } from './pages/ClientsPage';
import { TrafficPage } from './pages/TrafficPage';
import { FirewallPage } from './pages/FirewallPage';
import { FirewallObjectsPage } from './pages/FirewallObjectsPage';
import { DiagnosticsPage } from './pages/DiagnosticsPage';
import { AppCenterPage } from './pages/AppCenterPage';
import { ContainersPage } from './pages/ContainersPage';
import { VpnPage } from './pages/VpnPage';
import { SecurityPage } from './pages/SecurityPage';
import { SystemPage } from './pages/SystemPage';
import { UsersPage } from './pages/UsersPage';
import { AccountSecurityPage } from './pages/AccountSecurityPage';
import { SecretsPage } from './pages/SecretsPage';

function BootScreen({ error, onRetry }: { error?: string | null; onRetry?: () => void }) {
  return (
    <div className="boot-screen">
      <div className="boot-card">
        <span className="boot-mark">
          <svg viewBox="0 0 36 36" width="44" height="44">
            <rect width="36" height="36" rx="11" fill="url(#bootGradient)" />
            <defs>
              <linearGradient id="bootGradient" x1="0" y1="0" x2="36" y2="36" gradientUnits="userSpaceOnUse">
                <stop stopColor="#d7fa7d" />
                <stop offset="1" stopColor="#54d4a4" />
              </linearGradient>
            </defs>
            <path d="M9.5 23.5c5.3-.6 4.1-10.7 10.6-10.7h5.3" fill="none" stroke="#0c241c" strokeWidth="2.8" strokeLinecap="round" />
            <circle cx="9.5" cy="23.5" r="3" fill="#0c241c" />
            <circle cx="25.7" cy="12.8" r="3" fill="#0c241c" />
          </svg>
        </span>
        {error ? (
          <>
            <h1>无法连接控制台服务</h1>
            <p>{error}</p>
            <button type="button" className="btn btn-primary" onClick={onRetry}>
              <RefreshCw size={15} /> 重新连接
            </button>
          </>
        ) : (
          <>
            <h1>正在打开 Vantage</h1>
            <p>准备网络运营工作台…</p>
            <span className="boot-loader" aria-hidden="true" />
          </>
        )}
      </div>
    </div>
  );
}

function ProtectedShell() {
  const { user, loading, loadError, reload } = useAuth();
  const location = useLocation();
  if (loading) return <BootScreen />;
  if (loadError) return <BootScreen error={loadError} onRetry={() => void reload()} />;
  if (!user) {
    const from = `${location.pathname}${location.search}`;
    return <Navigate to="/login" replace state={{ from: from === '/' ? '/' : from }} />;
  }
  return (
    <ChangesProvider>
      <AppShell />
    </ChangesProvider>
  );
}

function NotFoundPage() {
  return (
    <div className="page not-found-page">
      <div className="card not-found-card">
        <span className="not-found-icon"><Compass size={34} /></span>
        <div className="eyebrow">404 · ROUTE NOT FOUND</div>
        <h1>这条路由没有下一跳</h1>
        <p>你访问的页面不存在，可能链接已经变更，或该功能尚未启用。</p>
        <Link to="/" className="btn btn-primary">
          <ShieldCheck size={15} /> 返回网络概览
        </Link>
      </div>
    </div>
  );
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route element={<ProtectedShell />}>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/interfaces" element={<InterfacesPage />} />
        <Route path="/routing" element={<RoutingPage />} />
        <Route path="/nat" element={<NatPage />} />
        <Route path="/dhcp" element={<DhcpPage />} />
        <Route path="/clients" element={<ClientsPage />} />
        <Route path="/traffic" element={<TrafficPage />} />
        <Route path="/firewall" element={<FirewallPage />} />
        <Route path="/firewall/objects" element={<FirewallObjectsPage />} />
        <Route path="/apps" element={<AppCenterPage />} />
        <Route path="/containers" element={<ContainersPage />} />
        <Route path="/vpn" element={<VpnPage />} />
        <Route path="/diagnostics" element={<DiagnosticsPage />} />
        <Route path="/security" element={<SecurityPage />} />
        <Route path="/system" element={<SystemPage />} />
        <Route path="/admin/users" element={<UsersPage />} />
        <Route path="/account/security" element={<AccountSecurityPage />} />
        <Route path="/admin/secrets" element={<SecretsPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <ToastProvider>
          <ErrorBoundary>
            <AppRoutes />
          </ErrorBoundary>
        </ToastProvider>
      </AuthProvider>
    </BrowserRouter>
  );
}
