import { BrowserRouter, Link, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { Compass, Network, RefreshCw, ShieldCheck } from 'lucide-react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { AppearanceProvider } from './context/AppearanceContext';
import { ToastProvider } from './context/ToastContext';
import { ChangesProvider } from './context/ChangesContext';
import { AppShell } from './components/AppShell';
import { ErrorBoundary } from './components/ErrorBoundary';
import { LoginPage } from './pages/LoginPage';
import { OverviewPage } from './pages/OverviewPage';
import { InterfacesPage } from './pages/InterfacesPage';
import { RoutingPage } from './pages/RoutingPage';
import { WanPage } from './pages/WanPage';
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
import { SettingsPage } from './pages/SettingsPage';
import { UsersPage } from './pages/UsersPage';
import { AccountSecurityPage } from './pages/AccountSecurityPage';
import { SecretsPage } from './pages/SecretsPage';

function BootScreen({ error, onRetry }: { error?: string | null; onRetry?: () => void }) {
  return (
    <div className="boot-screen">
      <div className="boot-card">
        <span className="boot-mark brand-mark" aria-hidden="true">
          <Network size={20} strokeWidth={2.2} />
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
  const { meta } = useAuth();
  const containersEnabled = meta?.features?.containers !== false;
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route element={<ProtectedShell />}>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/interfaces" element={<InterfacesPage />} />
        <Route path="/routing" element={<RoutingPage />} />
        <Route path="/wan" element={<WanPage />} />
        <Route path="/nat" element={<NatPage />} />
        <Route path="/dhcp" element={<DhcpPage />} />
        <Route path="/clients" element={<ClientsPage />} />
        <Route path="/traffic" element={<TrafficPage />} />
        <Route path="/firewall" element={<FirewallPage />} />
        <Route path="/firewall/objects" element={<FirewallObjectsPage />} />
        {containersEnabled && <Route path="/apps" element={<AppCenterPage />} />}
        {containersEnabled && <Route path="/containers" element={<ContainersPage />} />}
        <Route path="/vpn" element={<VpnPage />} />
        <Route path="/diagnostics" element={<DiagnosticsPage />} />
        <Route path="/security" element={<SecurityPage />} />
        <Route path="/system" element={<SystemPage />} />
        <Route path="/settings" element={<SettingsPage />} />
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
          <AppearanceProvider>
            <ErrorBoundary>
              <AppRoutes />
            </ErrorBoundary>
          </AppearanceProvider>
        </ToastProvider>
      </AuthProvider>
    </BrowserRouter>
  );
}
