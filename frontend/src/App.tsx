import { Navigate, Route, Routes } from "react-router-dom";
import { ReactNode } from "react";
import Layout from "./components/Layout";
import DashboardPage from "./pages/DashboardPage";
import HostsPage from "./pages/HostsPage";
import HostDetailPage from "./pages/HostDetailPage";
import UploadPage from "./pages/UploadPage";
import SiemImportPage from "./pages/SiemImportPage";
import ClickHouseImportPage from "./pages/ClickHouseImportPage";
import HistoryPage from "./pages/HistoryPage";
import AnalysisPage from "./pages/AnalysisPage";
import BaselinesPage from "./pages/BaselinesPage";
import BaselineDetailPage from "./pages/BaselineDetailPage";
import EventsPage from "./pages/EventsPage";
import ReportsPage from "./pages/ReportsPage";
import SettingsPage from "./pages/SettingsPage";
import LoginPage from "./pages/LoginPage";
import MatrixPage from "./pages/MatrixPage";
import OacCompliancePage from "./pages/OacCompliancePage";
import UsersPage from "./pages/admin/UsersPage";
import OrganizationsPage from "./pages/admin/OrganizationsPage";
import RolesPage from "./pages/admin/RolesPage";
import AuditPage from "./pages/admin/AuditPage";
import UpdatesPage from "./pages/admin/UpdatesPage";
import SystemSettingsPage from "./pages/admin/SystemSettingsPage";
import { useAuth } from "./auth";

export function RequirePerm({ perm, children }: { perm: string; children: ReactNode }) {
  const { can, ready, token, permissions, authMode } = useAuth();
  if (!ready) return <div className="text-sm text-ink-600">Загрузка…</div>;
  // Token present but permissions not hydrated yet (login race) — wait, don't flash deny.
  if (authMode !== "none" && token && permissions.length === 0) {
    return <div className="text-sm text-ink-600">Загрузка…</div>;
  }
  if (!can(perm)) {
    return (
      <div className="panel p-6">
        <h1 className="page-title">Нет доступа</h1>
        <p className="page-subtitle">Недостаточно прав: {perm}</p>
      </div>
    );
  }
  return <>{children}</>;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        path="/*"
        element={
          <Layout>
            <Routes>
              <Route path="/" element={<RequirePerm perm="hosts.read"><DashboardPage /></RequirePerm>} />
              <Route path="/hosts" element={<RequirePerm perm="hosts.read"><HostsPage /></RequirePerm>} />
              <Route path="/hosts/:id" element={<RequirePerm perm="hosts.read"><HostDetailPage /></RequirePerm>} />
              <Route path="/matrix" element={<RequirePerm perm="matrix.read"><MatrixPage /></RequirePerm>} />
              <Route path="/oac" element={<RequirePerm perm="analyses.read"><OacCompliancePage /></RequirePerm>} />
              <Route path="/upload" element={<RequirePerm perm="upload.run"><UploadPage /></RequirePerm>} />
              <Route path="/siem" element={<RequirePerm perm="upload.run"><SiemImportPage /></RequirePerm>} />
              <Route path="/clickhouse" element={<RequirePerm perm="upload.run"><ClickHouseImportPage /></RequirePerm>} />
              <Route path="/history" element={<RequirePerm perm="analyses.read"><HistoryPage /></RequirePerm>} />
              <Route path="/analyses/:id" element={<RequirePerm perm="analyses.read"><AnalysisPage /></RequirePerm>} />
              <Route path="/baselines" element={<RequirePerm perm="baselines.read"><BaselinesPage /></RequirePerm>} />
              <Route path="/baselines/:id" element={<RequirePerm perm="baselines.read"><BaselineDetailPage /></RequirePerm>} />
              <Route path="/events" element={<RequirePerm perm="catalog.read"><EventsPage /></RequirePerm>} />
              <Route path="/reports" element={<RequirePerm perm="analyses.export"><ReportsPage /></RequirePerm>} />
              <Route path="/settings" element={<SettingsPage />} />
              <Route
                path="/admin/organizations"
                element={
                  <RequirePerm perm="org.read">
                    <OrganizationsPage />
                  </RequirePerm>
                }
              />
              <Route
                path="/admin/users"
                element={
                  <RequirePerm perm="org.members.read">
                    <UsersPage />
                  </RequirePerm>
                }
              />
              <Route
                path="/admin/roles"
                element={
                  <RequirePerm perm="roles.read">
                    <RolesPage />
                  </RequirePerm>
                }
              />
              <Route
                path="/admin/audit"
                element={
                  <RequirePerm perm="audit.read">
                    <AuditPage />
                  </RequirePerm>
                }
              />
              <Route
                path="/admin/settings"
                element={
                  <RequirePerm perm="settings.read">
                    <SystemSettingsPage />
                  </RequirePerm>
                }
              />
              <Route
                path="/admin/updates"
                element={
                  <RequirePerm perm="updates.check">
                    <UpdatesPage />
                  </RequirePerm>
                }
              />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </Layout>
        }
      />
    </Routes>
  );
}