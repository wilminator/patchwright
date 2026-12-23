// Client-side routes. The Go server returns index.html for any unknown
// non-API path, so deep links like /servers/12 work on reload.

import { Suspense, lazy } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { RequireAuth } from "./auth";
import Layout from "./components/Layout";
import LoginPage from "./pages/Login";
import ServersPage from "./pages/Servers";
import ServerDetailPage from "./pages/ServerDetail";
import ServerFormPage from "./pages/ServerForm";
import JobsPage from "./pages/Jobs";
import JobDetailPage from "./pages/JobDetail";
import CredentialsPage from "./pages/Credentials";
import SshCertificatesPage from "./pages/SshCertificates";
import UsersPage from "./pages/Users";
import GroupsPage from "./pages/Groups";
import RoleMappingsPage from "./pages/RoleMappings";
import AuditPage from "./pages/Audit";
import AppsPage from "./pages/Apps";
import DiscoveryPage from "./pages/Discovery";
import RepositoriesPage from "./pages/Repositories";
import ArtifactsPage from "./pages/Artifacts";
import DeploymentsPage from "./pages/Deployments";
import DeploymentDetailPage from "./pages/DeploymentDetail";
import SettingsPage from "./pages/Settings";
import ServiceAccountsPage from "./pages/ServiceAccounts";
import DevicePage from "./pages/Device";
import MySessionsPage from "./pages/MySessions";
import SchedulesPage from "./pages/Schedules";
import ValidationScriptsPage from "./pages/ValidationScripts";
import SnapshotProvidersPage from "./pages/SnapshotProviders";
import BaselinesPage from "./pages/Baselines";
import ImportPage from "./pages/Import";
import AgentsPage from "./pages/Agents";
import { ReportPage, ReportsIndexPage } from "./pages/Reports";

// The dependency graph pulls in Cytoscape and ELK (~1 MB), so it is split
// into its own chunk that only loads when someone opens the page.
const DependenciesPage = lazy(() => import("./pages/Dependencies"));

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        element={
          <RequireAuth>
            <Layout />
          </RequireAuth>
        }
      >
        <Route index element={<Navigate to="/servers" replace />} />
        <Route path="servers" element={<ServersPage />} />
        <Route path="servers/new" element={<ServerFormPage />} />
        <Route path="servers/:id" element={<ServerDetailPage />} />
        <Route path="servers/:id/edit" element={<ServerFormPage />} />
        <Route
          path="dependencies"
          element={
            <Suspense fallback={<div className="page-loading">Loading graph…</div>}>
              <DependenciesPage />
            </Suspense>
          }
        />
        <Route path="jobs" element={<JobsPage />} />
        <Route path="jobs/:id" element={<JobDetailPage />} />
        <Route path="credentials" element={<CredentialsPage />} />
        <Route path="ssh-certificates" element={<SshCertificatesPage />} />
        <Route path="users" element={<UsersPage />} />
        <Route path="groups" element={<GroupsPage />} />
        <Route path="role-mappings" element={<RoleMappingsPage />} />
        <Route path="audit" element={<AuditPage />} />
        <Route path="apps" element={<AppsPage />} />
        <Route path="discovery" element={<DiscoveryPage />} />
        <Route path="repositories" element={<RepositoriesPage />} />
        <Route path="artifacts" element={<ArtifactsPage />} />
        <Route path="deployments" element={<DeploymentsPage />} />
        <Route path="deployments/:id" element={<DeploymentDetailPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="service-accounts" element={<ServiceAccountsPage />} />
        <Route path="device" element={<DevicePage />} />
        <Route path="my-sessions" element={<MySessionsPage />} />
        <Route path="baselines" element={<BaselinesPage />} />
        <Route path="schedules" element={<SchedulesPage />} />
        <Route path="validation-scripts" element={<ValidationScriptsPage />} />
        <Route path="snapshot-providers" element={<SnapshotProvidersPage />} />
        <Route path="import" element={<ImportPage />} />
        <Route path="agents" element={<AgentsPage />} />
        <Route path="reports" element={<ReportsIndexPage />} />
        <Route path="reports/:key" element={<ReportPage />} />
        <Route path="*" element={<div className="pad">Page not found.</div>} />
      </Route>
    </Routes>
  );
}
