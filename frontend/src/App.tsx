import { lazy, Suspense } from "react";
import { Route, Routes } from "react-router-dom";
import Layout from "@/components/Layout";
import { NAV } from "@/components/nav";
import { Spinner } from "@/components/ui";
import { useAuth } from "@/lib/auth";
import DashboardPage from "@/pages/DashboardPage";
import LoginPage from "@/pages/LoginPage";
import ModulePage from "@/pages/ModulePage";
import ReportsPage from "@/pages/ReportsPage";
import SettingsPage from "@/pages/SettingsPage";
import ToolsPage from "@/pages/ToolsPage";

// Módulos pesados (mapas, gráficos) se cargan bajo demanda.
const IpPage = lazy(() => import("@/pages/IpPage"));
const NetworkPage = lazy(() => import("@/pages/NetworkPage"));
const DnsPage = lazy(() => import("@/pages/DnsPage"));
const OsintPage = lazy(() => import("@/pages/OsintPage"));
const ThreatPage = lazy(() => import("@/pages/ThreatPage"));
const WebSecPage = lazy(() => import("@/pages/WebSecPage"));
const GeoPage = lazy(() => import("@/pages/GeoPage"));
const ForensicsPage = lazy(() => import("@/pages/ForensicsPage"));
const lazyEl = (el: React.ReactNode) => <Suspense fallback={<Spinner />}>{el}</Suspense>;

export default function App() {
  const { status, loading } = useAuth();
  if (loading) return <div className="flex h-full items-center justify-center"><Spinner label="Conectando con la API…" /></div>;
  if (!status?.authenticated) return <LoginPage />;
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<DashboardPage />} />
        <Route path="network" element={lazyEl(<NetworkPage />)} />
        <Route path="ip" element={lazyEl(<IpPage />)} />
        <Route path="dns" element={lazyEl(<DnsPage />)} />
        <Route path="osint" element={lazyEl(<OsintPage />)} />
        <Route path="cti" element={lazyEl(<ThreatPage />)} />
        <Route path="websec" element={lazyEl(<WebSecPage />)} />
        <Route path="geo" element={lazyEl(<GeoPage />)} />
        <Route path="forensics" element={lazyEl(<ForensicsPage />)} />
        <Route path="tools" element={<ToolsPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="settings" element={<SettingsPage />} />
        {NAV.filter((n) => n.module && !["network", "ip", "dns"].includes(n.module)).map((n) => <Route key={n.to} path={n.to.slice(1)} element={<ModulePage item={n} />} />)}
        <Route path="*" element={<DashboardPage />} />
      </Route>
    </Routes>
  );
}
