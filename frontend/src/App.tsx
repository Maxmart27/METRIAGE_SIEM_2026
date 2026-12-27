import { useEffect } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { useAuth } from "@/auth/AuthContext";
import { ErrorBoundary } from "@/components/ErrorBoundary";
import { Layout } from "@/components/Layout";
import { Loading } from "@/components/States";
import { bindUser } from "@/lib/theme";
import { ChangePassword } from "@/pages/ChangePassword";
import { Dashboard } from "@/pages/Dashboard";
import { Incidents } from "@/pages/Incidents";
import { IncidentGraph } from "@/pages/IncidentGraph";
import { Login } from "@/pages/Login";
import { LogSearch } from "@/pages/LogSearch";
import { AuditView } from "@/pages/Audit";
import { Reports } from "@/pages/Reports";
import { Settings } from "@/pages/Settings";
import { XAIAnalysis } from "@/pages/XAIAnalysis";

/**
 * Exige sesión; sin ella manda a /login recordando el destino. Una cuenta con
 * clave temporal sólo ve el cambio de contraseña: la API aplica el mismo bloqueo.
 */
function RequireAuth({ children }: { children: JSX.Element }) {
  const { me, loading, mustChangePassword } = useAuth();
  const location = useLocation();
  if (loading) return <Loading label="Verificando sesión…" />;
  if (!me) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  if (mustChangePassword) return <ChangePassword />;
  return children;
}

/** Rutas de líderes (Dashboard y Reportes): exigen `dashboard:read`. */
function RequireLead({ children }: { children: JSX.Element }) {
  const { can } = useAuth();
  return can("dashboard:read") ? children : <Navigate to="/incidents" replace />;
}

export function App() {
  const { homeRoute, loading, me } = useAuth();
  // Cambiar de pantalla limpia un error anterior de `ErrorBoundary`.
  const { pathname } = useLocation();

  // El tema es una preferencia por usuario: se asocia al de la sesión.
  const username = me?.username ?? null;
  useEffect(() => bindUser(username), [username]);

  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route
        path="/*"
        element={
          <RequireAuth>
            <Layout>
              <ErrorBoundary resetKey={pathname}>
                <Routes>
                  <Route
                    path="/"
                    element={
                      loading && !me ? <Loading /> : <Navigate to={homeRoute} replace />
                    }
                  />
                  <Route
                    path="/dashboard"
                    element={
                      <RequireLead>
                        <Dashboard />
                      </RequireLead>
                    }
                  />
                  <Route path="/incidents" element={<Incidents />} />
                  <Route path="/graph" element={<IncidentGraph />} />
                  <Route path="/analysis" element={<XAIAnalysis />} />
                  <Route path="/search" element={<LogSearch />} />
                  <Route
                    path="/reports"
                    element={
                      <RequireLead>
                        <Reports />
                      </RequireLead>
                    }
                  />
                  <Route path="/settings" element={<Settings />} />
                  <Route path="/audit" element={<AuditView />} />
                  <Route path="*" element={<Navigate to={homeRoute} replace />} />
                </Routes>
              </ErrorBoundary>
            </Layout>
          </RequireAuth>
        }
      />
    </Routes>
  );
}
