import type { ReactNode } from "react";
import { useLocation } from "react-router-dom";
import { AppBar } from "./AppBar";
import { BackboneBanner } from "./BackboneBanner";
import { TopBar } from "./TopBar";

/** Título de cada pantalla. */
const ROUTE_TITLES: Record<string, string> = {
  "/dashboard": "Dashboard operacional",
  "/incidents": "Gestión de incidentes",
  "/graph": "Grafo de incidentes",
  "/analysis": "Módulo de IA explicable",
  "/search": "Búsqueda de logs",
  "/reports": "Reportes",
  "/settings": "Configuración",
  "/audit": "Auditoría",
};

/** Estructura de la app: barra superior, título de página y contenido desplazable. */
export function Layout({ children }: { children: ReactNode }) {
  const { pathname } = useLocation();

  return (
    <div className="flex h-full flex-col">
      <AppBar />
      <BackboneBanner />
      <TopBar title={ROUTE_TITLES[pathname] ?? "METRIAGE"} />
      <main className="min-h-0 flex-1 overflow-y-auto p-4">{children}</main>
    </div>
  );
}
