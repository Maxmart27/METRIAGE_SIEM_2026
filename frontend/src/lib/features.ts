// Etiquetas legibles de las features del STGCN: la única tabla del frontend. Las
// claves son las de `services/inference/loader.py::FEATURE_NAMES`, igual que en
// `services/xai_nlg/nlg.py::_FEATURE_LABELS`, y `tests/test_frontend_features.py`
// verifica la paridad. Una clave desconocida se muestra cruda (`featureLabel`).
export const FEATURE_LABELS: Record<string, string> = {
  // Comunes a los cuatro pilares
  out_flows: "Conexiones salientes",
  in_flows: "Conexiones entrantes",
  out_bytes_log: "Bytes enviados",
  in_bytes_log: "Bytes recibidos",
  distinct_peers: "Pares distintos",
  novel_edges: "Conexiones novedosas",
  validated_frac: "Proporción validada",
  degree: "Grado en la ventana",
  total_events: "Eventos en la ventana",
  local_clustering: "Agrupamiento local",
  k_core: "Núcleo k del vecindario",
  // P1 identidad
  p1_auth_events: "Autenticaciones",
  p1_auth_targets: "Destinos de autenticación",
  p1_failed_logins: "Autenticaciones fallidas",
  p1_novel_auth: "Autenticaciones nunca vistas",
  // P2 host
  p2_exec_events: "Ejecuciones de procesos",
  p2_distinct_binaries: "Binarios distintos",
  p2_novel_binaries: "Binarios nunca ejecutados",
  // P3 red
  p3_flow_events: "Flujos de red",
  p3_distinct_ports: "Puertos distintos",
  p3_novel_peers: "Pares de red nunca vistos",
  // P4 aplicación / base de datos
  p4_req_events: "Peticiones a aplicaciones",
  p4_distinct_objects: "Endpoints distintos",
  p4_payload_log: "Volumen de las peticiones",
  p4_novel_objects: "Endpoints nunca pedidos",
  // Máscaras de disponibilidad (ADR-12)
  mask_identity: "Sensor de identidad",
  mask_host: "Sensor de host",
  mask_network: "Sensor de red",
  mask_appdb: "Sensor de aplicación/BD",
};

export function featureLabel(name: string): string {
  return FEATURE_LABELS[name] ?? name;
}

/** Método de atribución firmada (ADR-15): sus barras llevan signo. */
export const IG_METHOD = "integrated_gradients";
