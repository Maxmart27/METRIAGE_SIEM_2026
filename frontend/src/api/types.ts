// Tipos de las respuestas de la SOC API (ver services/soc_api/routers/*).

export interface Me {
  id: number;
  username: string;
  full_name: string | null;
  team: string | null;
  segment: string | null;
  roles: string[];
  permissions: string[];
  is_superuser: boolean;
  /** Clave temporal del alta: la API bloquea todo hasta que se cambia. */
  must_change_password: boolean;
  /** Tercero al que pertenece (ADR-27); `null` = personal interno. */
  party_id?: number | null;
  /** Tiene alcance: ve sólo las alertas de sus `access_scopes`. */
  restricted?: boolean;
  /** Segundo factor (TOTP) activo. */
  mfa_enabled?: boolean;
}

/** Cuerpo de `POST /auth/login`. `otp` sólo si la cuenta tiene MFA. */
export interface LoginRequest {
  username: string;
  password: string;
  remember: boolean;
  otp?: string;
}

/** Respuestas con un token nuevo: los anteriores quedaron revocados. */
export interface TokenRefresh {
  access_token: string;
  expires_in: number;
}

/** `POST /auth/mfa/enroll` y `POST /users/{id}/mfa`: el secreto se ve una sola vez. */
export interface MfaEnrollment {
  secret: string;
  uri: string;
  id?: number;
  username?: string;
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: Me;
}

export type Severity = "critical" | "high" | "medium" | "low";

/**
 * Regla determinista que cerró la alerta (`feedback_fp_sin_novedad`) o propuso
 * cerrarla (`severidad_auto_resuelta`). Etiquetas en `@/lib/autoClose`.
 */
export type AutoCloseRule = "feedback_fp_sin_novedad" | "severidad_auto_resuelta";

export interface MitreTechnique {
  id: string;
  name: string;
}

export interface AlertListItem {
  id: number;
  created_at: string;
  window: { start: string; end: string };
  score: number;
  confidence: number;
  severity: Severity;
  status: string;
  title: string | null;
  description: string | null;
  environment: string | null;
  mitre: MitreTechnique[];
  ip: string | null;
  target_nodes: string[];
  target_edges: Array<Record<string, unknown>>;
  assigned_to: number | null;
  analyst: string | null;
  analyst_initials: string | null;
  team: string | null;
  auto_resolution_proposed: boolean;
  auto_close_rule: AutoCloseRule | null; // qué regla actuó; null = ninguna
  // Consecuencias de veredictos anteriores
  suppressed: boolean; // cerrada por la regla determinista de supresión (veredicto FP previo)
  suppressed_reason: string | null;
  severity_reason: string | null; // por qué se escaló la criticidad
  prior_alert_id: number | null; // la alerta que originó la decisión
  // Deduplicación
  occurrences: number; // ventanas de inferencia que reobservaron el incidente
  last_seen_at: string | null;
  // SLA y escalación al líder
  sla_deadline: string | null; // plazo de atención; null = sin SLA
  sla_breached: boolean; // venció sin respuesta humana
  escalated_at: string | null;
  escalated_auto: boolean; // la escaló la pasada de SLA, no una persona
  escalated_by: number | null;
  escalated_by_name: string | null;
  escalated_to: number | null; // líder corresponsable (el asignado sigue a cargo)
  escalated_to_name: string | null;
  escalation_reason: string | null;
  // Agrupación en un incidente
  merged_into_id: number | null; // absorbida por esa principal (estado `merged`)
  merged_at: string | null;
  merged_count: number; // cuántas absorbió esta principal
  merged: MergedAlert[]; // las absorbidas: el acordeón de la bandeja
}

/** Una alerta absorbida, como la lista su principal. */
export interface MergedAlert {
  id: number;
  title: string | null; // enmascarado con el nivel del rol
  severity: Severity;
  created_at: string;
  merged_at: string | null;
  previous_status: string | null; // el estado al que vuelve si se desagrupa
}

/** `POST /alerts/merge` y `POST /alerts/{id}/unmerge`. */
export interface MergeResult {
  status: string;
  alert_id: number; // la principal
  merged: number[]; // las absorbidas que le quedan
  severity: Severity | null;
  previous_severity: Severity | null;
  assets: number;
  released?: number; // sólo al desagrupar
}

/** `POST /alerts/{id}/escalate`. */
export interface EscalateResult {
  status: string;
  alert_id: number;
  escalated_to: number;
  assigned_to: number | null;
  autoasignada: boolean; // no tenía analista: quedó asignada a quien escaló
}

/** Un aviso de la campana (`GET /notifications`). */
export interface NotificationItem {
  id: number;
  kind: "escalation" | "sla_breach";
  alert_id: number;
  created_at: string;
  read_at: string | null;
  title: string | null; // enmascarado con el nivel del rol
  severity: Severity;
  status: string;
  actor: string | null; // null = el sistema (SLA vencido)
}

export interface NotificationsResponse {
  unread: number;
  items: NotificationItem[];
}

/** Respuesta paginada de `GET /alerts`. */
export interface AlertPage {
  count: number; // registros en esta página
  total: number; // registros que cumplen los filtros
  limit: number;
  offset: number;
  items: AlertListItem[];
}

export interface Explanation {
  text: string;
  // Máscara de features de GNNExplainer (`mask_importance`): una magnitud sin
  // signo, no una contribución al score.
  features: Record<string, number>;
  subgraph: { edges?: unknown[]; top_peers?: string[]; method?: string };
  generated_at: string;
  // Atribución por feature (ADR-15): `integrated_gradients`, o `unavailable` si
  // puntuó el detector de arranque en frío; `null` si la explicación no la tiene.
  method?: string | null;
  // Parámetros para reproducirla: pasos, tolerancia, `completeness_gap`, `logit`,
  // `baseline_logit`…
  params?: Record<string, unknown>;
  model_version?: string | null;
  // Integrated Gradients, con signo: suma `params.logit − params.baseline_logit`.
  feature_attribution?: Record<string, number>;
}

/** Última resolución vigente de la alerta (una revertida no aparece). */
export interface Resolution {
  verdict: string;
  notes: string | null;
  graduated_edges: unknown[]; // FP → [:MANTIENE_AUTORIZADO]
  confirmed_edges: unknown[]; // TP → [:CONFIRMADO_MALICIOSO]
  resolved_at: string;
  analyst_id: number | null;
  auto: boolean;
  reviewed: boolean;
}

export type Verdict = "false_positive" | "true_positive" | "inconclusive";

/** Respuesta de `POST /alerts/{id}/feedback`: el efecto del cierre en el grafo. */
export interface FeedbackResult {
  status: string;
  alert_id: number;
  verdict: Verdict;
  graduated_edges: Array<{ src: string; dst: string }>; // → [:MANTIENE_AUTORIZADO]
  confirmed_edges: Array<{ src: string; dst: string }>; // → [:CONFIRMADO_MALICIOSO]
  /** Activos que el analista declaró parte de la empresa (no se podan). */
  retained_assets?: Array<{ asset_id: string; reason: string }>;
}

/** Arista que la reversión borró del grafo, o conservó porque otra resolución la cita. */
export interface RevertedEdge {
  src: string;
  dst: string;
  rel: "MANTIENE_AUTORIZADO" | "CONFIRMADO_MALICIOSO";
}

/** Respuesta de `POST /alerts/{id}/feedback/revert`. */
export interface RevertResult {
  status: string;
  alert_id: number;
  resolution_id: number;
  verdict: Verdict;
  reason: string;
  removed_edges: RevertedEdge[]; // borradas de Neo4j
  kept_edges: RevertedEdge[]; // otra resolución vigente cita el mismo par
  reopened: boolean; // false = queda otro veredicto humano vigente
  alert_status: string;
  unsuppressed_alerts: number[]; // suprimidas por este FP que vuelven a la bandeja
}

/** Veredicto propuesto por un tercero que espera la aprobación interna (ADR-27). */
export interface VerdictProposal {
  id: number;
  verdict: Verdict;
  notes: string | null;
  retain: Array<{ asset_id: string; reason: string }>;
  created_at: string;
  proposed_by: number;
  proposed_by_name: string | null;
  proposed_by_initials: string | null;
}

/** `POST /alerts/{id}/feedback` con sólo `feedback:propose`: 202, sin efecto todavía. */
export interface ProposalResult {
  status: "proposed";
  alert_id: number;
  proposal_id: number;
  verdict: Verdict;
}

/** `GET /alerts/feedback/proposals`: la cola de aprobación. */
export interface PendingProposal {
  id: number;
  alert_id: number;
  verdict: Verdict;
  created_at: string;
  proposed_by: number;
  proposed_by_name: string | null;
  party: string | null;
  title: string;
  severity: Severity;
}

export interface AlertDetail extends AlertListItem {
  explanation: Explanation | null;
  resolution: Resolution | null;
  affected_assets: string[];
  correlated: Array<{ id: number; title: string; severity: Severity; status: string }>;
  /** Seudónimos de esta alerta que el rol no ve en claro. */
  masked_entities?: string[];
  /** Veredictos propuestos por terceros, pendientes de aprobación. */
  proposals?: VerdictProposal[];
  /** Si está absorbida, su principal. */
  merged_into?: { id: number; title: string | null; severity: Severity; status: string } | null;
}

// Playbooks de respuesta
export type PlaybookPhase = "contencion" | "investigacion" | "erradicacion" | "cierre";

export interface PlaybookStep {
  key: string;
  phase: PlaybookPhase;
  text: string;
}

/** Una plantilla (`GET /playbooks`). */
export interface PlaybookTemplate {
  id: number;
  name: string;
  techniques: string[]; // por prefijo: T1021 cubre T1021.002
  is_generic: boolean; // el que reciben las alertas sin técnica con playbook
  active: boolean;
  steps: PlaybookStep[];
  version: number;
  updated_at: string | null;
  updated_by: string | null;
  uses: number; // en cuántas alertas se copió: si > 0 no se borra
}

export interface PlaybooksResponse {
  items: PlaybookTemplate[];
  phases: PlaybookPhase[];
}

/** `POST /playbooks` y `PUT /playbooks/{id}`. */
export interface PlaybookIn {
  name: string;
  techniques: string[];
  is_generic: boolean;
  active: boolean;
  steps: Array<{ key?: string | null; phase: PlaybookPhase; text: string }>;
}

export interface GuideStep extends PlaybookStep {
  done: boolean;
  done_by: string | null; // con el nivel del rol
  done_by_initials: string | null;
  done_at: string | null;
}

export interface GuideItem {
  playbook_id: number;
  name: string;
  version: number;
  frozen: boolean; // ya se marcó un paso: rige la copia de la plantilla
  outdated: boolean; // la plantilla cambió después de la copia
  steps: GuideStep[];
  done: number;
  total: number;
}

/** `GET /alerts/{id}/playbook`. */
export interface AlertGuide {
  alert_id: number;
  merged_into_id: number | null;
  editable: boolean;
  phases: PlaybookPhase[];
  items: GuideItem[];
}

/** `POST /privacy/reveal`: una identidad revelada con motivo. */
export interface RevealResult {
  alias: string;
  valor: string;
  categoria: string;
  expires_at: string;
}

/** `GET /privacy/policy`: qué ve cada rol de cada categoría de dato personal. */
export interface PrivacyPolicy {
  categorias: Array<{ nombre: string; niveles: string[] }>;
  roles: Array<{ rol: string; niveles: Record<string, string> }>;
}

/** `GET /privacy/reveals`: informe de identidades reveladas. */
export interface RevealRecord {
  id: number;
  username: string;
  full_name: string | null;
  alert_id: number | null;
  entity_id: string;
  alias: string;
  category: string;
  reason: string;
  created_at: string;
  expires_at: string;
}

export interface DashboardSummary {
  // Con `?days=N` las métricas son del período; abiertos, críticos activos y
  // propuestas sin revisar son siempre la foto actual.
  period_days: number | null;
  open: number;
  critical_active: number;
  total: number; // incidentes del período en la bandeja (sin absorbidas ni suprimidas)
  // Tiempo hasta la primera resolución humana vigente de cada alerta; las
  // automáticas no entran.
  mttr_min: number;
  mttr_alerts: number; // alertas que entran al promedio
  // Cierres por regla determinista
  rule_closed_pct: number; // % de las cerradas que cerró la regla determinista de supresión
  rule_closed: number; // cerradas por `feedback_fp_sin_novedad`, sin revisión humana
  closed_total: number; // alertas en estado terminal
  rule_proposals_pending: number; // propuestas de `severidad_auto_resuelta` sin revisar
  // Efecto de los veredictos
  suppressed_by_feedback: number; // alertas que no llegaron a la bandeja
  graduated_edges: number; // conexiones graduadas al backbone validado
  confirmed_edges: number; // conexiones marcadas como maliciosas
  // Vencidas sin respuesta. Es un total y no por analista: el plazo sólo vence
  // sobre alertas sin asignar.
  sla_breached: number;
}

export interface TrendPoint {
  day: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface WorkloadAnalyst {
  id: number;
  name: string | null;
  initials: string | null;
  team: string | null;
  // Su carga actual (no depende del período)
  open: number;
  critical: number;
  // Del período, o de toda la historia
  resolved_count: number; // alertas cuyo primer veredicto humano vigente firmó
  mttr_min: number | null; // promedio hasta ese veredicto; null sin veredictos
  escalations_out: number; // las que escaló con el botón
  escalations_in: number; // las que le escalaron como líder corresponsable
  escalations_in_sla: number; // de ésas, las que le llegaron por SLA vencido
}

export interface AlertStatus {
  name: string;
  display: string;
  ordinal: number;
  is_terminal: boolean;
}

/**
 * Clase de un host o una IP: lo que dibuja su nodo. Es la misma lista que en
 * `services/soc_api/clase_activo.py` y en la base; `tests/test_clase_activo.py`
 * verifica que coincidan.
 */
export type ClaseActivo = "workstation" | "servidor" | "basedatos" | "red" | "otro";

export interface GraphNodeData {
  id: string;
  risk?: "incident" | "high" | "medium" | "low";
  labels?: string[];
  name?: string;
  role?: string;
  criticality?: string;
  /** Sólo host o IP: la que eligió un analista (`null` = sin elegir). */
  clase?: ClaseActivo | null;
  /** Sólo host o IP: la que sugiere su rol; se dibuja tenue si no hay elegida. */
  clase_sugerida?: ClaseActivo | null;
  [k: string]: unknown;
}

/** Cómo se dibuja una conexión (`_ESTADOS` en `routers/graph.py`). Sin estado:
 *  actividad que no toca al sujeto. */
export type EdgeEstado =
  | "confirmada"
  | "graduada"
  | "motivo"
  | "nueva"
  | "autorizada"
  | "backbone";

export interface GraphEdgeData {
  id: string;
  source: string;
  target: string;
  type?: string;
  validated?: boolean;
  estado?: EdgeEstado;
  graduated?: boolean; // [:MANTIENE_AUTORIZADO]: la validó un analista
  confirmed?: boolean; // [:CONFIRMADO_MALICIOSO]: la marcó un analista
  count?: number;
  [k: string]: unknown;
}

export interface GraphElements {
  elements: {
    nodes: Array<{ data: GraphNodeData }>;
    edges: Array<{ data: GraphEdgeData }>;
  };
  /** El servidor recortó el subgrafo por tamaño (`SOC_GRAPH_MAX_NODES`). */
  truncated?: boolean;
  /** Tamaño antes del recorte. */
  meta?: { nodes_total: number; edges_total: number; k: number };
}

/** Cómo se cerró una alerta: la firma un analista o la escribe una regla determinista. */
export interface AlertResolutionInfo {
  verdict: string;
  notes: string | null;
  resolved_at: string | null;
  /** Escrita por una regla (`auto_close_rule` dice cuál), no por un analista. */
  auto: boolean;
  /** Un analista ya revisó la propuesta automática. */
  reviewed: boolean;
  by: string | null;
}

export interface NodeContext {
  id: string;
  name: string | null;
  role: string | null;
  criticality: string | null;
  labels: string[];
  first_seen: string | null;
  /** Última actividad del nodo: de ella sale cuánto le falta para la poda. */
  last_seen: string | null;
  /** `false` si el activo ya no está en Neo4j (podado por inactividad). */
  in_graph: boolean;
  degree: { backbone: number; activity: number; confirmed: number };
  events_24h: number | null; // null = ClickHouse no disponible
  first_event: string | null;
  last_event: string | null;
  incidents: Array<{
    id: number;
    title: string | null;
    severity: Severity;
    status: string;
    created_at: string;
    suppressed: boolean;
    auto_close_rule: AutoCloseRule | null;
    assignee: string | null;
    resolution: AlertResolutionInfo | null;
  }>;
  // Ficha editable (asset_metadata)
  owner: string | null;
  notes: string | null;
  assigned_to: number | null;
  assigned_to_name: string | null;
  updated_by: string | null;
  updated_at: string | null;
  // Retención
  /** Declarado parte de la empresa por un analista: no se poda. */
  retained: boolean;
  retention_reason: string | null;
  retained_by: string | null;
  retained_at: string | null;
  /**
   * Días de inactividad que tolera este activo antes de podarse, ya resueltos por la
   * API: con conexiones confirmadas maliciosas la ventana es más corta.
   */
  inactivity_days: number | null;
  /** No identifica a una persona: se ve en claro aunque el rol no vea hosts. */
  infraestructura?: boolean;
  /**
   * Es un host o una IP, así que tiene clase. Lo decide la API con el id real: un
   * seudónimo no dice de qué tipo es el activo.
   */
  admite_clase?: boolean;
  /** La clase que eligió un analista (`null` = sin elegir). */
  clase?: ClaseActivo | null;
  /** La que sugiere el rol de esta ficha: la misma que dibuja el nodo. */
  clase_sugerida?: ClaseActivo | null;
  /**
   * Origen por campo: lo que cargó el analista y lo que trae el directorio; `null` si el
   * directorio no trajo nada. `name`, `role` y `owner` ya vienen resueltos, con prioridad
   * para el directorio.
   */
  fuentes?: AssetSources | null;
}

export interface AssetSourceFields {
  display_name: string | null;
  role: string | null;
  owner: string | null;
}

export interface AssetSources {
  analista: AssetSourceFields;
  directorio: AssetSourceFields;
  sincronizado: string;
}

/** Campos que el analista puede completar sobre un activo. */
export interface AssetPatch {
  display_name?: string | null;
  role?: string | null;
  criticality?: string | null;
  owner?: string | null;
  assigned_to?: number | null;
  notes?: string | null;
  retained?: boolean | null;
  retention_reason?: string | null;
  /** No identifica a una persona: se ve en claro. Exige `privacy:admin`. */
  infraestructura?: boolean | null;
  /** Sólo host o IP, de la lista cerrada; `null` la borra. */
  clase?: ClaseActivo | null;
}

export interface EdgeContext {
  src: string;
  dst: string;
  types: string[];
  validated: boolean;
  graduated: boolean;
  confirmed_malicious: boolean;
  in_graph: boolean;
  count: number | null;
  bytes: number | null;
  proto: string | null;
  first_seen: string | null;
  last_seen: string | null;
  flows: number | null;
  ports: number[];
  incidents: Array<{
    id: number;
    title: string | null;
    severity: Severity;
    status: string;
    created_at: string;
  }>;
  label: string | null;
  notes: string | null;
  updated_by: string | null;
  updated_at: string | null;
}

export interface GraphSearchResult {
  count: number;
  items: Array<{ id: string; labels: string[]; name?: string; role?: string; [k: string]: unknown }>;
}

export interface ModelInfo {
  name: string;
  version: string;
  /** Ruta del .pt: se compara con la que el motor informa que sirve. */
  path: string;
  metrics: Record<string, unknown> | null;
  training_data_ref: string | null;
  promoted_at: string;
}

/**
 * Qué motor puntuó la última ventana. `model` de `SocSettings` es el registro (qué
 * checkpoint está promovido); esto es lo que la inferencia sirve. Pueden diferir: un
 * checkpoint con otro esquema de features queda promovido pero se rechaza, y puntúa el
 * detector determinista (ADR-12).
 *
 * Es una observación que se publica en cada pasada; `stale` avisa que quedó vieja.
 */
export interface EngineStatus {
  /** `null` = el motor todavía no reportó, que no es lo mismo que `false`. */
  served: boolean | null;
  /** 'stgcn' | 'baseline' | null (sin observación). */
  serving: string | null;
  /** Ruta del .pt que consideró el motor; puede no ser el promovido. */
  checkpoint: string | null;
  /** Motivo completo del rechazo, tal como lo emite la validación de `models/`. */
  reason: string | null;
  schema_version: string | null;
  schema_columns: number | null;
  window_schema_version: string | null;
  window_columns: number | null;
  /** ¿El .pt servido es el promovido? `null` si falta alguno de los dos. */
  matches_promoted: boolean | null;
  observed_at: string | null;
  age_sec: number | null;
  stale: boolean;
  reporter: string | null;
  /** Por qué no hay observación. */
  note: string | null;
}

export interface SocSettings {
  auto_resolve_severities: string[];
  default_environment: string | null;
  updated_at: string | null;
  alert_threshold: number;
  inference_window: string;
  inference_interval_sec: number;
  model: ModelInfo | null; // null = sin checkpoint promovido
  engine: EngineStatus; // lo que la inferencia sirve
  // Retención del grafo (services/maintenance/retention.py)
  node_inactivity_days: number | null;
  malicious_inactivity_days: number | null;
  activity_ttl_days: number | null;
  maintenance_interval_min: number | null;
  // SLA de atención por severidad
  sla_minutes_by_severity: Record<Severity, number>;
  sla_auto_escalate: boolean;
}

/** Lo que acepta `PUT /settings/sla` (permiso `settings:sla`). */
export interface SlaSettings {
  sla_minutes_by_severity?: Record<Severity, number>;
  sla_auto_escalate?: boolean;
}

/** Campos de retención que acepta `PUT /settings`. */
export interface RetentionSettings {
  node_inactivity_days?: number;
  malicious_inactivity_days?: number;
  activity_ttl_days?: number;
  maintenance_interval_min?: number;
}

export interface AnalystUser {
  id: number;
  username: string;
  full_name: string | null;
  initials: string | null;
  email: string | null;
  team: string | null;
  roles: string[];
  last_login_at: string | null;
  /** Alta con clave temporal, todavía sin cambiar. */
  must_change_password?: boolean;
  password_changed_at?: string | null;
  // Sólo los ve quien ve al personal completo (ADR-27)
  is_active?: boolean;
  party_id?: number | null;
  party?: string | null;
  access_expires_at?: string | null;
  mfa_enabled?: boolean;
  scope_ids?: number[];
  locked_until?: string | null;
}

/** Cuerpo de `POST /users`: alta con contraseña temporal. */
export interface UserCreate {
  username: string;
  password: string;
  full_name?: string | null;
  email?: string | null;
  team_id?: number | null;
  roles: string[];
  party_id?: number | null;
  access_expires_at?: string | null;
}

/** Cuerpo de `PATCH /users/{id}`: cambia sólo lo que viene. */
export interface UserPatch {
  is_active?: boolean;
  roles?: string[];
  team_id?: number | null;
  party_id?: number | null;
  access_expires_at?: string | null;
}

/** Un tercero (MSSP, consultora) y su acuerdo de tratamiento de datos: `GET /parties`. */
export interface ExternalParty {
  id: number;
  name: string;
  dpa_ref: string;
  dpa_valid_from: string;
  dpa_valid_to: string;
  country: string | null;
  contact: string | null;
  active: boolean;
  /** Activo y dentro de la vigencia de su acuerdo, hoy. */
  vigente: boolean;
  users: number;
}

/** Un alcance (`GET /scopes`). Una dimensión vacía no restringe. */
export interface AccessScope {
  id: number;
  name: string;
  environments: string[];
  asset_prefixes: string[];
  min_severity: Severity | null;
  description: string | null;
  users: number;
}

/** Una fila de `GET /audit`, con su eslabón de la cadena. */
export interface AuditRow {
  id: number;
  ts: string;
  actor: string | null;
  action: string;
  target: string | null;
  payload: Record<string, unknown>;
  source_ip: string | null;
  forwarded_for: string | null;
  user_agent: string | null;
  outcome: "success" | "failure" | "denied" | null;
  chain_seq: number | null;
  prev_hash: string | null;
  row_hash: string | null;
}

export interface AuditPage {
  count: number;
  total: number;
  limit: number;
  offset: number;
  items: AuditRow[];
}

/** Una preservación legal: `GET /evidence/holds`. */
export interface LegalHold {
  id: number;
  case_ref: string;
  reason: string;
  alert_ids: number[];
  nodes: string[];
  desde: string;
  hasta: string;
  state: "pending" | "active" | "rejected" | "released";
  requested_by: number;
  requested_by_name: string;
  requested_at: string;
  decided_by: number | null;
  decided_by_name: string | null;
  decided_at: string | null;
  decision_reason: string | null;
  copied_events: number | null;
  released_by_name: string | null;
  released_at: string | null;
  release_reason: string | null;
  /** Sólo en la respuesta de aprobar: qué se copió a la bóveda. */
  copia?: { eventos: number; lotes: number; pruebas: number; lotes_que_no_verifican: string[] };
}

/** `GET /evidence/status`: el último sello y las preservaciones por estado. */
export interface EvidenceStatus {
  ultimo_sello: {
    seq: number;
    sealed_at: string;
    hasta: string;
    key_id: string;
    batches: number;
    audit_seq: number | null;
    tsa: boolean;
  } | null;
  sellos: number;
  preservaciones: Partial<Record<LegalHold["state"], number>>;
}

/** `GET /audit/verify`: la cadena entera, recorrida. */
export interface ChainVerification {
  integra: boolean;
  filas_genesis: number;
  eslabones: number;
  ultimo_hash: string | null;
  /** Filas recalculadas por tabla de decisión: alertas, explicaciones, resoluciones. */
  decisiones?: Record<string, number>;
  problemas: string[];
  verified_at: string;
}

export interface Team {
  id: number;
  name: string;
  members: number;
}

export interface RoleInfo {
  name: string;
  description: string | null;
  permissions: string[];
}

export interface ItemsResponse<T> {
  items: T[];
}

/** Clase de evidencia del evento (ADR-11): qué sensor lo vio. */
export type Pillar = "identity" | "host" | "network" | "appdb";

/**
 * Un evento de `siem.events` como lo devuelve `GET /logs/search`. `src_ip` y `dst_ip`
 * llevan el id del nodo, que no siempre es una IP (`usuario:lanl:U748@DOM1`). No trae
 * la etiqueta de verdad de terreno de los datasets.
 */
export interface LogEvent {
  event_id: string;
  event_time: string;
  ingest_time: string | null;
  host: string;
  user: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  proto: string;
  event_type: string;
  action: string;
  outcome: string;
  pillar: Pillar | string;
  /** "" = telemetría en vivo; otro valor = dataset que lo cargó. */
  dataset: string;
  in_bytes: number;
  out_bytes: number;
  raw_message: string;
  log_key_hash: string | null;
  /** Plantilla de Drain3 del log key, si está en el diccionario. */
  template: string | null;
}

/** Respuesta de `GET /logs/search`. */
export interface LogSearchResponse {
  start: string;
  end: string;
  limit: number;
  offset: number;
  count: number; // eventos en esta página
  total: number; // eventos que cumplen el filtro en todo el rango
  items: LogEvent[];
  histogram: {
    step_seconds: number;
    buckets: Array<{ t: string; count: number }>;
  };
}

// Backbone de un despliegue nuevo (ADR-29)

export type ObservationPeriodStatus = "open" | "in_review" | "approved" | "cancelled";
export type ProposalOrigin = "observed" | "directory";

export interface ReevalResult {
  activos: number;
  a_bandeja: number;
  historico: number;
  alertas: number[];
}

export interface ObservationPeriod {
  id: number;
  status: ObservationPeriodStatus;
  global: boolean;
  cidrs: string[];
  assets: string[];
  opened_at: string | null;
  ends_at: string | null;
  closed_at: string | null;
  reeval_status: "pending" | "done" | "failed" | null;
  // Sólo en el listado completo
  cancelled_at?: string | null;
  cancel_reason?: string | null;
  opened_by?: string | null;
  cancelled_by?: string | null;
  reeval_done_at?: string | null;
  reeval_result?: ReevalResult | null;
  reeval_error?: string | null;
  retained?: number;
}

export interface DirectorySync {
  id: number;
  started_at: string | null;
  finished_at: string | null;
  ok: boolean | null;
  error: string | null;
  tls: boolean;
  users: number;
  computers: number;
  cards: number;
  pairs: number;
  new_pairs: number;
}

export interface BackboneStatus {
  live_backbone_empty: boolean;
  periods: ObservationPeriod[];
  pending_proposals: number;
  pending_reevaluations: number;
  directory: { enabled: boolean; tls_disabled: boolean; last_sync: DirectorySync | null };
}

export interface BackboneSettings {
  observation_days: number;
  observation_min_days: number;
  observation_min_occurrences: number;
  internal_ranges: string[];
  directory_sync_hours: number;
  timezone: string;
}

export interface ProposalCounts {
  entran: number;
  filtrados: Record<string, number>;
  por_clase?: Record<string, { entran: number; filtrados: Record<string, number> }>;
}

export interface BackboneProposal {
  id: number;
  origin: "observation" | "directory";
  period_id: number | null;
  status: "pending" | "approved" | "discarded";
  created_at: string | null;
  updated_at: string | null;
  summary: { observed?: ProposalCounts; directory?: ProposalCounts };
  approved_at: string | null;
  approved_by: string | null;
  pairs: number;
  batch_id: number | null;
}

export interface ProposalPair {
  a: string;
  b: string;
  src: string;
  dst: string;
  origins: ProposalOrigin[];
  rels: string[];
  days: number;
  occurrences: number;
  excluded: "pair" | "asset" | "origin" | null;
}

export interface BackboneProposalDetail extends BackboneProposal {
  items: ProposalPair[];
  total: number;
}

export interface SeedBatch {
  id: number;
  proposal_id: number;
  origin: "observation" | "directory";
  period_id: number | null;
  approved_at: string | null;
  approved_by: string | null;
  pairs: number;
  active_pairs: number;
  reverted_at: string | null;
  reverted_by: string | null;
  revert_reason: string | null;
  source: string;
}

export interface SeedBatchPair {
  a: string;
  b: string;
  src: string;
  dst: string;
  origins: ProposalOrigin[];
  reverted_at: string | null;
  revert_reason: string | null;
}

export interface SeedBatchDetail extends SeedBatch {
  items: SeedBatchPair[];
}

export interface RetainedAlert {
  id: number;
  period_id: number;
  day: string | null;
  asset: string;
  score: number;
  severity: Severity;
  occurrences: number;
  title: string | null;
  window_start: string | null;
  window_end: string | null;
  last_seen_at: string | null;
  promoted_alert_id: number | null;
  novel_edges: number;
}
