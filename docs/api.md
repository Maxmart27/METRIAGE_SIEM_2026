# APIs del SIEM Cognitivo

Dos superficies FastAPI **separadas** a propósito (ADR-6). Ambas pueden exponer docs
interactivas (Swagger) en `/docs` y el esquema OpenAPI en `/openapi.json`, pero **sólo con
`API_DOCS_ENABLED=true`**: vienen apagadas porque publican el contrato sin autenticación y la UI
de Swagger carga JavaScript de un CDN externo. nginx no las publica
por `/api/` aunque estén encendidas.

Todas las respuestas llevan `X-Content-Type-Options: nosniff` y `Cache-Control: no-store`
(`services/common/http_security.py`).

| Superficie | Puerto | Rol | Auth |
|------------|--------|-----|------|
| **Ingest Gateway** (`services.ingest_gateway.app`) | 8000 | Admisión de telemetría (alta tasa) | clave compartida **`X-Ingest-Key`** (sin RBAC: no hay usuarios) |
| **SOC API** (`services.soc_api.app`) | 8001 | Alertas, grafo, feedback (pocos analistas) | RBAC · **JWT local** (fallback dev: `X-User`) |

---

## Ingest Gateway — puerto 8000

Valida el `Event` y lo **encola en Redis Streams** (durable). Responde 202 sin
procesar; los workers consumen el stream.

| Método | Ruta | Auth | Descripción |
|--------|------|------|-------------|
| `GET`  | `/health` | — | Liveness + estado de Redis (abierto: lo usa el healthcheck). Responde 200 aun con Redis caído (`"status": "degraded"`): reiniciar el gateway no arregla Redis |
| `POST` | `/events` | `X-Ingest-Key` | Un evento normalizado → XADD → 202 |
| `POST` | `/events/batch` | `X-Ingest-Key` | Lote `{ "events": [Event, ...] }` → los XADD de todo el lote en **una transacción** (`MULTI`/`EXEC`) → 202 |

**Clave compartida obligatoria.** Los agentes presentan `X-Ingest-Key`, que se
configura con `INGEST_API_KEY` en el `.env`; sin clave válida la respuesta es
**401** (la misma con clave ausente o equivocada). El gateway **no arranca** si
la variable está vacía: una ingesta abierta deja que cualquiera con acceso al
puerto fabrique alertas y contamine el backbone que el analista valida después.
Se usa clave y no JWT porque un agente es un proceso desatendido, no un usuario
(ver [`services/ingest_gateway/auth.py`](../services/ingest_gateway/auth.py)).

**Claves por agente y procedencia.** Además de la compartida,
cada agente puede tener su clave (`INGEST_AGENT_KEYS`; se genera con
`python -m services.common.ingest_auth --nuevo-agente <id>`) y presentarla como
`agente.secreto`. Lo que envía queda atribuido a ese agente en la evidencia. Con
una clave de agente:

| Código | Cuándo |
|--------|--------|
| **403** | el evento declara `dataset`, `label` o `attack`: la procedencia y la verdad de terreno sólo las fija la clave compartida, que pasa a ser la del cargador de datasets |
| **422** | un campo supera su tope (`raw_message` 64 KiB, el resto 2 KiB), un puerto fuera de 0–65535, `in_bytes` u `out_bytes` fuera de 0–2^64 − 1 o un lote de más de `INGEST_MAX_BATCH` eventos |
| **503** + `Retry-After` | hay más de `INGEST_STREAM_MAXLEN` eventos sin procesar: el agente reintenta desde su buffer, en vez de que la cola recorte eventos sin procesar |
| **503** `cola no disponible` | Redis no respondió o llegó a su techo de memoria (`REDIS_MAXMEMORY`). El lote se encola en una transacción, así que **no entró ningún evento** y reenviarlo entero no duplica nada. El único caso ambiguo es que `EXEC` se aplique y la respuesta se corte en el camino |

Cada evento se encola dentro de un **sobre** (el evento admitido, el agente, el rol y la
hora de recepción del gateway) con su SHA-256. El worker verifica la huella y guarda el
sobre en `siem.events` (`envelope`, `content_sha256`, `agent_id`, `received_at`,
`stream_id`). Va a la cuarentena, `ingest:descartes`, con el motivo:

- lo que no cierra (`etapa=decodificacion`);
- lo que una base rechaza `INGEST_MAX_INTENTOS` veces de a uno (`etapa=persistencia`).

En los dos casos queda además una copia durable en `siem.ingest_descartes`. La entrega
del worker es «al menos una vez», pero no duplica: un mensaje que vuelve después de que
alguna base ya lo escribió no repite filas ni contadores.

**El colector SNMPv3 es uno de esos agentes** (ADR-30). Entra con su clave
`snmp-collector.<secreto>` (`SNMP_INGEST_KEY`) por `POST /events/batch`, en lotes de hasta
`SNMP_LOTE_MAX` eventos. Ante un 400, 413 o 422 reenvía el lote de a uno por `POST /events`,
para descartar sólo el evento rechazado. Ver [`colector-snmp.md`](colector-snmp.md).

Esquema de `Event`: ver [`services/common/schemas.py`](../services/common/schemas.py).

```bash
curl -s localhost:8000/health          # abierto

# generar la clave una vez y ponerla en .env como INGEST_API_KEY=
python -c "import secrets; print(secrets.token_urlsafe(32))"

curl -s -XPOST localhost:8000/events \
  -H 'content-type: application/json' -H "X-Ingest-Key: $INGEST_API_KEY" \
  -d '{"src_ip":"10.0.0.5","dst_ip":"10.0.0.9","proto":"TCP","dst_port":445,
       "raw_message":"netflow proto=TCP sport=51000 dport=445"}'
# sin la cabecera → 401
```

---

## SOC API — puerto 8001

### Autenticación

Dos caminos de identidad, en este orden de precedencia
(ver [`services/soc_api/rbac.py`](../services/soc_api/rbac.py)):

1. **`Authorization: Bearer <jwt>`** — el camino normal. El token lo emite
   `POST /auth/login` validando la contraseña contra un hash PBKDF2-HMAC-SHA256
   (600 000 iteraciones) guardado en `users.password_hash`, y se firma con
   HS256 usando `SOC_JWT_SECRET`. **Todo local**: no hay IdP externo ni servicio
   en la nube en el camino de autenticación. (**La identidad no se delega**: se resuelve
   contra PostgreSQL, sin excepción.)

   **La SOC API no arranca sin `SOC_JWT_SECRET`.** Tampoco con el valor que este
   repositorio repartía en `.env.example`, ni con uno de menos de 32 bytes
   (RFC 7518 §3.2). El motivo es directo: con un secreto publicado, leer el
   código alcanza para firmarse un token de `admin` válido, así que es un fallo
   de arranque y no un aviso. Generalo con
   `python -c "import secrets; print(secrets.token_urlsafe(48))"`.

   El token transporta **sólo la identidad** (`sub`, `uid`) y la **versión de
   tokens** de la cuenta (`tv`, migración 0020). Los permisos se resuelven contra
   PostgreSQL en **cada** request, así que revocar un rol tiene efecto inmediato en
   vez de esperar a que expire el token. Logout, cambio o reseteo de clave, baja,
   cambio de roles o de tercero y cualquier cambio del MFA suben `token_version`:
   todo token emitido antes responde **401** («la sesión fue cerrada o revocada»).

   Con **MFA** activo (TOTP, RFC 6238) el login tiene un segundo paso: con la
   contraseña correcta y sin `otp`, **401 `mfa_requerido`**; un código vale una
   sola vez y uno inválido cuenta para el bloqueo por intentos. Tras
   `SOC_LOGIN_MAX_FAILURES` fallos seguidos, **429** durante
   `SOC_LOGIN_LOCKOUT_MIN` minutos, también con la clave correcta.

2. **`X-User: <username>`** — fallback de desarrollo, **sin verificación**.
   **Apagado por defecto** (`SOC_ALLOW_HEADER_AUTH=false`): encendido, cualquiera
   entra sin contraseña y el login deja de ser un control. Sin la cabecera, usa
   `SOC_DEV_USER` (`admin`). Se prende sólo para correr los `curl` de este
   documento; **el frontend nunca manda esa cabecera**.

Credencial inicial de administrador: **`admin` / `admin`** (la siembra
`db/postgres/migrations/0006_user_admin.sql`). Se cambia en el primer ingreso: el sistema no
obliga a hacerlo ([`despliegue.md`](despliegue.md) §3.5).

### Ciclo de vida de la contraseña

Un usuario creado desde la pantalla de Configuración nace con una **clave
temporal** (`users.must_change_password`). Con esa bandera puesta, la API le
responde **403 en todo** salvo `/auth/me`, `/auth/change-password` y
`/auth/logout` — el bloqueo está en `rbac.current_user`, no en el frontend, así
que un `curl` con el token tampoco lo esquiva. La bandera se limpia únicamente
al pasar por `POST /auth/change-password`.

Permisos: `alerts:read`, `alerts:write`, `alerts:export`, `feedback:write`,
`feedback:propose`, `feedback:approve`, `graph:read`, `logs:search`, `users:read`,
`audit:read`, `pii:reveal`, `privacy:admin`, `parties:admin`, `dashboard:read`,
`reports:read`, `settings:sla`, `playbooks:manage`, `backbone:read`, `evidence:hold`,
`evidence:approve`, `admin:all` (comodín de superusuario). `feedback:approve`, `audit:read`,
`settings:sla`, `playbooks:manage` y `backbone:read` son, además, del rol `lead`.

### Escalación al líder, SLA y notificaciones

Cada alerta nace con un **plazo de atención** según su severidad
(`soc_settings.sla_minutes_by_severity`; por defecto 15, 60, 240 y 1440 minutos para
crítica, alta, media y baja). El reloj se detiene con la **primera acción humana**:
asignar, cambiar el estado, dar un veredicto o escalar. Vencido sin respuesta,
`graph-maintenance` marca la alerta (`sla_breached`). Con `sla_auto_escalate`, además la
escala como el botón (actor `sla` en `audit_log`) y avisa a todos los líderes.

| Método y ruta | Permiso | Qué hace |
|---|---|---|
| `POST /alerts/{id}/escalate` | `alerts:write` | Suma un `lead` como corresponsable y le avisa; el asignado sigue a cargo. Sin asignado, queda asignada a quien escala. Cuerpo opcional `{"reason": "…"}` (≤ 500). **409** si ya se escaló, si está cerrada o si no hay otro líder activo; **404** si está fuera de alcance |
| `GET /notifications?include_read=true&limit=20` | `alerts:read` | Avisos propios (`escalation`, `sla_breach`) y `unread`. El título llega enmascarado según el rol |
| `POST /notifications/{id}/read` | `alerts:read` | Marca un aviso propio como leído; uno ajeno da **404** |
| `POST /notifications/read-all` | `alerts:read` | Marca todos los propios |
| `PUT /settings/sla` | `settings:sla` | `{"sla_minutes_by_severity": {...las 4...}, "sla_auto_escalate": bool}`. Un plazo < 1 min da **422**. Queda en `audit_log` como `settings.sla_updated` |

Qué líder se elige: el del equipo del asignado (o, sin asignado, el de quien escala); si
ese equipo no tiene, el que tiene menos escalaciones abiertas. Nunca quien escala, y sólo
personal interno activo. `GET /alerts` y `GET /alerts/{id}` suman `sla_deadline`,
`sla_breached`, `escalated_at`, `escalated_auto`, `escalated_to(_name)`,
`escalated_by(_name)` y `escalation_reason` (este último, enmascarado como una nota).

### Fusión de alertas y playbooks de respuesta

**Fusión.** Una alerta **principal** absorbe a otras. Las absorbidas pasan al estado
terminal `merged`, recuerdan el que tenían y salen de la bandeja, del SLA, de la
deduplicación y de los KPIs; sólo aparecen filtrando `status=merged`. La principal guarda
su propia evidencia en `merge_base`. Sus `target_nodes`, `target_edges` y `mitre` pasan a
ser la **unión** del grupo, con la severidad máxima; el plazo de SLA sigue a esa severidad
mientras no haya vencido. Su score y su explicación siguen siendo los suyos.

El veredicto sobre la principal **cubre a todo el grupo**: un falso positivo gradúa al
backbone todas las conexiones de la unión, y la regla de supresión vale para todos sus
activos. La inferencia sigue reobservando los activos del grupo: actualiza la evidencia de
cada uno y recalcula la principal, sin crear alertas nuevas. Reglas:
`services/common/fusion.py`.

**Playbooks.** Guías de pasos por fase (contención, investigación, erradicación y cierre)
que edita el líder. A cada alerta le tocan los playbooks que nombran alguna de sus técnicas
MITRE, por prefijo (`T1021` cubre `T1021.002`); si ninguno coincide, el genérico. El primer
paso que se marca **copia** la plantilla para esa alerta: editarla después no cambia lo que
ya se hizo.

| Método y ruta | Permiso | Qué hace |
|---|---|---|
| `POST /alerts/merge` | `alerts:write` | `{"target_id": 4, "source_ids": [5, 6]}` (1 a 49 absorbidas). Devuelve `merged`, `severity`, `previous_severity` y `assets`. **409** si alguna está cerrada o ya fusionada, o si una a absorber ya agrupa otras; **422** si la lista no es válida; **404** si alguna no existe o está fuera de alcance. Audita `alert.merged` (en la principal) y `alert.absorbed` (en cada absorbida) |
| `POST /alerts/{id}/unmerge` | `alerts:write` | Saca una absorbida del grupo y la devuelve a su estado anterior; la principal se recalcula. **409** si no está fusionada o si la principal ya está cerrada (primero hay que revertir el veredicto). Audita `alert.unmerged` y `alert.released` |
| `GET /playbooks` | `alerts:read` | Las plantillas, el genérico al final. `uses` dice en cuántas alertas se copió |
| `POST /playbooks` · `PUT /playbooks/{id}` | `playbooks:manage` | `{"name", "techniques": ["T1021"], "is_generic", "active", "steps": [{"key"?, "phase", "text"}]}`. Editar sube `version`. Si el nombre se repite o ya hay un genérico, **409**; una técnica con formato inválido o un playbook sin técnicas que no es el genérico, **422** |
| `DELETE /playbooks/{id}` | `playbooks:manage` | Sólo si ninguna alerta lo usó; si alguna lo usó, **409** y se desactiva con el `PUT` |
| `GET /alerts/{id}/playbook` | `alerts:read` | Los playbooks de la alerta, con cada paso marcado o no, quién lo marcó y cuándo. `editable` es `false` para quien no tiene `alerts:write` y en una absorbida. `outdated` avisa que la plantilla cambió después de la copia |
| `POST /alerts/{id}/playbook/{playbook_id}/steps/{key}` | `alerts:write` | `{"done": true, "version": 1}`. Marca o desmarca, y es idempotente. Si el líder editó la plantilla antes de la primera marca, **409** y hay que recargar. En una absorbida, **409**. Audita `playbook.step_done` y `playbook.step_undone` |

`GET /alerts` y `GET /alerts/{id}` suman `merged_into_id`, `merged_at`, `merged_count` y
`merged` (las absorbidas: id, título enmascarado, severidad y estado anterior). El detalle
suma `merged_into` (la principal de una absorbida). `PATCH /alerts/{id}` no acepta
`status=merged` (**422**), y una absorbida no cambia de estado (**409**). Un veredicto
sobre una absorbida, directo o propuesto, es **409**: va en la principal. El estado
`merged` no se edita ni se borra desde `/statuses`. `playbooks:manage` (migración 0025) es
del rol `lead`.

### Métricas por analista e informes en PDF

**Período.** `days` (1 a 365) es opcional en `/dashboard/summary`, `/dashboard/workload`,
`/alerts` y `/alerts/export.csv`; sin él, todo es sobre la historia completa.
Cada métrica se fecha por su propio hecho:

- un incidente, por su creación;
- el MTTR, por el primer veredicto humano vigente;
- una escalación, por `escalated_at`.

`open`, `critical_active` y `rule_proposals_pending` son siempre el estado de ahora. Reportes
manda su período, y el reporte ejecutivo usa las mismas funciones, así que pantalla y PDF dan
el mismo número.

**PDF.** Se arma localmente con `reportlab` (ADR-21) y fuente Helvetica. Lo que esa fuente no
puede dibujar se reemplaza (`↔` → `<->`, el resto → `?`). El mismo contenido da el mismo
archivo, y cada descarga queda en `audit_log` con el `sha256` del PDF: con eso se puede
verificar después una copia que circule.

| Método y ruta | Permiso | Qué hace |
|---|---|---|
| `GET /dashboard/workload?days=` | `dashboard:read` | Una fila por persona con carga, veredictos o escalaciones (antes, sólo quien tenía abiertas). `open`/`critical` son la carga de ahora. `resolved_count` y `mttr_min` (`null` sin veredictos) usan el primer veredicto humano vigente que firmó, con el mismo criterio que el MTTR global. Además trae `escalations_out` (las que escaló), `escalations_in` (las que le escalaron como líder) y `escalations_in_sla` (las que le llegaron por SLA vencido). Un SLA vencido no se le atribuye a nadie: sólo vence sobre alertas sin asignar |
| `GET /dashboard/summary?days=` | `dashboard:read` | Suma `total` (incidentes en la bandeja: sin absorbidas ni suprimidas), `sla_breached` y `period_days` |
| `GET /alerts/{id}/report.pdf` | `alerts:export` | Informe técnico del incidente, armado con el mismo detalle de `GET /alerts/{id}` y enmascarado igual. Trae resumen, SLA y escalación, activos y conexiones, explicación de los dos ejes con su completitud, veredicto, playbook, alertas absorbidas y correlacionadas, y la huella SHA-256 de cada decisión que cita (el último asiento de 0021). Con `audit:read` suma el historial de la alerta en `audit_log`, sin lecturas ni reobservaciones. En cualquier estado: abierto, sale rotulado «preliminar». Un tercero no lo baja (no tiene `alerts:export`, ADR-27). Fuera de alcance → **404**. Audita `alert.report_exported` |
| `GET /reports/executive.pdf?days=30` | `dashboard:read` | Reporte ejecutivo del período. Trae KPIs, incidentes por severidad y por pilar (el pilar sale de `dominant_rel`, la regla que nombra la alerta) y el rendimiento por analista. Con `audit:read` suma el estado de la cadena de custodia: se verifica en el momento, como `/audit/verify`, y muestra el último sello. Pide `dashboard:read` y no `reports:read` porque es el permiso de los datos que resume. Audita `reports.executive_exported` |

### Backbone de un despliegue nuevo (ADR-29)

Configuración → Backbone. Un período de observación junta lo que pasa en la red durante el
plazo (`soc_settings.observation_days`, 7 por defecto). Mientras está abierto, las alertas de
su alcance se **retienen**: estado `retained`, una por activo y por día (en la zona de
`soc_settings.timezone`), fuera de la bandeja, del SLA, de los KPIs y del XAI, y sin
veredicto (409). Al vencer, `graph-maintenance` arma una **propuesta** con lo observado más
el directorio LDAP/AD, sin los pares con un extremo externo, con poca repetición, de logins
fallidos o de amenazas confirmadas. **Nada
se siembra sin la aprobación de un admin.** Al aprobar se escribe `[:VALIDADO]` con
`r.source = 'seed:t38:<lote>'`, y la inferencia reevalúa la última ventana de cada activo
retenido: las que siguen sobre el umbral pasan a la bandeja como alertas nuevas. Lo sembrado
se revierte por lote o por par, y sólo eso: un backbone de otro origen no.

Leer pide `backbone:read` (el lead) **y no tener alcance**: con alcance, 403. Todo lo que
cambia algo pide `admin:all` **sin alcance**: un lead o un tercero reciben 403. Los activos
salen enmascarados según el rol (ADR-25).

| Método y ruta | Permiso | Qué hace |
|---|---|---|
| `GET /backbone/status` | `backbone:read` | `live_backbone_empty` (ninguna arista de backbone entre claves vivas, cacheado 30 s), períodos vivos, propuestas pendientes, reevaluaciones en cola y el estado del directorio (`enabled`, `tls_disabled`, última sincronización). Lo consulta la franja global de la consola |
| `GET /backbone/periods` · `POST /backbone/periods` | `backbone:read` · `admin:all` | Lista y abre. El cuerpo es `{"cidrs": [], "assets": []}`: los dos vacíos = global. Los rangos se validan y canonizan, y las claves pasan por la misma normalización que el worker. Si se superpone con un período abierto o en revisión → **409**. Audita `backbone.period_opened` |
| `POST /backbone/periods/{id}/cancel` | `admin:all` | Cancela un período vivo, con `{"reason"}` opcional. Sus retenidas quedan como histórico y su propuesta pendiente se descarta. Ya cerrado → **409**. Audita `backbone.period_cancelled` |
| `GET /backbone/proposals?status=` · `GET /backbone/proposals/{id}?asset=&limit=&offset=` | `backbone:read` | Las propuestas con su resumen por origen y por clase (cuántos pares entran y cuántos se filtraron, y por qué), y los pares de una |
| `POST /backbone/proposals/{id}/approve` | `admin:all` | Cuerpo opcional `{"exclude_pairs": [[a, b]], "exclude_assets": [], "exclude_origins": ["observed" \| "directory"]}`. Sin exclusiones entra todo. Siembra el lote y, si la propuesta es de un período, encola su reevaluación. No pendiente → **409**; origen desconocido → **422**. Audita `backbone.approved` |
| `GET /backbone/batches` · `GET /backbone/batches/{id}` | `backbone:read` | Los lotes sembrados, con su `source` y sus pares vigentes y revertidos |
| `POST /backbone/batches/{id}/revert` · `POST /backbone/batches/{id}/pairs/revert` | `admin:all` | Revierte el lote entero o el par `{"a", "b"}`. El motivo `{"reason"}` es obligatorio (**422** sin él). El Cypher borra sólo `VALIDADO` con ese `lote` y ese `source` exactos. Audita `backbone.batch_reverted` / `backbone.pair_reverted` |
| `GET /backbone/retained?period_id=` | `backbone:read` | Las retenidas: día, activo, score máximo, ocurrencias y, si al aprobar pasó a la bandeja, `promoted_alert_id` |
| `GET /backbone/directory` | `backbone:read` | Las últimas sincronizaciones del directorio: cuándo, si fallaron y si fueron sin TLS |
| `GET /backbone/settings` · `PUT /backbone/settings` | `backbone:read` · `admin:all` | Plazo (1 a 90 días), días distintos mínimos (no más que el plazo), ocurrencias mínimas por día, rangos propios internos (además de RFC 1918), intervalo del directorio (horas) y zona horaria (validada contra `pg_timezone_names`). Audita `settings.updated` |

**Lo que cambió en las rutas de siempre.** `GET /alerts`, el resumen del dashboard, la
tendencia, los reportes, el historial de la ficha de un activo y las alertas de una conexión
no cuentan las retenidas. `PATCH /alerts/{id}`, `/assign` y `/assign-me` sobre una retenida
→ **409**, y ponerle `retained` a mano → **422**. `POST /alerts/{id}/feedback` sobre una
retenida → **409**. `retained` es un estado reservado en `/statuses`, como
`merged`. La ficha del nodo (`GET /graph/node/{id}`) suma `fuentes`, con lo del analista y
lo del directorio por campo; donde cabe un solo valor, gana el del directorio.

**Directorio.** Lo configura el entorno de `graph-maintenance` (`LDAP_*` en `.env.example`):
sin `LDAP_URL` está apagado; con ella, sin `LDAP_BIND_PASSWORD` o sin TLS el servicio no
arranca. El flag de desarrollo `LDAP_PERMITIR_SIN_TLS` lo permite, y lo avisa.

### Terceros, alcance y doble aprobación

Una cuenta con `party_id` es **personal de un tercero** (MSSP, consultora) que opera
dentro de la red bajo un DPA. La API le impone, tenga el rol que tenga:

- **Permisos recortados** a `alerts:read`, `graph:read`, `logs:search`, `users:read`,
  `feedback:propose`, `audit:read` y `reports:read` (`rbac.PERMISOS_DE_TERCERO`): sin
  exportar, sin revelar, sin veredicto directo, sin cambiar el ciclo de vida de una
  alerta y sin administrar.
- **Datos mínimos**: sin línea cruda, sin revelados, y lo que la política de su rol no
  menciona, en el nivel mínimo.
- **MFA obligatorio** (sin MFA el login responde 403), sesión de
  `SOC_JWT_EXTERNAL_TTL_MIN` minutos sin «Recordarme», y ningún acceso fuera de la
  vigencia de su DPA, con el tercero inactivo o con la cuenta vencida.
- **Alcance**: ve sólo las alertas de sus `access_scopes` (entornos, prefijos de
  activo, severidad mínima) y, sin alcance, ninguna. Una alerta o un activo ajeno
  responde **404**, no 403 (BOLA, OWASP API1:2023). El K-hop se limita a un salto, no
  hay búsqueda libre de activos y la telemetría se limita a los activos de sus
  alertas y a la ventana de esas alertas con una hora de margen. El personal interno
  con alcances asignados queda restringido igual: puede pedir una preservación legal de lo
  suyo, pero no listarlas, decidirlas ni bajar su paquete (**403**), que son de toda la
  organización.
- **Doble aprobación**: su veredicto queda **propuesto** (202) y no toca el grafo ni la
  alerta hasta que lo aprueba personal interno con `feedback:approve`, distinto de
  quien lo propuso (lo impone también un CHECK de la base).
- **Trazabilidad**: cada lectura suya queda en `audit_log` con su tercero y la
  referencia del DPA.

| Método | Ruta | Permiso | Descripción |
|--------|------|---------|-------------|
| `GET`   | `/health` | — | Liveness + estado de PostgreSQL/Neo4j. Cada sonda tiene 3 s de plazo, y la de Neo4j corre en un hilo, así que una base colgada no frena al resto de la API |
| `POST`  | `/auth/login` | — | Usuario + contraseña (+ `otp` con MFA) → JWT. 401 genérico (no revela si el usuario existe, y tarda lo mismo); **401 `mfa_requerido`** si falta el código; **403** a un tercero sin MFA; **429** con la cuenta bloqueada |
| `POST`  | `/auth/logout` | (autenticado) | **Revoca todos los tokens** de la cuenta (`token_version`) y lo deja en la auditoría |
| `GET`   | `/auth/me` | (autenticado) | Usuario actuante, equipo, roles, permisos efectivos, `must_change_password`, `party_id`, `restricted` y `mfa_enabled` |
| `POST`  | `/auth/change-password` | (autenticado, con JWT) | Cambia la contraseña **propia** verificando la actual. Única salida de una cuenta con clave temporal. Revoca las demás sesiones y devuelve un `access_token` nuevo. Una clave actual incorrecta (**400**) cuenta para el bloqueo de la cuenta; bloqueada → **429** |
| `POST`  | `/auth/mfa/enroll` · `/auth/mfa/confirm` | (autenticado, con JWT) | Activa el MFA propio: el primero devuelve `secret` y `uri` (`otpauth://`), una sola vez; el segundo lo activa con un código válido y devuelve un token nuevo. Con MFA ya activo → **409** (lo restablece un administrador) |
| `GET`   | `/users?include_inactive=` | `users:read` | Directorio de analistas (asignación y pantalla de configuración), con el nivel de `personal_soc` del rol. Las bajas sólo las lista un administrador |
| `POST`  | `/users` | `admin:all` | Alta de usuario con clave temporal + roles (+ `party_id`, `access_expires_at`). 409 si el nombre o el correo ya existen |
| `PATCH` | `/users/{id}` | `admin:all` | Movimientos y bajas (JML): `is_active`, `roles`, `team_id`, `party_id`, `access_expires_at`; un `null` explícito también es un cambio. Baja, cambio de roles o de tercero → revoca sesiones; cambiar de tercero retira los alcances. Sobre la propia cuenta → **400** |
| `POST`/`DELETE` | `/users/{id}/mfa` | `admin:all` | Enrola el MFA de **otra** cuenta (devuelve el secreto una vez, para entregarlo en mano) o lo restablece. Revoca sus sesiones |
| `PUT`   | `/users/{id}/password` | `admin:all` | Resetea la clave de **otro** usuario (400 sobre la propia: usar `/auth/change-password`). Revoca sus sesiones |
| `PUT`   | `/users/{id}/scopes` | `parties:admin` | Reemplaza los alcances de una cuenta. A una interna, quedarse sin alcances la deja **sin restricción** (queda auditado como tal) |
| `GET`   | `/teams` | `alerts:read` | Equipos del SOC con su dotación |
| `GET`   | `/roles` | `alerts:read` | Matriz de permisos por rol (sólo lectura) |
| `GET`   | `/alerts?status=&severity=&team=&analyst=&q=&include_suppressed=&days=&limit=&offset=` | `alerts:read` | Listado de incidentes. Devuelve `count` (página) y **`total`** (registros que matchean). Excluye las **cerradas por la regla determinista de supresión** salvo `include_suppressed=true`. `days` = sólo las creadas en los últimos N días. Cada ítem trae `auto_close_rule` (ver abajo). Con alcance, sólo las de su alcance |
| `GET`   | `/alerts/export.csv` | `alerts:export` | CSV con **los mismos filtros** (y el mismo alcance) que el listado, enmascarado igual; la columna `regla_automatica` es `auto_close_rule`. Queda en la auditoría (`alerts.exported`) |
| `GET`   | `/alerts/{id}` | `alerts:read` | Detalle + explicación + resolución + correlaciones + `auto_close_rule`. La explicación trae **dos bloques** (ADR-15): `subgraph` + `features` = GNNExplainer, donde `features` es la **magnitud** de la máscara, **sin signo**; y `feature_attribution` = Integrated Gradients, firmada por feature y derivada del modelo, que suma `params.logit − params.baseline_logit` (error en `params.completeness_gap`). También `method` (`integrated_gradients`, o `unavailable` sin modelo servido), `params` (pasos, tolerancia, baseline, evaluaciones, `target_share`…) y `model_version` |
| `PATCH` | `/alerts/{id}` | `alerts:write` | Cambiar estado (validado contra `alert_statuses`) o asignación; `assigned_to: null` desasigna y una cuenta inexistente o inactiva → **400**. Fuera de alcance → 404 |
| `POST`  | `/alerts/{id}/assign` · `/assign-me` | `alerts:write` | Reasignar / autoasignar el incidente. A una cuenta inexistente o inactiva → **400** |
| `POST`  | `/alerts/{id}/feedback` | `feedback:write` o `feedback:propose` | Con sólo `feedback:propose` (un tercero) el veredicto queda **propuesto**: **202** `{status:"proposed", proposal_id}`, sin tocar el grafo ni la alerta; una segunda propuesta pendiente de la misma persona → **409**. Con `feedback:write`, veredicto del analista: **FP** gradúa las aristas al backbone (`[:MANTIENE_AUTORIZADO]`) → la alerta deja de dispararse; **TP** las marca `[:CONFIRMADO_MALICIOSO]` → las alertas futuras suben un escalón de criticidad. `inconclusive` registra la resolución sin tocar el grafo; otro valor → **422**. Acepta `retain: [{asset_id, reason}]` para **conservar** activos (no se podan nunca); sin `reason`, o con un activo que la alerta no cita → **422**. Es todo o nada: si una base falla, no queda ni la resolución ni las aristas |
| `POST`  | `/alerts/{id}/feedback/revert` | `feedback:write` | **Revierte** el último veredicto humano vigente. Sólo el **autor** de la resolución o un usuario con rol `lead`/`admin` (si no → **403**); `reason` obligatorio (vacío → **422**); sin veredicto vigente → **409**. Borra las aristas que esa resolución escribió (`graduated_edges` → `[:MANTIENE_AUTORIZADO]`, `confirmed_edges` → `[:CONFIRMADO_MALICIOSO]`) **salvo las que otra resolución vigente cita**; `[:VALIDADO]` nunca. Reabre la alerta (una que nació cerrada por la regla vuelve a ese estado) y devuelve a la bandeja las que ese FP había suprimido (`suppressed_reason` con prefijo «revertido:»). Audita `feedback.reverted` con pares y motivo. La resolución no se borra: queda con `reverted_at`/`reverted_by`/`revert_reason` y todos los lectores la ignoran |
| `POST`  | `/alerts/{id}/feedback/proposals/{pid}/approve` | `feedback:approve` | Aprueba una propuesta y la aplica como veredicto: autor = quien la propuso, `approved_by` = quien aprueba. Propia → **403** (cuatro ojos); un tercero → **403**; ya decidida → **409**. Las demás pendientes de la alerta quedan rechazadas como superadas |
| `POST`  | `/alerts/{id}/feedback/proposals/{pid}/reject` | `feedback:approve` | Rechaza una propuesta; `reason` obligatorio (**422**): es la devolución a quien la propuso |
| `GET`   | `/alerts/feedback/proposals` | `feedback:approve` | Cola de propuestas pendientes, con el alcance y el enmascarado del usuario |
| `GET`   | `/graph/node/{id}?k=2` | `graph:read` | Subgrafo K-hop de un activo (Cytoscape). Con alcance: un salto y sólo desde activos de sus alertas |
| `GET`   | `/graph/node/{id}/context` | `graph:read` | Ficha del activo: rol, criticidad, dueño, asignado, grados, eventos 24 h (ClickHouse), **historial de alertas con su resolución** y su **retención** (`retained`, razón, quién, `inactivity_days` = ventana que le toca) |
| `PUT`   | `/graph/node/{id}` | `alerts:write` | Completa/edita la ficha del activo desde el propio grafo. Acepta `retained` + `retention_reason`: conservar sin razón → **422**. Queda en `audit_log` |
| `GET`   | `/graph/edge?src=&dst=` | `graph:read` | Ficha de una conexión: estado (validada/graduada/confirmada), tráfico y puertos, y alertas que la citan. Con alcance: basta un extremo en sus alertas, y el tráfico se cuenta sólo en la ventana de esas alertas |
| `PUT`   | `/graph/edge?src=&dst=` | `alerts:write` | Etiqueta y notas del analista sobre la conexión (auditado) |
| `GET`   | `/graph/incident/{id}?k=2` | `graph:read` | Subgrafo del incidente: K-hop desde **todos** los activos objetivo + la evidencia de `target_edges`. Fuera de alcance → 404 |
| `GET`   | `/graph/search?q=` | `graph:read` | Búsqueda de activos (estado sin incidente). Con alcance → **403**: se navega desde las alertas |
| `GET`   | `/logs/search?start=&end=&q=&node=&pillar=&outcome=&origin=&limit=&offset=` | `logs:search` | Con alcance: `node` obligatorio (**422** sin él) y de sus alertas (**404** si no), y el rango recortado a la ventana de esas alertas ±1 h. Búsqueda en `siem.events` (ClickHouse), del más reciente al más viejo. Sin `start`/`end` → últimas 24 h (sin zona = UTC; rango cerrado; inicio ≥ fin → **422**). `q` = texto libre sobre mensaje crudo, host, usuario, origen, destino, tipo y acción; `node` (repetible, máx. 20) = activo exacto como origen **o** destino; `pillar` ∈ `identity\|host\|network\|appdb`; `outcome` ∈ `success\|failure\|unknown`; `origin` = `live` (`dataset = ''`) o `corpus`. Devuelve `total`, la página (`limit` ≤ 500, `offset` ≤ 10 000), cada evento con la **plantilla de Drain3** de su log key, y `histogram` (`step_seconds` + intervalos densos, ≤ ~60; su suma es `total`). **No devuelve `label` ni `attack`** (verdad de terreno de los datasets). Todo valor viaja como parámetro de servidor de ClickHouse; tope de 30 s por consulta (**504** con consejo de acotar). Sin ClickHouse → **503**. «Ver logs relacionados» de un incidente es esta misma búsqueda con `node` = su activo y el rango de sus ventanas |
| `GET`   | `/dashboard/summary` · `/trend` · `/workload` | `dashboard:read` | KPIs, tendencia (los mismos incidentes que `total`: sin absorbidas, suprimidas ni retenidas), carga y rendimiento por analista (sólo Jefe de SOC; `days` y el rendimiento por analista, en «Métricas por analista»). `rule_closed_pct` = de las alertas cerradas (`closed_total`), qué % cerró la regla `feedback_fp_sin_novedad` sin revisión humana (`rule_closed`); `rule_proposals_pending` = propuestas de `severidad_auto_resuelta` que siguen abiertas. `mttr_min` = tiempo medio **hasta el veredicto del analista**: por alerta, la primera resolución con `auto = FALSE` no revertida, menos `created_at`; las filas automáticas no entran (nacen a +0 y bajarían el MTTR artificialmente). `mttr_alerts` = cuántas alertas entran al promedio |
| `GET`/`POST`/`DELETE` | `/statuses` | `alerts:read` / `admin:all` | Estados de alerta personalizables por el SOC. `open` y `resolved` admiten otro nombre visible, pero no se borran ni cambian `is_terminal` (**409**); `merged` y `retained` no se tocan |
| `GET`/`PUT` | `/privacy/policy` | `privacy:admin` | Matriz rol × categoría de dato personal → nivel (`completo`, `parcial`, `seudonimo`, `oculto`). Cada cambio, con el antes y el después en la auditoría |
| `POST`  | `/privacy/reveal` | `pii:reveal` | Revela **una** identidad enmascarada de **una** alerta de su alcance (si no, **404**), con motivo; vence sola (`PRIVACY_REVEAL_MIN`) y queda auditada |
| `GET`   | `/privacy/reveals` | `privacy:admin` | Quién reveló qué identidad, de qué alerta, cuándo y por qué |
| `GET`/`POST` | `/parties` | `parties:admin` | Terceros y su DPA (`dpa_ref`, vigencia, país desde el que operan, contacto); `vigente` = activo y dentro de la vigencia hoy |
| `PATCH` | `/parties/{id}` | `parties:admin` | Renueva, corrige o desactiva el DPA: rige en el request siguiente de cada cuenta del tercero |
| `GET`   | `/parties/{id}/access-report?days=` | `parties:admin` | Revisión de accesos del tercero (ISO 27001 A.5.18, PCI DSS 7.2.4): cuentas, MFA, vencimiento, alcances y actividad por acción según `audit_log` |
| `GET`/`POST` | `/scopes` | `parties:admin` | Alcances (`environments`, `asset_prefixes` —con `starts_with`, sin comodines—, `min_severity`). Uno que no restringe nada → **422** |
| `PATCH`/`DELETE` | `/scopes/{id}` | `parties:admin` | Cambiar o borrar un alcance; borrar uno asignado → **409** (a una cuenta interna la dejaría sin restricción) |
| `GET`   | `/audit?action=&actor=&outcome=&since=&until=&limit=&offset=` | `audit:read` | Filas de `audit_log` con su eslabón (`chain_seq`, `prev_hash`, `row_hash`). Leerla queda auditado (`audit.read`, PCI DSS 10.2.1.3). Quien no ve al personal en claro recibe seudónimos estables por persona, el origen oculto y del payload sólo los campos sin datos personales; filtrar por `actor` le responde **422** |
| `GET`   | `/audit/verify` | `audit:read` | Recorre la cadena entera y recalcula las decisiones (cada alerta, explicación y resolución contra su versión asentada); devuelve `integra`, eslabones, último hash, `decisiones` revisadas y, si no cierra, dónde. Lotes y sellos: `python -m services.common.custodia --clave <acta>` |
| `GET`   | `/evidence/status` | `evidence:hold`, `evidence:approve` o `audit:read` | El último sello de época ( `seq`, hasta cuándo, clave, lotes, eslabón de auditoría, si tuvo TSA) y las preservaciones por estado |
| `GET`/`POST` | `/evidence/holds` | `evidence:hold` (o `evidence:approve` para listar) | Preservaciones legales. Pedir una: `case_ref`, `reason`, `alert_ids` y/o `nodes`, y `desde`/`hasta` opcionales (sin rango, la ventana de las alertas ±1 h). No copia nada hasta que la apruebe otra persona |
| `POST`  | `/evidence/holds/{id}/approve` · `/reject` | `evidence:approve` | Decidirla, **otra persona** que quien la pidió (**403**); ya decidida → **409**. Aprobar copia a la bóveda de ClickHouse los eventos, sus lotes y la prueba de inclusión de cada uno (`copia`); si la copia falla, sigue pendiente (**502**). Rechazar pide `reason` (**422**) |
| `POST`  | `/evidence/holds/{id}/release` | `evidence:approve` | La libera, con `reason`; la bóveda no se borra (purga: `docs/custodia.md` §5) |
| `GET`   | `/evidence/holds/{id}/package` | `evidence:approve` | Paquete pericial (ZIP): eventos con su sobre, pruebas, lotes, sellos, decisiones en forma canónica, auditoría con sus pruebas, claves públicas, `verificar_paquete.py`, `LEEME.txt` y `MANIFIESTO.sha256` (su huella también en la cabecera `X-Manifiesto-SHA256` y en la auditoría) |
| `GET`/`PUT` | `/settings` | `alerts:read` / `admin:all` | Config del SOC, umbral de alerta, ventana, **motor real** y **retención del grafo**: `node_inactivity_days`, `malicious_inactivity_days`, `activity_ttl_days`, `maintenance_interval_min` (fuera de rango → 422). `model` es el checkpoint **promovido** en `model_registry` y `engine` es lo que la inferencia **sirve de verdad**: no son lo mismo —un `.pt` de otro esquema de features puede quedar promovido y rechazado—, así que `engine.served` puede ser `false` con `model` presente, y `engine.reason` dice por qué. `engine.served = null` significa «el motor no reportó», que **no** es «no se sirve» |
| `POST`  | `/admin/demo/seed` · `/admin/demo/reset` | `admin:all`, sin alcance | Siembra o borra el escenario de demo de un namespace de `SOC_DEMO_NAMESPACES`. Apagado salvo `SOC_DEMO_SANDBOX_ENABLED=true` (si no, **404**): no se enciende en producción. El reset pide `confirm` igual al namespace (**422**), admite `dry_run` y responde **409** si una preservación legal cita algo del namespace. Audita `demo.*` |

### Ejemplos

> Los ejemplos con `X-User` requieren `SOC_ALLOW_HEADER_AUTH=true` en el
> `.env` (viene en `false`). Con la postura por defecto, todos van con el token.

```bash
# login → JWT
TOKEN=$(curl -s localhost:8001/auth/login -H 'content-type: application/json' \
  -d '{"username":"admin","password":"admin"}' | jq -r .access_token)

# ¿quién soy y qué puedo?
curl -s localhost:8001/auth/me -H "Authorization: Bearer $TOKEN"

# alta de un analista con clave temporal (la cambia en su primer ingreso)
curl -s -XPOST localhost:8001/users -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"username":"jperez","password":"temporal","full_name":"J. Pérez","roles":["analyst"]}'

# cambiar la contraseña propia (pide la actual)
curl -s -XPOST localhost:8001/auth/change-password -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"current_password":"admin","new_password":"otra-clave"}'

# el mismo endpoint, por el camino de desarrollo
curl -s localhost:8001/auth/me -H 'X-User: analyst'

# alertas abiertas (con el total real, para paginar)
curl -s 'localhost:8001/alerts?status=open&limit=20' -H 'X-User: analyst' | jq '{count,total}'

# detalle con la explicación determinista
curl -s localhost:8001/alerts/1 -H 'X-User: analyst'

# feedback: falso positivo → gradúa el par al backbone [:MANTIENE_AUTORIZADO]
curl -s -XPOST localhost:8001/alerts/1/feedback -H 'X-User: analyst' \
  -H 'content-type: application/json' \
  -d '{"verdict":"false_positive","notes":"tráfico de backup legítimo"}'
# → {"graduated_edges":[{"src":"…","dst":"…"}], "confirmed_edges":[]}
# (veredicto, aprobación y reversión responden con las identidades según el rol, ADR-25)

# feedback: amenaza confirmada → marca el par [:CONFIRMADO_MALICIOSO]
curl -s -XPOST localhost:8001/alerts/2/feedback -H 'X-User: analyst' \
  -H 'content-type: application/json' \
  -d '{"verdict":"true_positive","notes":"movimiento lateral confirmado"}'

# feedback + conservar el activo: queda en la memoria de la red y no se poda nunca
curl -s -XPOST localhost:8001/alerts/1/feedback -H 'X-User: analyst' \
  -H 'content-type: application/json' \
  -d '{"verdict":"false_positive",
       "retain":[{"asset_id":"10.20.0.30","reason":"servidor de archivos de Finanzas"}]}'
# → {"retained_assets":[{"asset_id":"10.20.0.30","reason":"…"}]}
# sin "reason" responde 422: sin razón no se conserva

# revertir el veredicto (autor o lead/admin): borra lo que escribió en el grafo
curl -s -XPOST localhost:8001/alerts/1/feedback/revert -H 'X-User: analyst' \
  -H 'content-type: application/json' \
  -d '{"reason":"el backup no estaba agendado: era exfiltración"}'
# → {"removed_edges":[{"src":"…","dst":"…","rel":"MANTIENE_AUTORIZADO"}], "kept_edges":[],
#    "reopened":true, "alert_status":"open", "unsuppressed_alerts":[7, 9]}
# sin "reason" → 422 · otro analista → 403 · sin veredicto vigente → 409

# escalar al líder con un clic (el cuerpo es opcional)
curl -s -XPOST localhost:8001/alerts/1/escalate -H 'X-User: analyst'
# → {"escalated_to":6,"assigned_to":2,"autoasignada":false}
# ya escalada, cerrada o sin otro líder activo → 409

# avisos del líder (la campana de la barra superior)
curl -s 'localhost:8001/notifications?limit=10' -H 'X-User: jefe'

# plazos de SLA por severidad (Configuración → Notificaciones y SLA; rol lead)
curl -s -XPUT localhost:8001/settings/sla -H 'X-User: jefe' \
  -H 'content-type: application/json' \
  -d '{"sla_minutes_by_severity":{"critical":15,"high":60,"medium":240,"low":1440},
       "sla_auto_escalate":true}'

# qué SLA vencieron ahora mismo (marca, avisa y escala como la pasada del bucle)
docker compose run --rm graph-maintenance python -m services.maintenance.sla --once

# fusionar las alertas 5 y 6 en la 4 (la principal queda como la unión del grupo)
curl -s -XPOST localhost:8001/alerts/merge -H 'X-User: analyst' \
  -H 'content-type: application/json' -d '{"target_id":4,"source_ids":[5,6]}'
# → {"alert_id":4,"merged":[5,6],"severity":"critical","previous_severity":"medium","assets":3}
curl -s -XPOST localhost:8001/alerts/5/unmerge -H 'X-User: analyst'   # vuelve a su estado

# guía de respuesta de una alerta y marcar un paso
curl -s localhost:8001/alerts/4/playbook -H 'X-User: analyst'
curl -s -XPOST localhost:8001/alerts/4/playbook/1/steps/s1 -H 'X-User: analyst' \
  -H 'content-type: application/json' -d '{"done":true,"version":1}'

# rendimiento por analista de los últimos 30 días (MTTR individual y escalaciones)
curl -s 'localhost:8001/dashboard/workload?days=30' -H 'X-User: jefe'

# informe técnico de un incidente y reporte ejecutivo del período, en PDF
curl -s localhost:8001/alerts/4/report.pdf -H 'X-User: analyst' -o INC-0004.pdf
curl -s 'localhost:8001/reports/executive.pdf?days=30' -H 'X-User: jefe' -o ejecutivo.pdf
sha256sum INC-0004.pdf   # coincide con el `sha256` de `alert.report_exported` en audit_log

# plazos de poda (Configuración → Retención del grafo)
curl -s -XPUT localhost:8001/settings -H 'X-User: admin' \
  -H 'content-type: application/json' \
  -d '{"node_inactivity_days":30,"malicious_inactivity_days":3}'

# qué se podaría ahora mismo, sin borrar nada
docker compose run --rm graph-maintenance \
  python -m services.maintenance.retention --once --dry-run

# backbone de un despliegue nuevo: abrir un período acotado a una sucursal
curl -s -XPOST localhost:8001/backbone/periods -H 'X-User: admin' \
  -H 'content-type: application/json' -d '{"cidrs":["10.30.0.0/16"]}'
# → {"id":3,"global":false,"cidrs":["10.30.0.0/16"],"assets":[],"ends_at":"…"}
# aprobar la propuesta sin un activo y sin lo que trajo el directorio
curl -s -XPOST localhost:8001/backbone/proposals/7/approve -H 'X-User: admin' \
  -H 'content-type: application/json' \
  -d '{"exclude_assets":["host::srv-pruebas"],"exclude_origins":["directory"]}'
# → {"batch_id":4,"pairs":212,"source":"seed:t38:4","excluded":{"asset":3,"origin":40},…}
# revertir un par del lote (sin "reason" → 422; un lead → 403)
curl -s -XPOST localhost:8001/backbone/batches/4/pairs/revert -H 'X-User: admin' \
  -H 'content-type: application/json' \
  -d '{"a":"10.30.0.7","b":"10.20.0.10","reason":"no es tráfico habitual"}'
# armar ya la propuesta de un período vencido (sin esperar el bucle)
docker compose run --rm graph-maintenance python -m services.maintenance.observacion --once

# alertas cerradas por la regla determinista de supresión (fuera de la bandeja por defecto)
curl -s 'localhost:8001/alerts?include_suppressed=true' -H 'X-User: jefe'

# subgrafo 2-hop de un activo (para el frontend)
curl -s 'localhost:8001/graph/node/10.0.0.5?k=2' -H 'X-User: viewer'
```

### Cómo extender

- **Política de contraseñas:** el largo mínimo es
  `services/soc_api/security.py::MIN_PASSWORD_LENGTH` (4, permisivo a propósito
  para la demostración). Subirlo ahí y en `frontend/src/lib/password.ts` es todo.
- **Bloqueo de cuenta por intentos fallidos:** `SOC_LOGIN_MAX_FAILURES` y
  `SOC_LOGIN_LOCKOUT_MIN` (migración 0016, `services/soc_api/bloqueo.py`).
- **Nuevos endpoints:** agregar un router en `services/soc_api/routers/`,
  protegerlo con `Depends(require_permission("..."))` e incluirlo en
  `services/soc_api/app.py`.
- **Nuevos permisos:** insertarlos en `permissions` y mapearlos en
  `role_permissions` (ver [`db/postgres/migrations/0001_init.sql`](../db/postgres/migrations/0001_init.sql)).
- **Segmentación por subred/unidad:** la hacen los alcances (`access_scopes`,
  `services/soc_api/alcance.py`): asignar uno a una cuenta interna la restringe igual
  que a un tercero. `users.segment` sigue sin filtrar nada.

---

## Flujo de datos de punta a punta

```
agentes ───POST /events─▶ Ingest Gateway ─XADD─▶ Redis Stream
                                                      │
                                             Workers (consumer group)
                                                Drain3
                                                      │
                          ClickHouse (events + log_keys)   Neo4j ([:CONECTO])
                                                      │
                        Inference runner (bucle cada 60 s, ventana 5 min): loader → STGCN → score
                                                      │  score ≥ 0.80
                                          PostgreSQL (alerts, status=open)
                                                      │
                        XAI+NLG (poll): GNNExplainer + Integrated Gradients + plantillas → explanations
                                                      │
                            SOC API ── GET /alerts, /graph, /auth ── (Frontend)
                                                      │
                       POST /alerts/{id}/feedback ─▶ Neo4j [:MANTIENE_AUTORIZADO] (FP)
                                                          [:CONFIRMADO_MALICIOSO] (TP)
                                                  + PostgreSQL (resolución + auditoría)
                                                      │
                        ventana siguiente: scoring.apply_feedback_policy()
                          FP + sin novedad → alerta suprimida (no vuelve a la bandeja)
                          TP / par confirmado → severidad +1 escalón
                                                      │
                  POST /alerts/{id}/feedback/revert ─▶ borra esas aristas (si nadie más las cita)
                                                  + reverted_at en la resolución
                        ventana siguiente: el par vuelve a ser novedoso → vuelve a alertar
```
