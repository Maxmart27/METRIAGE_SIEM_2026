# Arquitectura

Cómo funciona METRIAGE por dentro: qué hace cada componente, cómo viaja un evento desde el
endpoint hasta la pantalla del analista y qué pasa cuando el analista da un veredicto. El
porqué de cada decisión está en [`design-decisions.md`](design-decisions.md) (los ADR que se
citan acá); cómo instalarlo, en [`despliegue.md`](despliegue.md).

---

## 1. Vista general

```
Endpoints (Sysmon · Linux · bases de datos · red)     Equipos de red (SNMPv3)
   │  agente (Vector / Fluent Bit) → JSON común             │  snmp-collector
   └───────────────────────┬────────────────────────────────┘
                           ▼  POST /events/batch  (X-Ingest-Key)
                 ingest-gateway (FastAPI #1) ──► Redis Streams (cola durable)
                           ▼
                 workers ──► Drain3 (plantilla del log)
                    ├────────────► ClickHouse  (evento crudo + sobre sellado + plantilla)
                    └────────────► Neo4j       (MERGE de nodos y aristas de actividad, con contadores)
                           ▼
   inference (cada 60 s, ventana de 5 min): grafo de la ventana + features → STGCN → score
                           │  score ≥ 0,80 sobre un sujeto → alerta (deduplicada) en PostgreSQL
                           ▼
   xai-nlg (cada 15 s): GNNExplainer (qué parte del grafo) + Integrated Gradients (qué variable)
                        → justificación en español por plantillas deterministas
                           ▼
   soc-api (FastAPI #2, RBAC) ──► frontend METRIAGE (React + Cytoscape.js)
                           │
                           └── veredicto del analista ──► Neo4j (gradúa o confirma aristas)
                                                       + PostgreSQL (resolución + auditoría)
                                                       → reglas deterministas en la ventana siguiente
```

Tres propiedades atraviesan todo el diseño:

- **On-premise.** Datos, modelos y veredicto se quedan en la red de la organización. Ningún
  servicio consulta un servicio externo; un despliegue aislado funciona igual.
- **Sin LLM generativo.** Ni en la detección, ni en la explicación, ni en la redacción: el texto
  sale de plantillas deterministas. Tampoco entra como dependencia.
- **Grafo acotado.** Eventos repetidos mutan contadores sobre la misma arista; la capa de
  actividad tiene TTL; sólo son nodos las entidades de conjunto acotado.

---

## 2. Capas

### 2.1 Recolección (fuentes y agentes)

Las fuentes se agrupan en **cuatro pilares**:

| Pilar | Qué cubre | Ejemplos | Arista que produce |
|---|---|---|---|
| **P1 identidad** | autenticaciones, cuentas | sshd, logon de Windows, VPN | `[:AUTENTICO_EN]` usuario → host |
| **P2 host** | ejecución en endpoints | Sysmon, auditd, EDR | `[:EJECUTO]` host → binario |
| **P3 red** | conexiones | NetFlow, Zeek, DNS | `[:CONECTO]` origen → destino |
| **P4 aplicación y bases** | pedidos y consultas | proxies web, access logs, auditoría de bases | `[:PIDIO]` cliente → endpoint · `[:CONSULTO]` cliente → objeto de base |

Un agente por endpoint (Vector o Fluent Bit) normaliza cada línea al **`Event`** común (tipo
ECS: hora, host, usuario, origen, destino, puerto, protocolo, pilar, entidades tipadas, acción,
resultado y la línea original en `raw_message`) y lo envía por HTTPS al gateway. La
configuración de referencia, con una fuente por pilar, es
[`deploy/vector/vector.toml`](../deploy/vector/vector.toml); el contrato del lado del gateway
lo fija `tests/test_vector_contrato.py`.

**Equipos de red.** Switches, routers, firewalls e hipervisores no corren un agente: hablan
SNMP. El servicio `snmp-collector` recibe TRAP e INFORM y consulta a los equipos del inventario,
siempre con SNMPv3 authPriv; traduce cada OID a `Event` y lo entrega al gateway con su propia
clave de agente, como uno más. Detalle en [`colector-snmp.md`](colector-snmp.md).

### 2.2 Ingesta (`ingest-gateway`)

Valida el evento, lo envuelve en un **sobre** (evento admitido, agente, rol y hora de recepción)
con su SHA-256, lo encola en **Redis Streams** y responde **202** sin procesar. Cada request se
encola en una transacción: un 202 dice que entró todo el lote y un 503 que no entró nada, así
que el reintento del agente nunca duplica media tanda.

- **Autenticación:** clave en `X-Ingest-Key`. La compartida (`INGEST_API_KEY`) o una por agente
  (`INGEST_AGENT_KEYS`, que guarda sólo la huella). Un agente no puede declarar `dataset`,
  `label` ni `attack`: la procedencia y la verdad de terreno sólo las fija la clave compartida.
- **Contrapresión:** con la cola en su techo (`INGEST_STREAM_MAXLEN` o `REDIS_MAXMEMORY`)
  responde 503 y el agente reintenta desde su buffer, en vez de recortar eventos sin procesar.
- Redis corre con AOF (`appendfsync` configurable) y techo de memoria con `noeviction`.

Es una superficie FastAPI **separada** de la del SOC (ADR-6): alta tasa de eventos y sin
usuarios, contra pocos analistas con RBAC estricto.

### 2.3 Normalización (`workers`)

Consumen el stream por grupo de consumidores. Por lote:

1. **Drain3** extrae la plantilla estructural del log (*log key*).
2. Escriben el evento y su sobre en **ClickHouse** (`siem.events`), y la plantilla, una vez por
   hash, en `siem.log_keys`. Cada lote lleva su raíz de Merkle (cadena de custodia, §2.8).
3. Hacen `MERGE` en **Neo4j** de los nodos y las aristas de actividad con
   `ON MATCH SET count = count + n, last_seen = …`: nunca duplican una arista. Todas las clases
   de arista del lote van en una sola transacción.
4. Recién entonces confirman el mensaje (`XACK`).

Antes de escribir normalizan la identidad de la telemetría viva: usuario en minúsculas y sin
dominio (`CORP\JDoe` → `jdoe`), host con el nombre corto en minúsculas. Así el agente, el
directorio LDAP y el analista hablan del mismo nodo. El sobre sellado conserva lo que envió el
agente.

**Entrega «al menos una vez», sin duplicados** (ADR-32):

- antes de escribir, el worker pregunta por clave primaria qué eventos del lote ya están en
  ClickHouse y escribe sólo los que faltan;
- con una base caída o lenta, reintenta el mismo lote con espera exponencial sin repetir las
  etapas ya confirmadas;
- un mensaje que una base rechaza se aísla procesando de a uno; al 5.º intento va a la
  **cuarentena** (`ingest:descartes` en Redis y una copia durable en `siem.ingest_descartes`);
- lo pendiente de un worker caído se reclama cada 30 s aunque haya tráfico;
- ClickHouse hace fsync de cada INSERT de evidencia antes de que el worker confirme.

### 2.4 Persistencia (cuatro bases)

| Base | Guarda | Escribe | Lee |
|---|---|---|---|
| **ClickHouse** (columnar) | eventos crudos con su sobre, plantillas de Drain3, lotes y raíces de Merkle, bóveda de preservaciones legales, cuarentena | workers, sellador | inferencia (features), XAI/NLG, API del SOC (búsqueda, forense) |
| **Neo4j Community** (grafo) | backbone validado + capa de actividad con contadores | workers, API del SOC (feedback), mantenimiento | inferencia (adyacencia), XAI, API del SOC (subgrafos K-hop) |
| **Redis** | cola de ingesta, cuarentena y contador de intentos | gateway, workers | workers |
| **PostgreSQL** | usuarios, roles y permisos, alertas y su ciclo de vida, resoluciones, explicaciones, fichas de activos, registro de modelos, configuración del SOC, auditoría encadenada | API del SOC, inferencia, XAI, mantenimiento | API del SOC |

ClickHouse y Neo4j son el par que alimenta al modelo (features y adyacencia). PostgreSQL es el
plano de control. El tráfico vivo y su evidencia vencen al año en ClickHouse (lo preservado
no vence).

### 2.5 El grafo: backbone y actividad

El grafo es **semi-estático** (ADR-1):

- **Backbone, permanente.** Relaciones validadas: `[:VALIDADO]` (sembrado al aprobar un período
  de observación) y `[:MANTIENE_AUTORIZADO]` (graduado por el veredicto «falso positivo» de un
  analista). No tiene TTL ni contadores.
- **Actividad, efímera.** Lo observado: `[:CONECTO]`, `[:AUTENTICO_EN]`, `[:EJECUTO]`,
  `[:PIDIO]` y `[:CONSULTO]`, con `count`, `bytes` y `last_seen`, bajo TTL (`activity_ttl_days`,
  3 días por defecto).
- **Confirmado malicioso.** `[:CONFIRMADO_MALICIOSO]`, por el veredicto «amenaza confirmada». No
  es backbone: no atenúa la novedad.

**Identidad del nodo** (ADR-10). La clave es `tipo:namespace:id`, con
`tipo ∈ {ip, host, usuario, proceso, archivo, url, objeto_db, cuenta}`. Un usuario llamado
`admin` y un host llamado `admin` son nodos distintos. La telemetría viva usa namespace vacío
(`usuario::jdoe`, `host::srv-01`); las IPs entran como la dirección.

**Qué es nodo** (ADR-11). Sólo lo que tiene un conjunto acotado y una relación estable:
usuario, host, IP, binario, endpoint, objeto de base. La instancia de proceso (PID, línea de
comandos) no es nodo: vive en ClickHouse como evidencia y llega al modelo agregada en las
features del host.

**Sujetos y objetos.** Una alerta se emite sólo sobre un **sujeto** —`ip`, `host`, `usuario`,
`cuenta`: algo que actúa y que un analista puede aislar—. Un binario, una URL o una tabla son
**objetos**: hacen novedosa la arista de quien los tocó y aparecen como evidencia, pero no
tienen bandeja propia.

**Poda de nodos: política del SOC** (ADR-8). La aplica `graph-maintenance` con los plazos de
*Configuración → Retención del grafo*, medidos desde la última actividad del nodo:

| Condición | Se poda |
|---|---|
| Conservado por un analista (con razón) | nunca |
| En el backbone | nunca |
| Con conexiones confirmadas maliciosas | ventana corta (3 días por defecto) |
| El resto | ventana común (30 días por defecto) |

El nodo malicioso dura menos a propósito: un *password spray* deja cientos de IPs externas
confirmadas de una vez. El veredicto no se pierde: sigue en `alert_resolutions`. Cada pasada borra
por tandas hasta vaciar lo vencido; si llega a su plazo (5 minutos para las aristas y 5 para los
nodos), lo avisa en el log y sigue en la próxima.

### 2.6 Detección (`inference`)

Cada `INFERENCE_INTERVAL_SEC` (60 s) arma el grafo de la ventana `[ahora − 5 min, ahora)` y lo
puntúa:

1. **Adyacencia** = `backbone ∪ actividad de la ventana`, **incluidos los pares que no están en
   el backbone**. Una conexión que aparece en la actividad y no en el backbone es la **novedad
   estructural**: la señal de anomalía (ADR-2). Es lo que permite ver un movimiento lateral, y
   vale igual para los cuatro pilares: «este usuario nunca se había autenticado en este host»,
   «este host nunca había ejecutado este binario», «estas dos máquinas nunca habían hablado»,
   «este cliente nunca había pedido este endpoint».
2. **Features por nodo** (esquema `multipilar_v4`, 29 columnas, ADR-12): un bloque común (flujos,
   bytes, pares, novedad, fracción validada, grado, agrupamiento local, núcleo k…), un bloque por
   pilar y cuatro **máscaras de disponibilidad** («este nodo tuvo telemetría de este pilar en
   esta ventana»). Sin la máscara, un 0 confundiría «no pasó» con «no lo veo». La novedad
   (`novel_edges`) y la fracción validada (`validated_frac`) son features que el modelo consume
   (ADR-4): así una conexión validada por un humano pesa menos.
3. **STGCN** en PyTorch puro (`models/stgcn.py`, ADR-3): convoluciones temporales y de grafo
   sobre la ventana dividida en buckets de 1 minuto, con la adyacencia como suma ponderada de
   las seis clases de arista (el backbone y las cinco de actividad), `Σ_r w_r·Â_r`. Devuelve un
   score por nodo. El conjunto de nodos y la adyacencia quedan fijos dentro de la ventana, que
   es el supuesto del STGCN; los pesos no dependen de N, así que el mismo modelo sirve redes de
   cualquier tamaño.
4. **Selección.** Un sujeto con `score ≥ ALERT_THRESHOLD` (0,80) genera una alerta. Si ya hay
   una alerta viva del mismo activo en los últimos 15 minutos, se actualiza (`occurrences + 1`)
   en lugar de abrir otra: las ventanas se solapan a propósito y la deduplicación absorbe las
   reobservaciones. Por debajo de `INFERENCE_MIN_NODES` (10) sólo alerta la novedad estructural.
5. **Reglas deterministas del feedback** sobre el score (§2.9) y las técnicas MITRE de las clases
   de arista novedosas, afinadas en red por puerto y cantidad de pares.

Cada alerta se escribe en su propia transacción: la fila, su asiento de auditoría y su
resolución automática, si la hay, entran juntas o no entra ninguna.

**El modelo servido.** Lo que se sirve es el checkpoint promovido en `model_registry`; en cada
arranque, `model-init` promueve el entregado (`stgcn-t37s-s11`) si pasa los nueve gates
bloqueantes: signo de cuatro features, ranking en una red chica, visibilidad con un solo pilar y
ranking con la novedad en cada uno de los otros tres. El esquema de features se evalúa antes y
también bloquea. Permutación de nodos, salud de la validación, ida y vuelta del checkpoint y no
regresión sólo informan. Un checkpoint ilegible o con otro esquema de features no se sirve, y
*Configuración → Modelo IA* muestra qué se promovió, qué se sirve de verdad y el motivo si no
coinciden. `alerts.model_id` nombra al modelo promovido sólo si puntuó él la alerta al crearla.

**Arranque en frío.** Sin modelo servible, la inferencia usa un detector determinista:
`sigmoid(1,5·novedad + 0,5·relu(z) − validado)`. Con el backbone vacío, una sola arista
novedosa ya cruza el umbral; por eso un despliegue nuevo empieza con un período de observación
(§2.10).

**Entrenamiento (offline).** El STGCN se entrena fuera del sistema con datasets públicos
etiquetados —LANL (identidad, host y red con las mismas identidades), NF-UNSW-NB15-v3,
NF-ToN-IoT-v3 y NF-CSE-CIC-IDS2018-v3 (red) y CSIC 2010 (aplicación)— con partición cronológica
train / val / test. La etiqueta sale de la verdad de terreno de cada dataset. Del entrenamiento
el sistema sólo necesita el `.pt` en `models/checkpoints/`.

### 2.7 Explicación (`xai-nlg`)

Busca cada 15 s las alertas sin explicación y las explica una por una. Dos ejes, y hacen falta
los dos (ADR-5, ADR-15):

- **GNNExplainer: qué parte del grafo.** Optimiza máscaras sobre las aristas y las features del
  subgrafo de 2 saltos del activo (el campo receptivo del STGCN, así que el logit del objetivo
  es exacto) y devuelve el subgrafo culpable: qué conexiones sostienen la alerta.
- **Integrated Gradients: qué variable y con qué signo.** Atribución por feature derivada del
  modelo, contra una referencia explícita —el mismo activo sin novedad y con todo validado—.
  Cumple **completitud**: las barras suman exactamente `logit − logit_referencia`. Se reporta
  también la fidelidad de los dos bloques.

El **NLG** cruza esa salida con las aristas de la ventana (protocolo y puertos) y con las fichas
de los activos (rol, criticidad, dueño) y redacta la justificación en español con plantillas
deterministas. No cita eventos: ese detalle está en la búsqueda de logs. Cada explicación persiste
`method`, `params` y `model_version`: la misma ventana con el mismo modelo da la misma explicación.

La ventana de una alerta reciente se arma con el grafo vivo. Si terminó hace más de
`INFERENCE_WINDOW`, se reconstruye desde ClickHouse, sin el detalle de puertos. En los dos casos
el backbone es el vigente al explicar.

Una alerta que no se puede explicar no frena a las demás: a la 3.ª falla queda con una
explicación «no disponible» y el motivo. Una que quedó sin explicar por un corte se retoma sola
en la pasada siguiente. Un tope de nodos (`XAI_MAX_SUBGRAPH_NODES`) acota el subgrafo de un
activo muy conectado y marca la explicación como truncada.

`python -m services.xai_nlg.audit` cruza la atribución media de las alertas reales con lo que
mide el gate de signo sobre el mismo modelo y sale con error ante un desacuerdo.

### 2.8 API del SOC (`soc-api`)

Sirve alertas, subgrafos K-hop, explicaciones, búsqueda de logs, fichas de activos,
configuración y reportes, y recibe los veredictos. Referencia completa en [`api.md`](api.md).

- **Autenticación local.** Usuario y contraseña (PBKDF2-HMAC-SHA256, 600 000 iteraciones) →
  JWT HS256 firmado con `SOC_JWT_SECRET`. MFA TOTP opcional (obligatorio para terceros).
  Bloqueo tras 10 intentos fallidos. Los permisos se resuelven contra PostgreSQL en cada
  request; logout, cambio de clave o de roles revocan los tokens emitidos.
- **RBAC.** Roles `admin`, `lead` (jefe de SOC), `analyst` y `viewer`, con permisos finos
  (`alerts:read`, `feedback:write`, `dashboard:read`, `backbone:read`, `pii:reveal`…).
- **Privacidad por rol** (ADR-25). Se enmascara en la presentación, nunca en la evidencia: una
  matriz rol × categoría de dato (usuario, host, IP interna, línea cruda, notas…) decide si se
  ve completo, parcial, como seudónimo estable o oculto. Revelar una identidad pide permiso y
  motivo, vence sola y queda auditado.
- **Terceros** (ADR-27). Personal de un MSSP o consultora bajo DPA, dentro de la red: sólo su
  alcance (lo ajeno responde 404), datos mínimos, MFA, sesión corta, y sus veredictos quedan
  **propuestos** hasta que los aprueba personal interno distinto de quien los propuso.
- **Ciclo de vida de la alerta.** Estados configurables, asignación, escalación al líder, SLA
  por severidad con escalación automática, fusión de alertas, playbooks por técnica MITRE,
  informe técnico en PDF por incidente y reporte ejecutivo.
- **Auditoría encadenada.** Cada fila de `audit_log` sella la anterior con SHA-256 en un trigger;
  `TRUNCATE` está bloqueado. Cada versión de una alerta, una explicación o una resolución se
  asienta con su huella.
- **Cadena de custodia** (ADR-26). Sobre con huella por evento, raíz de Merkle por lote, sellos
  de época firmados con Ed25519 (perfil `custodia`), copia diaria a WORM, preservación legal
  con doble aprobación y paquete pericial verificable. Procedimiento en
  [`custodia.md`](custodia.md).

### 2.9 Bucle de feedback

El analista cierra la alerta desde *IA Análisis* (panel de resolución). El veredicto tiene dos
consecuencias, y sólo esas: **un cambio en el grafo y dos reglas deterministas** que actúan
sobre las alertas siguientes.

| Veredicto | En el grafo | En las ventanas siguientes |
|---|---|---|
| **Falso positivo** | Las aristas novedosas de la alerta pasan al backbone (`[:MANTIENE_AUTORIZADO]`) | `novel_edges` cae y `validated_frac` sube; la **regla determinista de supresión** cierra la alerta del mismo activo mientras no aparezca una conexión estructuralmente nueva. Si aparece, vuelve a alertar |
| **Amenaza confirmada** | Las aristas se marcan `[:CONFIRMADO_MALICIOSO]` (no es backbone) | Las alertas futuras sobre ese activo **suben un escalón de severidad**, con el motivo en `severity_reason` |
| **No concluyente** | Nada | Se registra la resolución |

Todo veredicto queda en `alert_resolutions` y en la auditoría, y se puede **revertir** (el autor
o un lead/admin, con motivo): se borran las aristas que escribió, salvo las que otra resolución
vigente cita, y vuelven a la bandeja las alertas que había suprimido. El veredicto puede además
**conservar** activos (no se podan nunca), con razón obligatoria.

Si la severidad de una alerta está dentro de las que el SOC marcó como autorresolubles
(`auto_resolve_severities`), la plataforma **propone** cerrarla; un analista lo confirma.

**No hay aprendizaje a partir del feedback.** Los pesos del STGCN no cambian con los veredictos:
no hay reentrenamiento ni ajuste fino desde `alert_resolutions`. La supresión y la escalada son
reglas deterministas sobre el score; las features de novedad y validación sólo reflejan, en la
ventana siguiente, el grafo ya modificado.

### 2.10 Backbone de un despliegue nuevo (ADR-29)

El día 1 el backbone está vacío y todo el tráfico es «nunca visto». El mecanismo para arrancar:

1. un administrador abre un **período de observación** (*Configuración → Backbone*), global o
   acotado por rangos de red o activos, de 7 días por defecto;
2. mientras dura, la inferencia corre igual y las alertas del alcance se **retienen** (una por
   activo y por día), fuera de la bandeja, del SLA y de los KPIs;
3. al vencer, `graph-maintenance` arma una **propuesta** desde la telemetría viva de ClickHouse
   (la actividad de Neo4j expira antes que el período), más los pares usuario–equipo del
   directorio LDAP/AD si está configurado. Filtra pares con un extremo externo, con poca
   repetición, de logins fallidos y de amenazas confirmadas;
4. un administrador la **aprueba**, con exclusiones; recién ahí se escribe `[:VALIDADO]`, y la
   inferencia reevalúa la última ventana de cada activo retenido: lo que sigue sobre el umbral
   pasa a la bandeja;
5. lo sembrado se **revierte** por lote o por par.

El directorio, además, completa las fichas de los activos (nombre, rol, dueño) en cada
sincronización. Sus relaciones nuevas nunca se siembran solas: generan otra propuesta.

### 2.11 Frontend (METRIAGE)

SPA en React + TypeScript + Vite + Tailwind + Cytoscape.js + Recharts, servida por nginx, que
reenvía `/api` a la API del SOC: el navegador nunca habla con las bases. Pantallas: Incidentes,
Grafo (subgrafos K-hop 1–4 con coloreo de riesgo y conexiones no validadas marcadas), IA
Análisis, Búsqueda de logs, Dashboard, Reportes y Configuración. Qué hace cada una, en el
[manual de uso](manual-de-uso.md); cómo desarrollarlo, en
[`frontend/README.md`](../frontend/README.md).

### 2.12 Mantenimiento (`graph-maintenance`)

Un solo servicio con varios bucles: la poda del grafo (cada 6 h), el SLA (cada minuto), el
período de observación y la sincronización del directorio (cada 5 minutos se fija si toca).
Lee los plazos de `soc_settings`, así que se ajustan desde la consola sin reiniciar nada.

---

## 3. Resiliencia

- **Reinicio del host.** Las bases y los servicios tienen `restart: unless-stopped`. Cada
  servicio de aplicación tolera que su base tarde: reintenta la conexión hasta
  `STARTUP_WAIT_SEC` (180 s) antes de salir, y el daemon lo relanza. Los `start_period` de los
  healthchecks son largos porque PostgreSQL puede tardar minutos en recuperarse de un apagado
  sucio.
- **Servicios trabados.** Docker reinicia un proceso que termina, no uno colgado. Por eso los
  servicios de aplicación tienen healthcheck (HTTP en las APIs; antigüedad del latido del bucle
  en workers, inference, xai-nlg, graph-maintenance y snmp-collector), y el worker tiene un vigilante: sin latido en 300 s termina
  y el daemon lo relanza.
- **Sin pérdida ni duplicados en la ingesta** (§2.2 y §2.3). Lo que el sistema no puede
  procesar queda en la cuarentena, nunca se descarta en silencio.
- **Inferencia y XAI.** Una pasada que falla no pierde nada, porque la siguiente vuelve a ver la
  misma ventana. Un corte de la inferencia más largo que la ventana (5 minutos) sí deja tráfico
  sin puntuar.
- **API del SOC.** `/health` responde aunque una base esté colgada (plazo de 3 s por sonda), y
  la conexión a ClickHouse se rehace sola.
- **Esquemas al día.** `postgres-init` y `clickhouse-init` aplican sólo las migraciones
  pendientes en cada arranque (cada base lleva su registro) y `neo4j-init`, las constraints y
  los índices; los servicios que los necesitan no arrancan hasta que terminan.

## 4. Escala

La regla: **todo lo que corre por ventana cuesta O(ventana), nunca O(grafo)**. Así, un backbone
de cientos de miles de pares no frena al camino vivo.

- El backbone se lee acotado a los nodos de la ventana (`UNWIND` + índice), no entero.
- El XAI reconstruye cada ventana una sola vez aunque la compartan varias alertas, y explica
  sobre el subgrafo de 2 saltos del activo, con tope de nodos.
- El checkpoint se cachea por ruta y fecha de modificación.
- Una ventana de ~3.000 nodos se puntúa en ~0,1 s en CPU.

Lo que sigue siendo O(grafo) corre fuera del camino caliente: los barridos de la poda (cada 6 h)
y el armado de la propuesta del período de observación.

## 5. Límites conocidos

- **El umbral es fijo** (0,80, sin calibrar por organización). Con el modelo entregado, el
  volumen esperado de alertas en tráfico real está por encima de lo que un SOC puede revisar:
  el período de observación y la regla de supresión lo bajan, y el umbral se ajusta con
  `ALERT_THRESHOLD`.
- **Un atacante activo durante el período de observación** puede quedar validado si su tráfico
  pasa los filtros. La revisión de la propuesta es el control.
- **El modelo no aprende de los veredictos** (por diseño, §2.9).
- **El sentido de `in_bytes`/`out_bytes`** podría no ser el mismo en la telemetría viva que en
  los datasets NetFlow del entrenamiento: no verificado contra los datasets.
- **Los eventos SNMP** son una entrada que el modelo entregado no vio al entrenar.
- **Un corte de la inferencia de más de 5 minutos** deja ese tráfico sin puntuar.
- **Alta disponibilidad**: el despliegue es de un solo host.
