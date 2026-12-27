# Colector SNMPv3 — switches, routers, firewalls e hipervisores

Servicio `snmp-collector` (`services/snmp_collector/`, perfil `snmp`): integra switches,
routers, firewalls e hipervisores, que no corren un agente sino SNMP. La decisión está en el
[ADR-30](design-decisions.md#adr-30--los-equipos-de-red-entran-por-snmpv3-con-un-colector-que-es-un-agente-más).

---

## 1. Qué hace y por qué así

Recibe notificaciones y consulta a los
equipos de red, traduce cada OID al contrato `Event` y lo entrega al gateway de ingesta. **El
gateway y los workers no saben que existe**: lo ven como un agente más, igual que Vector.

```
equipos del inventario ──TRAP/INFORM (UDP 162 del host → 1162)──┐
        ▲                                                       ▼
        └──────── polling GET/GETBULK (UDP 161) ◀───────  snmp-collector
                                                          receptor · poller
                                                          traductor (OID → Event)
                                                          buffer acotado + tope por equipo
                                                                │ POST /events/batch
                                                                │ X-Ingest-Key: snmp-collector.<secreto>
                                                                ▼
                                                          ingest-gateway (sin cambios)
                                                                ▼
                                                    Redis Streams → workers → ClickHouse + Neo4j
```

- **Siempre SNMPv3 authPriv.** No se configura ninguna *community*: v1 y v2c se descartan
  antes de llegar al código propio.
- **Entra con su propia clave de agente** (`SNMP_INGEST_KEY`), no con la compartida. Lo que
  manda queda atribuido a `snmp-collector` en el sobre sellado (`siem.events.agent_id`), y no
  puede declarar `dataset`, `label` ni `attack`.
- **Tres tareas sobre el mismo loop de asyncio** ([`colector.py`](../services/snmp_collector/colector.py)):
  el receptor deja cada evento en el buffer, el poller deja ahí las diferencias, y el emisor
  vacía el buffer hacia el gateway.

Módulos: `catalogo` (qué significa cada OID), `inventario` (qué equipos se aceptan),
`traductor` (OID → `Event`, puro), `configuracion` (credenciales), `receptor` y
`poller` (pysnmp), `emisor` (buffer y HTTP) y `colector` (el entrypoint).

---

## 2. Decisiones de diseño

| Decisión | Lo que quedó afuera |
|---|---|
| **Colector aparte que entra por el gateway** como un agente más | Un receptor SNMP dentro del gateway |
| **Sólo SNMPv3 authPriv**, autenticación HMAC-SHA-2 (RFC 7860: SHA-224/256/384/512) y privacidad **AES-128** (RFC 3826) | MD5, SHA-1, DES y AES-192/256 (no estándar: dos fabricantes los implementan distinto). Un equipo que sólo ofrece eso no se integra |
| **Un usuario USM global**, el mismo en todos los equipos, con las dos frases en **archivos** montados de sólo lectura | Las frases en variables de entorno (se verían con `docker inspect`) |
| **Catálogo:** los traps del RFC (reinicio, enlace, falla de autenticación), los cambios de configuración, el hardware (CISCO-ENVMON-MIB más una tabla configurable en el inventario) y el polling de `sysUpTime`, `usmStats` e `ifOperStatus`, que **emite sólo al cambiar** | Contadores de tráfico (`ifHCInOctets`…): `siem.events` no es un almacén de métricas y se sumarían a `out_flows` del modelo |
| De `usmStats` cuentan como falla **UnsupportedSecLevels, UnknownUserNames, WrongDigests y DecryptionErrors**. Un evento por contador, con su delta | UnknownEngineIDs y NotInTimeWindows: los sube el descubrimiento legítimo (RFC 3414 §4, medido). Quedan sólo en `raw_message` |
| **Los eventos de estado entran al grafo y a las features:** `IP de gestión -[:CONECTO]-> host::<equipo>`; los de identidad sin origen, `IP de gestión -[:AUTENTICO_EN]-> host::<equipo>` | Dejarlos sólo en ClickHouse |
| Un OID fuera del catálogo entra como **`snmp_trap` genérico**; un equipo fuera del inventario **se rechaza** | Descartar lo desconocido; inventar equipos a partir de la IP de origen de un paquete UDP |
| **Buffer en memoria de 10.000 eventos**: lleno, descarta lo más viejo y lo avisa | Spool en disco |
| **20 traps/s por equipo, ráfaga de 100**; polling cada **300 s**; `proto = "SNMP"`; 162/udp del host → 1162 del contenedor | — |

---

## 3. Cómo se traduce un evento

### 3.1 Las aristas

Todo evento SNMP tiene como destino el equipo, `host::<nombre del inventario>`. El origen
depende de la clase ([`traductor.py`](../services/snmp_collector/traductor.py)):

| Caso | Pilar | Origen | Arista que arma el worker |
|---|---|---|---|
| Estado (reinicio, enlace, hardware, genérico) | network | IP de gestión | `CONECTO` |
| Falla de autenticación con `authAddr` (Cisco) | identity | esa IP | `AUTENTICO_EN` |
| Falla de autenticación sin origen, saltos de `usmStats` | identity | IP de gestión | `AUTENTICO_EN` |
| Cambio de configuración con usuario | identity | `usuario::<u>` | `AUTENTICO_EN` |
| Cambio de configuración sin usuario | network | IP de gestión | `CONECTO` |

- **Una arista por equipo, con contador.** La IP de gestión es el mismo nodo con el que el
  equipo aparece en NetFlow. La arista hacia su `host::` es `MERGE … ON MATCH SET count = …`
  con `proto` en la clave: las de SNMP no se funden con las de sshd o NetFlow, y nunca hay una
  arista por trap.
- **Es novedosa hasta que se valida o se siembra** con un período de observación, como
  cualquier par que el backbone no tiene.

### 3.2 El catálogo de fábrica ([`catalogo.py`](../services/snmp_collector/catalogo.py))

| OID | Notificación | Clase | `action` |
|---|---|---|---|
| `1.3.6.1.6.3.1.1.5.1` / `.2` | SNMPv2-MIB::coldStart / warmStart | estado | `device_restart` |
| `1.3.6.1.6.3.1.1.5.3` / `.4` | IF-MIB::linkDown / linkUp | estado | `link_down` / `link_up` |
| `1.3.6.1.6.3.1.1.5.5` | SNMPv2-MIB::authenticationFailure | autenticación | `snmp_auth_failure` |
| `1.3.6.1.2.1.47.2.0.1` | ENTITY-MIB::entConfigChange | configuración | `config_change` |
| `1.3.6.1.4.1.9.9.43.2.0.1` | CISCO-CONFIG-MAN-MIB::ciscoConfigManEvent | configuración | `config_change` |
| `1.3.6.1.4.1.2636.4.5.0.1` | JUNIPER-CFGMGMT-MIB::jnxCmCfgChange | configuración | `config_change` |
| `1.3.6.1.4.1.9.9.13.3.0.1` … `.5` | CISCO-ENVMON-MIB (apagado, voltaje, temperatura, ventilador, fuente redundante) | estado | `hardware_alarm` |

Lo que el catálogo no trae (VMware, otros fabricantes) se declara en la tabla `[[alarma]]` del
inventario con su OID numérico. Lo que no está en ninguno de los dos entra como `snmp_trap`
genérico, con el OID como nombre.

### 3.3 El polling ([`poller.py`](../services/snmp_collector/poller.py))

Cada `SNMP_POLL_INTERVAL_SEC` lee de cada equipo `sysUpTime.0` y los seis `usmStats` en un
`GET`, más `ifOperStatus` e `ifName` con `GETBULK`. **Compara con la lectura anterior y emite
sólo lo que cambió.** Una lectura que falla no pisa la anterior: la próxima buena se compara
contra la última buena, así un reinicio en el medio igual se ve. Un `sysUpTime` que baja es un
reinicio, salvo cerca del tope del contador de 32 bits (da la vuelta a los ~497 días): ahí
bajar es dar la vuelta.

### 3.4 `raw_message` y procedencia

- **Canónico por clase de notificación** (los mismos campos en el mismo orden), igual que
  `nf_row_to_event`: Drain3 arma una plantilla estable por tipo.
- Lleva lo que el sobre no puede decir, porque el sobre sólo sabe que lo entregó el colector:
  la IP de origen del paquete, el `contextEngineID`, el usuario USM y el nivel de seguridad.
- **Nunca declara `dataset`, `label` ni `attack`**: con clave de agente el gateway respondería
  403.

---

## 4. Puesta en marcha, paso a paso

Todo desde la raíz del repo. Ningún paso escribe un secreto en un archivo versionado:
`secrets/snmp/` y `deploy/snmp/inventario.toml` están en `.gitignore`.

**Paso 1 — Clave de agente del colector.**

```bash
python -m services.common.ingest_auth --nuevo-agente snmp-collector
```

Imprime dos cosas, una sola vez:

- la clave (`snmp-collector.<secreto>`) → `.env` como `SNMP_INGEST_KEY=`;
- la entrada `snmp-collector:<sha256>` → se **agrega** a `INGEST_AGENT_KEYS` del `.env`,
  separada por coma de las que ya haya.

Después, recrear el gateway para que lea la variable: `docker compose up -d ingest-gateway`.
**Nunca** usar `INGEST_API_KEY` para el colector: es la del cargador de datasets, que puede
declarar etiquetas, y el compose la vacía en este contenedor.

**Paso 2 — Usuario USM y sus frases.**

1. Elegir un nombre de usuario de hasta 32 caracteres → `.env` como `SNMP_USM_USER=`.
2. Generar dos frases distintas de **al menos 8 caracteres** (RFC 3414 §11.2; Net-SNMP rechaza
   las más cortas), por ejemplo con
   `python -c "import secrets; print(secrets.token_urlsafe(24))"`.
3. Guardarlas en `secrets/snmp/auth_key` y `secrets/snmp/priv_key`, una por archivo. El salto de
   línea final se ignora.
4. Protocolos en el `.env`: `SNMP_USM_AUTH_PROTOCOL` (`SHA-224` | `SHA-256` | `SHA-384` |
   `SHA-512`, por defecto `SHA-256`) y `SNMP_USM_PRIV_PROTOCOL=AES-128`.

`SNMP_USM_AUTH_KEY_FILE`, `SNMP_USM_PRIV_KEY_FILE` y `SNMP_INVENTORY_FILE` quedan vacías en el
`.env`: el compose las fija con las rutas del contenedor. Sólo hacen falta si el colector se
corre desde el host.

**Paso 3 — Configurar cada equipo.** Según el manual del fabricante:

- el mismo usuario USM, con el nivel **authPriv**, autenticación SHA-2 y privacidad AES-128;
- las notificaciones (preferentemente **INFORM**) hacia la IP del host de METRIAGE, puerto
  `SNMP_TRAP_PORT` (162 por defecto);
- el polling: permitir consultas UDP 161 desde el host de METRIAGE;
- para recibir **TRAP** v3 (no INFORM), anotar el `snmpEngineID` del equipo (en IOS:
  `show snmp engineID`). En un TRAP el autoritativo es el equipo, así que el receptor tiene que
  conocerlo de antemano; en un INFORM el autoritativo es el receptor y no hace falta.

**Paso 4 — Inventario.**

```bash
cp deploy/snmp/inventario.example.toml deploy/snmp/inventario.toml
```

Un bloque `[[equipo]]` por equipo: `nombre` (el nodo `host::<nombre>`), `direccion` (la IP de
gestión: origen de sus traps y destino del polling), `puerto` opcional (161) y `engine_id`
(hex, sólo para TRAP v3). Las alarmas fuera del catálogo van en bloques `[[alarma]]` con `oid`,
`nombre` y, opcionalmente, `accion` y `outcome`. Un error de forma aborta la carga: un equipo
descartado en silencio sería un equipo cuyos traps nadie ve.

> **Antes del paso 5, el archivo tiene que existir.** Si falta, Docker crea un **directorio**
> con ese nombre al montar el volumen y el colector no arranca. Si pasó, borrar el directorio
> y volver al paso 4.

**Paso 5 — Levantar el colector.**

```bash
docker compose --profile snmp up -d --build snmp-collector
docker compose logs -f snmp-collector
```

Sin clave de agente, sin usuario USM, sin sus frases o con un inventario mal formado, **no
arranca** y el log dice qué falta.

**Paso 6 — Verificar con una notificación de prueba.** Desde una máquina cuya IP esté en el
inventario, con Net-SNMP 5.8 o posterior (soporta SHA-2):

```bash
snmpinform -v 3 -l authPriv -u <usuario> -a SHA-256 -A '<frase auth>' \
  -x AES -X '<frase priv>' <host-metriage>:162 '' 1.3.6.1.6.3.1.1.5.4
```

Y comprobar las dos bases:

```sql
-- ClickHouse
SELECT event_time, host, src_ip, dst_ip, event_type, action, outcome, agent_id
FROM siem.events WHERE proto = 'SNMP' ORDER BY event_time DESC LIMIT 10;
```

```cypher
// Neo4j
MATCH (s)-[r:CONECTO {proto: 'SNMP'}]->(h) RETURN s.id, h.id, r.count LIMIT 10;
```

`agent_id` tiene que decir `snmp-collector`. Una notificación desde una IP fuera del
inventario, o con `authNoPriv`, no aparece: se descarta y se cuenta (§5).

**Paso 7 — Backbone.** Las aristas `IP de gestión → host::<equipo>` son novedosas hasta que un
analista las valida o un período de observación las siembra (ADR-29). En un despliegue
nuevo, incluir las IPs de gestión en el alcance del período.

---

## 5. Operación

- **Resumen en el log** una vez por intervalo de polling, con los contadores: lo descartado por
  nivel de seguridad, por equipo desconocido, por tasa y por buffer lleno se ve ahí, nunca pasa
  en silencio.
- **Si el gateway no responde** ([`emisor.py`](../services/snmp_collector/emisor.py)):

  | Respuesta del gateway | Qué hace el colector |
  |---|---|
  | 202 | Entregado |
  | 503 / 429 / 5xx / sin conexión | El lote vuelve al frente del buffer; reintento con espera exponencial (hasta 60 s) o la que pida `Retry-After`. El gateway encola cada lote en una transacción (ADR-32): un 503 quiere decir que no entró ningún evento, así que reenviarlo no duplica |
  | 401 / 403 | Igual que arriba, con log ERROR: es configuración, no un evento malo |
  | 400 / 413 / 422 | Reenvía el lote de a uno por `POST /events` y descarta sólo el evento rechazado, con el motivo en el log |

- **Al apagarse** intenta entregar lo que quedó durante 5 s; lo que no entra se pierde y se
  avisa.
- **Variables de ajuste** (`.env`): `SNMP_POLL_INTERVAL_SEC`, `SNMP_BUFFER_MAX`,
  `SNMP_TRAPS_POR_SEG`, `SNMP_RAFAGA` y `SNMP_LOTE_MAX` (≤ `INGEST_MAX_BATCH`).

---

## 6. Seguridad

- **Sin secretos en el repositorio:** las cuatro credenciales vienen vacías y el colector no
  arranca sin ellas. Las frases USM no aparecen en un `repr` ni en un log.
- **Las frases van en archivos**, no en variables de entorno (se verían con `docker inspect`),
  con el mismo patrón que la clave del sellador.
- **El contenedor no recibe la clave compartida** (`INGEST_API_KEY: ""` en el compose) y corre
  sin root (uid 10002), escuchando en 1162/udp.
- **authNoPriv se descarta sin acuse.** USM también acepta mensajes sólo firmados de un usuario
  con privacidad, y viajarían en claro. pysnmp no mira el nivel: lo exige el receptor.
- **El INFORM se confirma después de dejar el evento en el buffer**, no antes como hace la
  librería: si traducir o encolar falla, el equipo no recibe acuse y reintenta. Los reintentos
  con el mismo `request-id` se vuelven a confirmar sin duplicar el evento.
- **Si una tarea interna falla, el colector sale con error** y Docker lo relanza: no queda
  confirmando INFORM que nadie entrega. Una `INGEST_GATEWAY_URL` inválida no lo deja arrancar.
- **Todo dentro de la red:** sólo habla con los equipos del inventario y con el gateway.
  **ADR-21:** `pysnmp==7.1.30`, `cryptography` (pysnmp la usa para AES y no la declara)
  y `httpx`, sólo en el `requirements.txt` del colector.

---

## 7. Límites conocidos

- **OIDs de fabricante sin cotejar contra las MIBs** (CISCO-ENVMON y las columnas de usuario de
  Juniper y Cisco): salen de las MIBs públicas, pero no se probaron contra un equipo real.
- **Impacto sin medir en el STGCN servido.** `stgcn-t37s-s11` nunca vio eventos SNMP: las
  aristas nuevas suman a las features de las IPs de gestión y de los `host::` de los equipos.
- **El acuse del INFORM se da al entrar al buffer:** no protege una caída del gateway seguida de
  un reinicio del colector (no hay spool en disco).
- **Equipos que sólo ofrecen SHA-1, DES o AES-256 no se integran.**
- **`--profile snmp` sin `deploy/snmp/inventario.toml`** hace que Docker cree un directorio con
  ese nombre (paso 4).

---

## 8. Tests

Ninguno necesita Docker:

| Archivo | Qué fija |
|---|---|
| `tests/test_snmp_configuracion.py` | Sólo SHA-2 y AES-128; frases desde archivos, ≥ 8 caracteres y fuera del `repr`; inventario que rechaza lo mal formado; `.env.example`, compose, requirements y `.gitignore`. Puro |
| `tests/test_snmp_traductor.py` | OID → `Event` por clase, aristas de §3.1, `usmStats` (las cuatro fallas y el descubrimiento), un uptime que baja es reinicio y la vuelta del contador de 32 bits no, `raw_message` en la misma plantilla de Drain3. Puro |
| `tests/test_snmp_receptor.py` | Contra **pysnmp de verdad por loopback** (UDP en 127.0.0.1): INFORM y TRAP authPriv, `engine_id` para el TRAP, authNoPriv y equipos fuera del inventario descartados, acuse después del buffer, reintento de INFORM sin duplicar, tope por equipo, poller contra un agente real. Sin pysnmp se saltea |
| `tests/test_snmp_emisor.py` | Buffer acotado, reintentos, `Retry-After`, aislamiento del evento rechazado, salida con error si una tarea falla |
| `tests/test_snmp_contrato.py` | El camino entero con el gateway real (`httpx.ASGITransport`) y dobles en Redis, ClickHouse y Neo4j: la clave de agente alcanza, la evidencia lo atribuye a `snmp-collector` y el grafo no duplica la arista |
