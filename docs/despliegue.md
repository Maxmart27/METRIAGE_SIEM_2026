# Despliegue, puesta en marcha y operación

Cómo instalar METRIAGE en un servidor de la organización, dejarlo funcionando al primer
intento y operarlo después. Todo el sistema corre con Docker Compose en un solo host; ningún
servicio consulta nada fuera de la red una vez construido.

Si sólo querés la secuencia corta, está en el [`README.md`](../README.md#puesta-en-marcha-rápida).
Esta guía agrega el porqué de cada paso, la verificación y qué hacer cuando algo no arranca.

---

## 1. Qué se despliega

| Servicio | Qué hace | Puerto publicado | Arranca |
|---|---|---|---|
| `clickhouse` | Disco forense columnar: eventos crudos, plantillas de Drain3, evidencia | `127.0.0.1:8123`, `127.0.0.1:9000` | siempre |
| `neo4j` | Grafo: backbone validado + actividad efímera | `127.0.0.1:7474`, `127.0.0.1:7687` | siempre |
| `redis` | Cola de ingesta (Redis Streams) | `127.0.0.1:6379` | siempre |
| `postgres` | Usuarios, RBAC, alertas, resoluciones, auditoría encadenada | `127.0.0.1:5432` | siempre |
| `clickhouse-init`, `neo4j-init`, `postgres-init` | Aplican esquemas y migraciones pendientes y terminan | — | en cada `up` |
| `model-init` | Registra y promueve el modelo STGCN entregado (con sus gates) y termina | — | en cada `up` |
| `ingest-gateway` | API de ingesta: valida eventos y los encola | `8000` | siempre |
| `workers` | Drain3 → ClickHouse + Neo4j | — | siempre |
| `inference` | STGCN cada 60 s sobre una ventana de 5 min → alertas | — | siempre |
| `xai-nlg` | Explica cada alerta (GNNExplainer + Integrated Gradients + plantillas) | — | siempre |
| `graph-maintenance` | Poda del grafo, SLA, período de observación, directorio LDAP | — | siempre |
| `soc-api` | API del SOC: alertas, grafo, feedback, RBAC | `8001` | siempre |
| `frontend` | Consola METRIAGE (nginx sirve la SPA y reenvía `/api` a `soc-api`) | `5173` | perfil `web` |
| `evidence-sealer` | Firma la cadena de custodia cada minuto | — | perfil `custodia` (opcional) |
| `snmp-collector` | Recibe traps y consulta switches/routers por SNMPv3 | `162/udp` | perfil `snmp` (opcional) |

Las cuatro bases escuchan sólo en `127.0.0.1`: no son alcanzables desde otra máquina aunque el
firewall quede mal configurado. Lo que se expone a la red es la consola (`5173`), la ingesta
(`8000`, para los agentes) y la API del SOC (`8001`, sólo si algo además del frontend la usa).

---

## 2. Requisitos

**Software**

- **Docker Engine 25 o posterior con el plugin Compose v2** (`docker compose version`). Los
  healthchecks usan `start_interval`, que las versiones anteriores no entienden. En Windows y
  macOS, Docker Desktop actualizado.
- **Git**, para traer el código.
- **Python 3** en el host, sólo para generar los secretos del `.env` (cualquier versión 3.10+;
  no necesita ninguna librería).

**Hardware**

| | Mínimo | Recomendado |
|---|---|---|
| CPU | 2 vCPU | 4 vCPU |
| RAM | 8 GB **más 8 GB de swap** | 16 GB |
| Disco libre | 30 GB | 50 GB o más |

El disco se reparte entre las imágenes (~7 GB), la caché de construcción (~5 GB, recuperable,
§3.3) y los datos, que crecen con la telemetría y vencen al año en ClickHouse (lo preservado no
vence).

En **Windows con Docker Desktop**, el motor WSL2 usa por defecto la mitad de la RAM. Con 16 GB
físicos eso son 8: alcanza, pero conviene darle más en `%UserProfile%\.wslconfig`:

```ini
[wsl2]
memory=12GB
swap=8GB
```

y reiniciar Docker Desktop.

**Red**

- **Para construir y para el primer arranque** hace falta salida a internet: imágenes de
  Docker Hub, paquetes de PyPI (incluido PyTorch CPU, ~2 GB), paquetes de npm y el plugin APOC
  de Neo4j, que se instala al crear su contenedor.
- **Para operar** no hace falta: el sistema no consulta ningún servicio externo. Un despliegue
  aislado funciona igual una vez construidas las imágenes y creados los contenedores.
- Los puertos `5173`, `8000` y `8001` del host tienen que estar libres. Si en el host ya corre
  un PostgreSQL, un Redis, un Neo4j o un ClickHouse propios, sus puertos (`5432`, `6379`,
  `7474`/`7687`, `8123`/`9000`) chocan con los del compose: detenerlos o cambiar el puerto del
  lado izquierdo en `docker-compose.yml`.

---

## 3. Primer despliegue, paso a paso

Todos los comandos se corren desde la raíz del repositorio. En Windows sirven desde Git Bash;
las variantes de PowerShell están indicadas donde cambian.

### 3.1 Traer el código

```bash
git clone <url-del-repositorio> metriage
cd metriage
ls -la models/checkpoints/stgcn-t37s-s11.pt   # el modelo entregado viene en el repositorio
```

No cambies la configuración de fin de línea de git. El repositorio fija LF para los scripts que
corren dentro de los contenedores (`.gitattributes`); un `.sh` con CRLF hace que
`postgres-init` falle y con él todo lo que depende de la base (§6).

### 3.2 Crear el `.env` antes del primer arranque

El `.env` es la única configuración del despliegue. **Hay que crearlo antes del primer `up`**:
las contraseñas de las bases quedan fijadas cuando se crean sus volúmenes, y cambiarlas después
obliga a recrearlos (y a perder los datos).

```bash
python3 deploy/generar_env.py       # en Windows: python deploy/generar_env.py
```

El script copia `.env.example` a `.env` y completa con valores aleatorios nuevos:

- los dos secretos que vienen **vacíos a propósito** y sin los cuales los servicios **no
  arrancan**: `SOC_JWT_SECRET` (firma las sesiones de la consola, mínimo 32 bytes) e
  `INGEST_API_KEY` (la clave que presentan los agentes);
- las contraseñas de las cuatro bases, que en `.env.example` tienen un valor de desarrollo
  publicado (`siem_dev_pass`);
- las de las cuentas de privilegio mínimo (`POSTGRES_APP_PASSWORD`,
  `CLICKHOUSE_INGEST_PASSWORD`, `CLICKHOUSE_READER_PASSWORD`, `REDIS_PASSWORD`): con ellas
  cada servicio entra a su base sólo con los permisos que necesita. El límite: el compose le
  pasa el `.env` entero a cada contenedor de aplicación, así que el privilegio mínimo protege
  de un error o de una inyección en un servicio, no de quien tome el control del contenedor,
  que puede leer también las contraseñas de las cuentas dueñas y `SOC_JWT_SECRET`.

No pisa un `.env` que ya tiene secretos (con `--forzar` sí, sólo en un despliegue sin datos).
Sólo usa la biblioteca estándar de Python.

Si preferís completar el `.env` a mano, tres detalles evitan los tropiezos más comunes:

- **`NEO4J_AUTH` tiene que ser `neo4j/<lo mismo que NEO4J_PASSWORD>`.** La imagen de Neo4j lee
  la primera; los servicios, la segunda.
- **La contraseña de Neo4j no puede empezar con `-`**: el healthcheck y `neo4j-init` la pasan a
  `cypher-shell`, que la tomaría como una opción. Por eso el script usa hexadecimal.
- **`SOC_JWT_SECRET` necesita al menos 32 bytes**:
  `python3 -c "import secrets; print(secrets.token_hex(32))"`.

Y uno que vale siempre: **si el host tiene 8 GB de RAM**, bajá el techo de la cola en el
`.env`: `REDIS_MAXMEMORY=512mb`.

Dejá como están `SOC_ALLOW_HEADER_AUTH=false` y `API_DOCS_ENABLED=false`. El resto de las
variables está explicado en el propio `.env.example`; no hace falta tocar ninguna otra para
arrancar.

### 3.3 Construir y levantar

```bash
docker compose --profile web build        # primera vez: 15–30 minutos
docker compose --profile web up -d
```

`--profile web` suma la consola. Sin él se levanta todo el backend, pero no hay interfaz.

La construcción deja unos 5 GB de caché que sólo sirven para acelerar la próxima. En un disco
justo, recuperalos:

```bash
docker builder prune -af     # borra sólo la caché de construcción; no toca imágenes ni datos
```

### 3.4 Verificar que todo quedó bien

```bash
docker compose --profile web ps -a
```

Estado esperado, después de 3 a 4 minutos:

| Servicio | Estado |
|---|---|
| `clickhouse`, `neo4j`, `redis`, `postgres` | `Up (healthy)` |
| `clickhouse-init`, `neo4j-init`, `postgres-init`, `model-init` | `Exited (0)` |
| `ingest-gateway`, `soc-api`, `workers`, `inference`, `xai-nlg`, `graph-maintenance` | `Up (healthy)` |
| `frontend` | `Up` (no tiene healthcheck) |

Mientras corre su período de gracia, un servicio figura `health: starting`: hasta 3 minutos
`soc-api` y 4 minutos `workers`, porque esperan a sus bases. PostgreSQL puede tardar más la
primera vez. Si el `up` corta con *dependency failed to start* porque una base tardó, volvé a
correr `docker compose --profile web up -d`: retoma donde quedó.

Chequeos de las APIs y del modelo:

```bash
curl -s localhost:8000/health; echo     # {"status":"ok",...}
curl -s localhost:8001/health; echo     # {"status":"ok",...}
docker compose logs model-init | tail -5     # «model_registry id=… — PROMOVIDO (servido por la inferencia)»
docker compose logs inference | grep "cargando checkpoint" | tail -1
```

`model-init` registra el modelo entregado, corre sus nueve gates y lo promueve. Si terminara
con un código distinto de 0, la inferencia sigue funcionando con el detector determinista de
arranque en frío (§6).

### 3.5 Primer ingreso

1. Abrí `http://<host>:5173` e ingresá con **`admin` / `admin`**.
2. **Cambiá la contraseña en el acto**: menú de usuario (arriba a la derecha) → *Cambiar mi
   contraseña*. La credencial inicial está publicada en el repositorio y el sistema no obliga a
   cambiarla.
3. **Desactivá las cuentas de ejemplo**: *Sistema → Configuración → Usuarios y roles*. Las
   migraciones siembran `analyst`, `viewer`, `jefe`, `mtorres`, `adiaz`, `rvega`, `lchen` y
   `pnovak`, todas con la contraseña `Metriage.2026`. Dalas de baja (o reseteá su clave) y
   creá las cuentas reales: cada una nace con una clave temporal que su dueño cambia en el
   primer ingreso.

### 3.6 Prueba de humo de punta a punta

Enviá un evento a mano y comprobá que recorre todo el camino:

```bash
KEY=$(grep '^INGEST_API_KEY=' .env | cut -d= -f2-)
curl -s -XPOST localhost:8000/events \
  -H 'content-type: application/json' -H "X-Ingest-Key: $KEY" \
  -d '{"src_ip":"10.0.0.5","dst_ip":"10.0.0.9","proto":"TCP","dst_port":445,
       "raw_message":"prueba de humo proto=TCP dport=445"}'
# → 202 Accepted
```

En PowerShell:

```powershell
$KEY = (Select-String '^INGEST_API_KEY=(.*)$' .env).Matches.Groups[1].Value
Invoke-RestMethod -Method Post http://localhost:8000/events `
  -Headers @{ 'X-Ingest-Key' = $KEY } -ContentType 'application/json' `
  -Body '{"src_ip":"10.0.0.5","dst_ip":"10.0.0.9","proto":"TCP","dst_port":445,"raw_message":"prueba de humo"}'
```

En la consola, **Búsqueda** con origen «telemetría en vivo» tiene que mostrar el evento en
unos segundos, con su plantilla de Drain3. En **Grafo → Búsqueda general**, `10.0.0.5` aparece
conectado a `10.0.0.9`. Con eso quedan probados el gateway, la cola, los workers y las dos
bases de datos.

Un evento suelto no genera una alerta: la inferencia necesita actividad en la ventana y, sobre
todo, un backbone contra el que medir la novedad (§4.2).

---

## 4. Los primeros días: poner el sistema a trabajar

### 4.1 Conectar las fuentes de telemetría

Los agentes de los endpoints envían eventos normalizados a `POST /events/batch` del gateway con
la cabecera `X-Ingest-Key`. El contrato del evento está en
[`services/common/schemas.py`](../services/common/schemas.py) y en [`api.md`](api.md).

- **Configuración de referencia: [`deploy/vector/vector.toml`](../deploy/vector/vector.toml).**
  Una fuente por pilar —sshd en Linux (identidad), Sysmon EventID 1 (host), `conn.log` de Zeek
  (red) y el access log de nginx (aplicación)— normalizada al contrato del gateway. Cada
  organización ajusta rutas y parsers. Se valida sin conectarse a nada con el comando del
  encabezado del archivo.
- **Una clave por agente.** La compartida (`INGEST_API_KEY`) sirve para empezar, pero con ella
  comprometer un endpoint expone la clave de todos y no se sabe qué agente envió qué. Generá
  una por agente:

  ```bash
  docker compose run --rm --no-deps ingest-gateway \
    python -m services.common.ingest_auth --nuevo-agente ws-corp-017
  ```

  Imprime, una sola vez, la clave para el agente (`ws-corp-017.<secreto>`) y la entrada para
  `INGEST_AGENT_KEYS` del `.env` (sólo la huella). Agregá la entrada, separada por coma, y
  recreá el gateway: `docker compose up -d ingest-gateway`. Lo que envía ese agente queda
  atribuido a él en la evidencia.
- **TLS.** El gateway sirve HTTP plano. Fuera de una red de laboratorio, poné delante un proxy
  inverso que termine TLS y apuntá los agentes a `https://…` (`uri` y `tls.ca_file` en
  `vector.toml`).
- **Equipos de red** (switches, routers, firewalls, hipervisores): entran por el colector
  SNMPv3, que es un agente más. Puesta en marcha en [`colector-snmp.md`](colector-snmp.md).

### 4.2 Sembrar el backbone con un período de observación

El detector mide la **novedad estructural**: una conexión que no está en el backbone validado
es la señal de anomalía. El día 1 el backbone está vacío, así que **todo** es novedoso y, sin
este paso, la bandeja se llena de alertas sobre tráfico normal. Mientras el backbone vivo esté
vacío, la consola lo avisa con una franja.

1. *Sistema → Configuración → Backbone* → **Abrir período**. Global, o acotado a rangos de red
   o a una lista de activos (para sumar después una sucursal sin afectar al resto). Dura 7 días
   por defecto, configurable: cubre un ciclo semanal completo.
2. **Mientras dura**, la inferencia corre igual, pero las alertas de los activos del alcance se
   **retienen**: no entran a la bandeja, ni al SLA, ni a los KPIs. Se guarda una por activo y
   por día, consultable en la misma sección.
3. **Al vencer**, `graph-maintenance` arma una **propuesta** con los pares observados (y los
   del directorio, si está configurado). Quedan afuera los pares con un extremo externo, los que
   no se repitieron lo suficiente, los logins fallidos y los de amenazas confirmadas.
4. **Un administrador la revisa y la aprueba**, excluyendo pares, activos u orígenes si hace
   falta. Recién entonces se escriben las aristas `[:VALIDADO]`, y la inferencia reevalúa las
   retenidas con el backbone nuevo: las que siguen siendo anómalas pasan a la bandeja.
5. Lo sembrado **se puede revertir** por lote o por par, con motivo.

Nada se siembra sin la aprobación de un administrador. La contracara es conocida: si un atacante
ya estaba activo durante el período y su tráfico pasa los filtros, queda validado. La revisión
de la propuesta es el control.

Para armar la propuesta de un período vencido sin esperar al bucle (cada 5 minutos):

```bash
docker compose run --rm graph-maintenance python -m services.maintenance.observacion --once
```

### 4.3 Directorio LDAP / Active Directory (opcional)

Con el directorio configurado, la propuesta suma los pares usuario–equipo que declara el AD y
las fichas de los activos se completan solas (nombre, rol, dueño). Se configura en el `.env`
(`LDAP_URL`, `LDAP_BIND_DN`, `LDAP_BIND_PASSWORD`, `LDAP_BASE_DN`; ver `.env.example`) y se
recrea el servicio: `docker compose up -d graph-maintenance`.

- Exige TLS (`ldaps://`, o `ldap://` con `LDAP_STARTTLS=true`). Con una CA propia,
  `LDAP_CA_FILE`.
- Con `LDAP_URL` definida y sin contraseña de bind, `graph-maintenance` no arranca.
- Usá una cuenta de sólo lectura del dominio.
- Se vuelve a leer cada 24 horas (editable en *Configuración → Backbone*). Si una lectura falla, se
  reintenta a los 30 minutos. Una que no trae ningún usuario ni equipo cuenta como falla y no
  borra lo anterior.
- Sin `LDAP_URL`, el conector queda apagado y la propuesta sale sólo de lo observado.

### 4.4 Ajustes según el tamaño de la red

- **Menos de 10 activos:** bajá `INFERENCE_MIN_NODES`. Por debajo de ese tamaño de ventana una
  anomalía de volumen no alcanza para alertar (la novedad estructural sí).
- **Host de 8 GB:** `REDIS_MAXMEMORY=512mb` (§3.2).
- **Pérdida cero ante un corte del host:** `REDIS_APPENDFSYNC=always` (un fsync por request en
  lugar de cada segundo).
- **Plazos de poda, SLA por severidad, playbooks, privacidad por rol:** se editan desde
  *Configuración*; ver el [manual de uso](manual-de-uso.md).

### 4.5 Módulos opcionales

| Módulo | Para qué | Cómo |
|---|---|---|
| Colector SNMPv3 | Switches, routers, firewalls e hipervisores | [`colector-snmp.md`](colector-snmp.md) |
| Sellador de custodia | Firma la evidencia cada minuto (valor probatorio) | [`custodia.md`](custodia.md) §3 |
| Directorio LDAP/AD | Fichas automáticas y pares usuario–equipo | §4.3 |

---

## 5. Operación

### 5.1 Arrancar, detener, reiniciar

```bash
docker compose --profile web up -d       # levanta (o aplica cambios del .env)
docker compose --profile web stop        # detiene sin borrar nada
docker compose --profile web ps -a       # estado
docker compose logs -f <servicio>        # logs en vivo
docker compose restart <servicio>
```

Si usás los perfiles opcionales, sumalos a cada comando (`--profile custodia`, `--profile snmp`).

**Nunca** corras `docker compose down -v`, `docker volume prune` ni `docker system prune
--volumes`: borran los volúmenes, es decir los eventos, el grafo, las alertas, los usuarios y la
auditoría.

**Tras un reinicio del host** no hace falta hacer nada: las bases y los servicios tienen
`restart: unless-stopped`, y cada servicio espera a su base hasta `STARTUP_WAIT_SEC` (180 s) en
lugar de abortar. Un servicio trabado (vivo pero sin avanzar) aparece `unhealthy`; el worker,
además, se reinicia solo.

### 5.2 Actualizar a una versión nueva del código

```bash
git pull
docker compose --profile web up -d --build
docker builder prune -af                    # opcional: recupera la caché
```

El `up` aplica las migraciones pendientes de PostgreSQL y ClickHouse (cada base lleva el
registro de lo aplicado), vuelve a aplicar los índices de Neo4j y repromueve el modelo de
`STGCN_PROMOVER_AL_ARRANCAR`. Los datos se conservan.

### 5.3 Cambiar el modelo servido

El servido es el que está promovido en la tabla `model_registry`. `model-init` promueve en cada
`up` el de `STGCN_PROMOVER_AL_ARRANCAR` (por defecto, el entregado), y sólo si pasa los gates.

- **Otro checkpoint:** copiar el `.pt` a `models/checkpoints/`, apuntar
  `STGCN_PROMOVER_AL_ARRANCAR` a él en el `.env` y `docker compose up -d`. Si no pasa los gates,
  queda el anterior.
- **No promover nada al arrancar:** dejar la variable definida y vacía.
- **Probar uno sin promoverlo:** `STGCN_CHECKPOINT=models/checkpoints/<archivo>.pt` y
  `docker compose up -d inference xai-nlg`. Tiene prioridad sobre el registro.

*Configuración → Modelo IA* muestra qué está promovido y qué sirve de verdad la inferencia (un
checkpoint de otro esquema de features queda rechazado, con el motivo).

### 5.4 Respaldo y restauración

Lo que hay que respaldar:

- los volúmenes `siem-cognitivo_clickhouse_data`, `siem-cognitivo_neo4j_data`,
  `siem-cognitivo_postgres_data` y, si se usa el sellador, `siem-cognitivo_evidence_worm`
  (también conviene `siem-cognitivo_drain3_state`);
- el `.env` y la carpeta `secrets/` (no están en git).

**Respaldar** (con el sistema detenido, para que la copia sea consistente):

```bash
docker compose --profile web stop
mkdir -p respaldo
for v in clickhouse_data neo4j_data postgres_data evidence_worm drain3_state; do
  docker run --rm -v "siem-cognitivo_${v}:/v:ro" -v "$PWD/respaldo:/b" ubuntu:24.04 \
    tar --numeric-owner -czpf "/b/${v}.tgz" -C /v .
done
cp .env respaldo/ && cp -r secrets respaldo/ 2>/dev/null
docker compose --profile web up -d
```

**Restaurar** en una máquina nueva (con el código ya clonado y el `.env` respaldado en su
lugar). Los volúmenes se restauran **antes** del primer arranque, así los `*-init` encuentran
las migraciones ya registradas:

```bash
docker compose --profile web up --no-start
for v in clickhouse_data neo4j_data postgres_data evidence_worm drain3_state; do
  docker run --rm -v "siem-cognitivo_${v}:/v" -v "$PWD/respaldo:/b" ubuntu:24.04 \
    tar --numeric-owner -xzpf "/b/${v}.tgz" -C /v
done
docker compose --profile web up -d
```

El `.env` restaurado tiene que ser el mismo: las contraseñas viven dentro de los volúmenes.

### 5.5 Tareas de mantenimiento a mano

Todas corren solas en `graph-maintenance`; estas variantes sirven para ver o forzar una pasada:

```bash
# qué podaría la retención ahora mismo, sin borrar nada
docker compose run --rm graph-maintenance python -m services.maintenance.retention --once --dry-run
# marcar y escalar ya los SLA vencidos
docker compose run --rm graph-maintenance python -m services.maintenance.sla --once
# una pasada de inferencia puntual, para depurar
docker compose run --rm inference python -m services.inference.runner --once
```

**Revisar la cuarentena** de vez en cuando: lo que una base rechazó cinco veces queda en
`siem.ingest_descartes` con el sobre original y su huella. Es evidencia recibida que no entró al
análisis; volver a encolarla es decisión del operador.

---

## 6. Si algo no arranca

| Síntoma | Causa | Qué hacer |
|---|---|---|
| `soc-api` termina al arrancar; el log nombra `SOC_JWT_SECRET` | Vacío, de menos de 32 bytes o un valor publicado | Generarlo (§3.2) y `docker compose up -d soc-api` |
| `ingest-gateway` termina al arrancar | `INGEST_API_KEY` vacía | Generarla (§3.2) y `docker compose up -d ingest-gateway` |
| `postgres-init` sale con `$'\r': command not found` y no arrancan `soc-api`, `inference`, `xai-nlg` ni `graph-maintenance` | Los `.sh` quedaron con CRLF (la copia no vino de un `git clone` que respete `.gitattributes`, p. ej. un zip descomprimido en Windows) | Clonar de nuevo con git, o, sin cambios locales, `git rm --cached -r -q . && git reset --hard`; después `up -d` |
| `neo4j` no llega a *healthy* o `neo4j-init` falla con error de autenticación | `NEO4J_AUTH` no coincide con `NEO4J_PASSWORD`, la contraseña empieza con `-`, o se cambió después de crear el volumen | Corregir el `.env`. Si el volumen ya tiene otra contraseña: volver a la original, o borrar **sólo** ese volumen en un despliegue sin datos |
| Una base rechaza la autenticación de los servicios después de editar el `.env` | Las contraseñas quedaron fijadas en los volúmenes al primer arranque | Volver a las contraseñas originales. Cambiarlas exige hacerlo también dentro de cada base |
| El `up` corta con *dependency failed to start* | Una base tardó más que su período de gracia (frecuente la primera vez) | Volver a correr el `up -d` |
| `model-init` sale con código distinto de 0 | El `.pt` no está, o no pasó los gates | `docker compose logs model-init`. Mientras tanto la inferencia usa el detector determinista; verificar que exista `models/checkpoints/stgcn-t37s-s11.pt` |
| La consola muestra 502 o no carga | `soc-api` todavía no está *healthy* | Esperar; `docker compose logs soc-api` |
| El agente recibe **401** | Clave de ingesta equivocada, o de un agente cuya huella no está en `INGEST_AGENT_KEYS` | Revisar la clave; recrear el gateway después de editar el `.env` |
| El agente recibe **403** | Una clave de agente intentó declarar `dataset`, `label` o `attack` | Quitar esos campos del agente |
| El agente recibe **503** | La cola llegó a su techo (`REDIS_MAXMEMORY` o `INGEST_STREAM_MAXLEN`) o Redis no responde | No entró nada del lote: el agente reintenta. Revisar que `workers` esté *healthy* |
| Login bloqueado (**429**) | 10 intentos fallidos seguidos | Esperar 30 minutos (`SOC_LOGIN_LOCKOUT_MIN`) o que un admin resetee la clave |
| No aparece ninguna alerta | No llega telemetría, un período de observación está reteniendo, o la red tiene menos activos que `INFERENCE_MIN_NODES` | Búsqueda (¿llegan eventos?), Configuración → Backbone (¿período abierto?), §4.4 |
| Llueven alertas sobre tráfico normal | Backbone vacío o incompleto | Período de observación (§4.2) |
| Un servicio `unhealthy` | Su bucle dejó de avanzar | `docker compose logs <servicio>`; `docker compose restart <servicio>`. El worker se reinicia solo |
| `snmp-collector` no arranca y `deploy/snmp/inventario.toml` es un directorio | Se levantó el perfil `snmp` antes de crear el inventario | Borrar el directorio, crear el archivo (`colector-snmp.md` §4) |
| Disco lleno | Caché de construcción o logs de los contenedores | `docker builder prune -af`; limitar los logs del daemon (`max-size`/`max-file`). Nunca `volume prune` |

---

## 7. Antes de exponerlo a producción

Lo de abajo es correcto para un laboratorio o una demostración y **deja de serlo** con datos
reales. Ninguna de estas decisiones la puede tomar el código solo.

| Qué | Por qué | Dónde |
|---|---|---|
| Cambiar `admin`/`admin` y dar de baja las cuentas de ejemplo | Son credenciales publicadas en las migraciones | §3.5 |
| `SOC_JWT_SECRET` e `INGEST_API_KEY` propios | Con uno publicado se firma un token de `admin` o se inyecta telemetría | `.env` |
| Contraseñas propias en las cuatro bases y cuentas de privilegio mínimo | Sin las de privilegio mínimo, cada servicio entra con la cuenta dueña de su base | `.env` (§3.2) |
| Una clave de ingesta por agente | Atribución de lo recibido y radio de exposición acotado | §4.1 |
| TLS delante del gateway y de la consola | La clave de ingesta, la telemetría y las sesiones viajarían en claro | proxy inverso |
| Subir el largo mínimo de contraseña | Está en 4, permisivo para la demostración | `services/soc_api/security.py` (`MIN_PASSWORD_LENGTH`) y `frontend/src/lib/password.ts` |
| MFA en las cuentas con privilegios | Obligatorio para terceros; conviene exigirlo a `admin` y `lead` | Configuración → Usuarios y roles |
| Revisar cada trimestre los accesos de cada tercero | Cuentas, alcances y MFA siguen ahí aunque venza el DPA | Configuración → Terceros → Accesos |
| Sellador de custodia con su ceremonia de claves y un volumen WORM real | Sin él, la evidencia es verificable pero no queda anclada a una firma | [`custodia.md`](custodia.md) §3 |
| Verificar la custodia periódicamente | Detecta alteraciones de eventos, decisiones o auditoría | [`custodia.md`](custodia.md) §4 |
| Congelar versiones de dependencias | Los `requirements.txt` fijan cota inferior; dos builds en días distintos difieren | `uv pip compile --generate-hashes` por servicio |
| `REDIS_APPENDFSYNC=always` | Con `everysec`, una caída del host puede perder 1–2 s de eventos ya aceptados | `.env` |
| Dimensionar `REDIS_MAXMEMORY` | Es el techo de la cola: ~1 KB por evento, 1 GB ≈ 1 M de eventos de atraso | `.env` |
| Servidor NTP interno para el host | Los sellos y la hora de recepción usan el reloj del host | sistema operativo |
| No ejecutar los scripts de `db/clickhouse/repairs/` sin dejar constancia | Mutan evidencia guardada | `db/clickhouse/repairs/` |
