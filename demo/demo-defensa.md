# Runbook — demo de defensa

Guion de ~8 minutos para mostrar el ciclo completo: **llegan logs → el sistema
detecta solo → surge el incidente → se investiga → se resuelve → el grafo
incorpora el veredicto**.

> El detalle técnico del bucle de feedback (por qué el escenario es así, qué
> pasa por dentro, criterios de aceptación) está en **`demo/demo.md`**. Este
> archivo es sólo el guion operativo.

---

## 0. La idea que hay que poder defender

El script `demo/demo_defensa.py` **sólo inyecta telemetría**. No dispara la
inferencia, no dispara el generador de explicaciones y no escribe alertas.

```
demo/demo_defensa.py ──POST /events/batch──▶ [ y acá termina su trabajo ]

                        el resto lo hace el sistema, solo:
   Redis Streams → workers (Drain3 → ClickHouse/Neo4j)
                 → inference (bucle cada 60 s: STGCN → alerta)
                 → xai-nlg  (bucle cada 15 s: GNNExplainer + Integrated Gradients → NLG)
                 → SOC API  → el incidente aparece en la bandeja
```

Si alguien del jurado pregunta *«¿el script no está creando la alerta?»*, la
respuesta es verificable en el acto: el script sólo hace `POST /events/batch`
contra el puerto 8000, y esa API **no sabe crear alertas** — sólo encola
eventos. Se puede mostrar `docker compose logs -f inference` en otra terminal y
ver la detección ocurriendo del lado del sistema.

---

## 1. Preparación (antes de la defensa)

```bash
cp .env.example .env

# Los dos secretos vienen vacíos a propósito y nada arranca sin ellos
# (ver docs/api.md § Autenticación). Una sola vez:
python -c "import secrets; print('SOC_JWT_SECRET=' + secrets.token_urlsafe(48))" >> .env
python -c "import secrets; print('INGEST_API_KEY=' + secrets.token_urlsafe(32))" >> .env

# levanta TODO: las 4 bases, los 2 FastAPI, los workers,
# la inferencia y el XAI (estos dos corren en bucle).
docker compose up -d --build

# el frontend (nginx) va en el perfil `web`; en la defensa conviene `npm run dev`
docker compose --profile web up -d --build frontend
```

La **primera** construcción baja torch CPU (~2 GB). Hacela el día anterior.

Dependencias del script en el host:

```bash
# Una máquina de desarrollo suele tener varios Python instalados, y el guion
# corre con el que resuelva `python` en ESA terminal. Un entorno del repo evita
# la clase de error más tonta posible delante del jurado:
python -m venv .venv
.venv\Scripts\Activate.ps1          # PowerShell  (source .venv/bin/activate en Linux)

pip install -e .
pip install -r demo/requirements.txt
pip install -r services/common/requirements.txt
```

El guion **no necesita FastAPI ni uvicorn**: manda telemetría por HTTP, no la
sirve. Si igual falta un paquete, aborta con código 2 diciendo cuál falta, **con
qué intérprete se está corriendo** y el `pip install` exacto para ése.

**No hace falta exportar ninguna variable.** El script detecta que los
hostnames de Docker (`neo4j`, `postgres`, `clickhouse`) no responden desde el
host y redirige a `localhost`, donde compose publica los puertos. Lo imprime en
el preflight. Para desactivarlo o apuntar a otro lado: `SIEM_DEMO_DB_HOST`.

### Migraciones

Las aplica solo el servicio **`postgres-init`** en cada `docker compose up`,
llevando registro en la tabla `schema_migrations`: una migración ya aplicada no
se vuelve a ejecutar. Antes se montaban en `/docker-entrypoint-initdb.d`, que
**sólo corre al inicializar el volumen** — por eso una migración nueva sobre una
base existente no se aplicaba nunca, y el síntoma era mudo (`GET /settings`
devolvía 500 y `graph-maintenance` fallaba en bucle).

```bash
docker compose up -d postgres-init          # aplica lo que falte; es idempotente
docker compose logs --tail 20 postgres-init
```

### El checkpoint del modelo

**No hay que hacer nada: `docker compose up -d` lo promueve solo.** El
`stgcn-t37s-s11.pt` está versionado, pero la promoción es una fila de
`model_registry`, y hasta oct-2026 una base nueva arrancaba sin modelo. Ahora el
servicio de una sola corrida `model-init` registra y promueve en cada `up` el
checkpoint de `STGCN_PROMOVER_AL_ARRANCAR` (por defecto ése), aunque haya otro
promovido. No bloquea: si falla, la inferencia sigue en cold-start y
`docker compose ps -a` muestra su código de salida.

```bash
docker compose ps -a model-init        # Exited (0) = promovido
docker compose logs model-init         # los gates y «PROMOVIDO (servido por la inferencia)»
```

Corre los **nueve gates bloqueantes** de `default` antes de promover (signo ×4,
red chica, visibilidad parcial, ranking por pilar ×3; `entrenamiento/training.md` §2); se
evalúan sobre ventanas sintéticas, así que no hacen falta los datasets. Si
alguno falla, no promueve. `stgcn-t37s-s11` es el checkpoint de T-37
(`entrenamiento/training.md` §5.septies.3). La inferencia relee el registro en cada
pasada, así que no hace falta reiniciarla.

A mano (otro checkpoint, o con `STGCN_PROMOVER_AL_ARRANCAR` vacía), lo mismo que
corre `model-init`; dura hasta el próximo `up`:

```bash
docker compose run --rm --no-deps inference python -m models.registry \
    --register models/checkpoints/stgcn-t37s-s11.pt --promote
```

Un checkpoint con otras columnas de entrada se registra igual, pero **la inferencia lo
rechaza por esquema** (ADR-12) y sirve el baseline de cold-start. Confirmalo en
**Configuración** (`engine.served`) o en la línea «motor:» que imprime
`demo/demo_defensa.py`.

### Verificación

```bash
curl -s localhost:8000/health    # {"status":"ok","service":"ingest-gateway",...}
curl -s localhost:8001/health    # {"status":"ok","postgres":"up","neo4j":"up"}
docker compose ps                # inference y xai-nlg deben estar "Up (healthy)"
```

---

## 2. Credenciales

Las siembran `0004_auth.sql` y `0006_user_admin.sql`. Son **de desarrollo**.

| Usuario   | Contraseña      | Rol     | Aterriza en |
|-----------|-----------------|---------|-------------|
| `admin`   | `admin`         | admin   | Dashboard   |
| `jefe`    | `Metriage.2026` | lead    | Dashboard   |
| `mtorres` | `Metriage.2026` | analyst | Incidentes  |
| `adiaz`   | `Metriage.2026` | analyst | Incidentes  |
| `viewer`  | `Metriage.2026` | viewer  | Incidentes  |

Contraseñas con hash PBKDF2-HMAC-SHA256 (600 000 iteraciones); el token es un
JWT HS256 firmado localmente. Sin proveedor de identidad externo.

**No hay atajo de sesión.** El fallback `X-User` viene apagado
(`SOC_ALLOW_HEADER_AUTH=false`), así que abrir el frontend lleva siempre a la
pantalla de login: no hay usuario asumido ni selector de identidad.

---

## 3. Ensayar la demo tantas veces como haga falta

Antes de pararse delante del jurado conviene correr la vuelta completa varias
veces. Para eso está la escena **`ciclo`**:

```bash
python -m demo.demo_defensa --escena ciclo
```

Corre de un tirón las cinco escenas —`p1`, `p2`, `p3`, `p4-web` y `p4-db`, cada una
con su falso positivo, su amenaza, los dos veredictos y el replay—, la escena
`supresion` y el reset final (~37 min: una escena por ventana de inferencia,
que es lo medido), **firma los veredictos** y termina con la tabla de criterios:

```
  ✓ p1-fp       el SIEM alerta solo sobre u.soporte
  ✓ p1-fp       la evidencia son autenticaciones [:AUTENTICO_EN]
  ✓ p1-fp       entra a la bandeja abierta (no hay un veredicto previo)
  ✓ p1-fp       el XAI+NLG escribe la justificación solo
  ✓ p1-tp       el SIEM alerta solo sobre u.corp016
  ✓ p1-tp       la evidencia son autenticaciones [:AUTENTICO_EN]
  ✓ p1-tp       sale sin escalada (nadie la confirmó todavía)
  ✓ p1-tp       el XAI+NLG escribe la justificación solo
  ✓ p1          ningún objeto (binario, endpoint, tabla) genera una alerta propia
  ✓ p1          ninguna alerta colateral (un destino que alerte solo)
  ✓ p1-fp       el veredicto gradúa las relaciones al backbone [:MANTIENE_AUTORIZADO]
  ✓ p1-tp       el veredicto marca las relaciones [:CONFIRMADO_MALICIOSO]
  ✓ p1-replay   u.corp016 vuelve a la bandeja
  ✓ p1-replay   y vuelve con la escalada aplicada por el veredicto previo
  ✓ p1-replay   u.soporte ya no molesta al analista
  ✓ p1-replay   ninguna alerta colateral (un destino que alerte solo)
  …
  ✓ supresion   SRV-REPORTES-01 ya tiene un veredicto de falso positivo
  ✓ supresion   el SIEM vuelve a marcar SRV-REPORTES-01 sin ninguna relación nueva
  ✓ supresion   la regla determinista la cierra: no entra a la bandeja abierta
  ✓ supresion   la explicación nombra la regla que la cerró
  ✓ supresion   ninguna alerta colateral (un destino que alerte solo)
  …
  ✓ reset       el reset final deja el namespace en estado virgen
--------------------------------------------------------------------------
DEMO OK — 86 de 86 criterios cumplidos
```

Son **86 criterios**: 16 por escena (falso positivo y amenaza, 4 cada uno: alerta
sobre su sujeto, evidencia de **su** clase de arista, entra sin veredicto previo o
sale sin escalada, y la explicación; objetos sin alerta propia; ninguna alerta
colateral; los dos veredictos; y el replay: la amenaza vuelve, vuelve escalada, el
FP ya no molesta y sin colaterales), 5 de la supresión y 1 del reset final.

Sale `0` si pasa y `1` si falla, así que sirve igual desde un `for` o desde CI.
**Se puede correr en bucle**: cada corrida arranca reseteando el escenario.

La demo remota corre **exactamente lo mismo** contra un despliegue (mismas escenas,
mismos criterios, mismo motor: `demo/remota/demo_remota.py --escena ciclo`); la
diferencia es que siembra y resetea por el sandbox de la SOC API en vez de abrir las
bases.

> **`ciclo` es la única escena que firma veredictos por defecto**, y es deliberado
> que sea una escena aparte. Lo hace por `POST /alerts/{id}/feedback`, exactamente
> el endpoint que llama el frontend cuando el analista aprieta el botón: ahorra el
> clic, no el camino. En las escenas de la defensa (`--veredictos manual`, el
> default) el guion **espera a que el analista resuelva en la UI**, que es lo que
> hace verificable la afirmación «el script no crea las alertas ni las resuelve».

### Qué borra el reset (y qué no)

`--escena preparar` (y el arranque de `ciclo`) deja el escenario en estado virgen.
Toca **sólo** el namespace `demo` (y las IPs `10.20.*` de la versión anterior a
oct-2026):

| Base | Qué borra | Por qué importa para repetir |
|---|---|---|
| Neo4j | los nodos `*:demo:*` con **todas** sus aristas: `VALIDADO`, actividad, `MANTIENE_AUTORIZADO`, `CONFIRMADO_MALICIOSO` | sin esto la corrida siguiente ve las relaciones del caso ya en el backbone y **no puede alertar** |
| PostgreSQL | `alerts` (cascada a `alert_resolutions` y `explanations`) | mientras sobreviva una resolución humana, la corrida siguiente nace **escalada o suprimida** sin que nadie haya firmado nada |
| PostgreSQL | `asset_metadata` y `edge_metadata` | la ficha del activo sobrevive a la poda de Neo4j **por diseño** (ADR-8): el nodo aparecía ya conservado, con la razón de la corrida anterior |
| ClickHouse | los eventos del escenario (mutación asíncrona, best-effort) | no bloquea: los eventos viejos salen igual de la ventana por tiempo |

**`audit_log` no se borra nunca.** Es la traza inmutable; vaciarla para dejar el
Dashboard lindo es justo lo que una auditoría prohíbe. Si el reset de PostgreSQL
falla, el guion corta con **código 2** y lo dice.

---

## 4. El guion

Cada escena imprime, antes de inyectar, la **ficha del presentador** de sus dos casos
—**[Negocio]** qué está pasando en la empresa, **[Telemetría]** cuánto se inyecta y
de qué clase de arista, **[Observá]** qué mirar en la bandeja, el grafo y el XAI,
**[Veredicto]** qué hace el cierre y qué se verá en el replay—, y después narra cada
alerta apenas aparece en la bandeja. Los casos no comparten activos: cada desenlace
se lee solo.

### Acto 0 — el «normal» (1 min)

```bash
python -m demo.demo_defensa --escena preparar
```

Siembra la empresa (79 activos con rol, criticidad y dueño; 100 relaciones ya
autorizadas) y emite el tráfico normal de los cuatro pilares.

**En pantalla:** abrí el frontend — sale el **login**, sin ninguna sesión
asumida. Entrá como `mtorres` → aterriza en **Incidentes**, y el nav **no tiene
Dashboard**. Cerrá sesión, entrá como `jefe` → aterriza en **Dashboard**, con
Reportes disponible. Ése es el ruteo por RBAC del wireframe.

> Punto a marcar: el nav se arma con los **permisos efectivos**
> (`GET /auth/me`), no con el nombre del rol. Y el token lleva **sólo la
> identidad**: los permisos se releen de PostgreSQL en cada request, así que
> revocar un rol tiene efecto sin esperar a que expire la sesión.

### Acto 1 — red: el backup nuevo y el movimiento lateral (3 min)

```bash
python -m demo.demo_defensa --escena p3
```

Dos ventanas (juntos, el barrido hundía al backup):

1. **`SRV-BACKUP-02`** estrena la política de backup: 9 conexiones SMB que nunca
   existieron. Alerta «Movimiento lateral — SRV-BACKUP-02 → …», T1021.002.
2. **`WS-CONTA-014`**, el puesto de la contadora, barre 8 equipos por SMB y abre RDP
   contra tesorería y el ERP. Alerta con **T1021.002, T1021.001 y T1046** (los
   puertos viajan en la evidencia).

**En pantalla:** la bandeja se llena sola (poll cada 10 s). Click en el ID →
**Grafo**: backbone en gris, las relaciones no validadas en rosa punteado; subí el
**K-hop** de 2 a 3. **IA Análisis**: gauge, barras de GNNExplainer (magnitud) e
Integrated Gradients (con signo), y la justificación en español —«abrió 10
conexiones de red nunca antes validadas (TCP · puertos 445, 3389) hacia: …»— que
nombra **sólo** pares nuevos y cita rol, criticidad y dueño.

Resolvé el backup como **Falso positivo** («política de backup nueva, validada con
Infraestructura») y `WS-CONTA-014` como **Amenaza confirmada**. El guion espera los
dos veredictos y muestra cuántas relaciones se graduaron y cuántas se confirmaron.

> Opcional: marcá los dos incidentes → **«Investigar en grafo →»** abre la cola
> `‹ 1 / 2 ›`, y **IA Análisis** aterriza en el mismo índice.

### Acto 2 — qué cambió en el grafo (2 min)

```bash
python -m demo.demo_defensa --escena replay --pilar p3
```

**Exactamente el mismo tráfico.** Dos desenlaces opuestos:

- el backup **no vuelve a la bandeja**: sus 9 pares ya son backbone, `novel_edges`
  cae a 0 y el modelo —con los mismos pesos— puntúa bajo el umbral;
- `WS-CONTA-014` **vuelve**, un escalón más arriba, con el badge
  `▲ criticidad escalada por veredicto previo` y el motivo.

### Acto 3 — los otros pilares (2–3 min por escena)

La misma pregunta del ADR-2 —«este par nunca se había visto»— sobre otras clases de
arista (ADR-11), con un solo grafo y un solo modelo. Elegí según el tiempo:

| Escena | Falso positivo | Amenaza | Título y MITRE |
|---|---|---|---|
| `p1` | `u.soporte`, ronda de Mesa de Ayuda en 6 puestos | `u.corp016`: fallos y después éxito en 6 servidores de negocio | «Autenticación inusual», T1078. La alerta cae sobre la **cuenta**, no sobre una IP |
| `p2` | `WS-ADMIN-01` ejecuta el agente de inventario nuevo | `WS-CORP-017` ejecuta mimikatz, psexec, procdump, rclone… | «Ejecución inusual», T1204 |
| `p4-web` | `SRV-REPORTES-01` estrena la API v2 | `WS-CORP-012` pide `/admin/export`, `/rrhh/export`, `/api/v1/dump`… | «Petición inusual» (`[:PIDIO]`), T1213 |
| `p4-db` | `SRV-ETL-01` consulta 6 tablas contables (cierre) | la cuenta de servicio `svc_bi` consulta salarios, legajos, pagos, tarjetas… | «Consulta inusual» (`[:CONSULTO]`), T1213.006 (bases de datos) |

Las URLs, los binarios y las tablas **no** generan alertas propias: son evidencia
del sujeto que los tocó (`graph.SUBJECT_TYPES`). Cada escena tiene su replay
(`--escena replay --pilar p1`, …).

### Acto 4 — la regla determinista de supresión (2 min)

```bash
python -m demo.demo_defensa --escena supresion       # después de resolver el FP de p4-web
```

Cierre de mes: `SRV-REPORTES-01`, que el analista ya validó, usa a la vez todo lo
que tiene autorizado —la API v1, los 6 endpoints v2, la tabla de pedidos y la base—
con 5× el volumen. **Ninguna relación es nueva**, pero el modelo lo marca igual
(~0,98), y `apply_feedback_policy` lo **cierra** por la regla
`feedback_fp_sin_novedad`. No entra a la bandeja abierta; con *«Incluir
suprimidas»* aparece con el motivo y el incidente del falso positivo que la originó.
Las pasadas siguientes de la inferencia, mientras el tráfico siga en la ventana,
se suman a esa misma suprimida (`occurrences`): no aparece una por minuto.

> Punto a marcar: en los replays el falso positivo no vuelve porque su score cae
> solo; la regla es la **red de seguridad** para cuando el modelo igual puntúa alto.
> Y no es un botón de silenciar: si el activo estableciera una relación nueva, la
> regla dejaría de aplicar.

### Acto 5 (opcional) — alta de un analista (1 min)

Sin script: todo en la UI. Entrá como `admin` / `admin` →
**Sistema ▾ → Configuración → Usuarios y roles** (menú de la barra superior).

1. **+ Crear usuario**: usuario `jperez`, nombre visible, equipo, rol
   `analyst` y una **contraseña temporal**. Al crearlo, la fila aparece con el
   badge `clave temporal`.
2. **Cerrá sesión** y entrá como `jperez` con esa clave. No llega a la bandeja:
   cae en **«Primer ingreso»**, que le pide una contraseña propia.
   - Si alguien pregunta si el bloqueo es de verdad, se muestra en el acto:
     `curl -s localhost:8001/alerts -H "Authorization: Bearer $TOKEN"` con el
     token de `jperez` devuelve **403**. La pantalla es un reflejo del backend,
     no el control.
3. Elegí la nueva → entra directo a **Incidentes** (rol `analyst`, sin Dashboard).
4. De vuelta como `admin`: **Cambiar contraseña** en la fila de cualquier
   usuario resetea la clave sin conocer la anterior. La propia **no** se puede
   cambiar por ahí: va por «Mi contraseña», que exige escribir la actual.

> Punto a marcar: `admin` no puede rotar su propia clave por el camino de
> reseteo. Una sesión robada no alcanza para quedarse con la cuenta.

---

## 5. Honestidad técnica (tenerlo listo para la pregunta)

Va a salir, y conviene decirlo antes de que lo pregunten:

- **La supresión y la escalada son reglas deterministas basadas en topología**
  sobre el score (`scoring.apply_feedback_policy`), no comportamiento aprendido.
- **Nada aprende del feedback.** Lo que cambia es el grafo: al graduar las aristas al
  backbone, `novel_edges` y `validated_frac` (features 5 y 6) reflejan en la ventana
  siguiente menos novedad estructural, y el modelo —con los mismos pesos— puntúa más
  bajo: el score **baja solo**. En la corrida documentada en `demo/demo.md` §6,
  `10.20.0.30` cayó de 1.000 a 0.62 **sin que la regla interviniera**.
- **El feedback no reentrena el modelo, por diseño**: `dataset.py` etiqueta desde
  `siem.events.label` (ground truth del dataset), y `alert_resolutions` sólo alimenta
  las reglas, el Dashboard y la auditoría. No hay fine-tuning a partir de los
  veredictos.
- **El modelo produce falsos positivos sobre la línea de base.** Medido: tras
  `preparar`, en ~1 de cada 4 ventanas aparece una alerta `medium` (score ≈0.89)
  sobre `10.20.0.40` (SRV-WSUS-01) **sin ninguna conexión novedosa**. El acto 0
  dice «no se espera ninguna alerta» y a veces igual sale una.

  No es aleatorio: la ventana desliza sobre una inyección que ya terminó, así que
  cada ventana sucesiva ve una muestra más chica y más despareja del mismo
  tráfico, y el hub de parches queda como el outlier de volumen. Con val F1 0.280
  eso es exactamente lo esperable, y **es el problema que el proyecto ataca**:
  se puede resolver en la UI como falso positivo y usarlo como demostración
  extra del bucle. Lo que no hay que hacer es fingir que no pasa.

  Para que no aparezca, inyectá el incidente **junto con** el tráfico normal
  (`--con-base`, que es lo que hace `ciclo` siempre): la ventana se mantiene del
  tamaño con el que se entrenó el modelo en vez de quedar sólo con la cola.
- **El explicador corre sobre el subgrafo de 2 saltos del activo, no sobre la
  ventana entera.** No es una aproximación: el STGCN tiene dos capas de grafo,
  así que ningún nodo a más de 2 saltos influye en el logit, y la normalización
  usa los grados del grafo completo para que el logit del subgrafo sea
  **exactamente** el del grafo entero (Ying et al. 2019 definen GNNExplainer
  sobre ese *computation graph*; `tests/test_xai_khop.py` lo fija). Lo que sí es
  un recorte es el tope `XAI_MAX_SUBGRAPH_NODES` para hubs, y la explicación lo
  declara (`truncated`).
- **El pilar de identidad es el más difícil, y conviene decirlo antes de que lo
  pregunten.**
  - **El checkpoint servido es `stgcn-t37s-s11`** (T-37): 29 features en bloques
    por pilar con máscara de disponibilidad (ADR-12), entrenado sobre LANL (auth,
    proc y flows en la misma ventana, ADR-23), CSIC y los NF-\*. La época se
    eligió por ROC-AUC sobre sujetos de val (`entrenamiento/training.md` §5.septies.3).
  - **En la demo cumple:** sobre la escena de pilares pone a `u.soporte` en
    **0,961**, al atacante de host en 0,994 y al de app en 0,999. Con
    `stgcn-t23b-s9`, dos checkpoints atrás, la cuenta pasaba el umbral por poco
    (0,717–0,830 según la corrida).
  - **La causa de entonces está decidida y medida.** Las máscaras constantes por
    ventana identificaban el corpus; el ADR-23 arma las tres fuentes de LANL en la
    misma ventana, y la ablación de máscaras sobre el checkpoint servido **no
    dispara**.
  - **En el tramo de prueba nuevo (test-2) le gana al baseline en identidad, pero
    por poco:** ROC-AUC 0,717 en LANL contra 0,653, con intervalos que se solapan
    (83 positivos; `entrenamiento/training.md` §8.5). Es el pilar con menos positivos y la
    prevalencia más baja (0,003 %).
- **¿Le gana al baseline de cold-start?** Depende de cómo se mida, y conviene
  tener las dos respuestas.
  - **Por pilar, en el tramo de prueba nuevo, sí.** Red: 0,718 contra 0,564, con
    intervalos separados. Identidad: 0,717 contra 0,653.
  - **En la ROC-AUC global de ese tramo, no:** 0,782 contra 0,816. El global mezcla
    atacantes de NF-\* con usuarios de LANL en un solo orden, y esas dos redes nunca
    coexisten (`entrenamiento/training.md` §8.5).
  - **En operación tira bastantes menos alertas.** Al umbral 0,80 son 186 por día
    cada 1000 activos, contra 5.427 del baseline (ADR-17). Sigue siendo mucho: el
    umbral fijo no alcanza y hace falta calibración.
  - **El aporte que no depende de esa discusión** es la explicación (GNNExplainer
    + Integrated Gradients) y la combinación de pilares.

  Lo que se midió antes, con el checkpoint de red anterior (`stgcn-v3-tri-sw`,
  sep-2026, 7 features, simulación offline de la ventana de la demo, 5
  semillas), explica por qué hizo falta el ADR-12 y sigue condicionando cómo se
  ordena la demo:

  - **La cuenta puntuaba 0,98–0,99** en una ventana con los tres pilares y su
    tráfico normal, y **0,32–0,34** si en la misma ventana seguía la cola del
    `replay` de red (WS-CONTA-014 y SRV-BACKUP-02 son los outliers de volumen y
    el z-score entre nodos la hundía). Es lo que pasó en las dos primeras
    corridas de `ciclo`: alertó recién cuando ese tráfico salió de la ventana.
    Por eso `ciclo` espera a que salga antes de inyectar los pilares; en la
    defensa los actos van con minutos de distancia. El motivo de fondo: **un
    usuario no recibe flujos ni bytes**, tres de las siete features valían 0
    porque *no existen* para ese tipo de nodo, y el modelo de red (gradiente
    `in_bytes_log` +2,4) las leía como «no pasó» en vez de «no lo veo». Darle a
    los eventos de autenticación bytes tipo Kerberos **no** lo arreglaba
    (0,54–0,66 con la cola de red). Es lo que el ADR-12 resuelve con bloques de
    features por pilar y máscara de disponibilidad (T-12).
  - **Un receptor puro no alerta, por diseño.** La variante espejo —8 cuentas
    entrando al file server, que nunca las había recibido— puntuaba **0,00** en
    todas las semillas: el modelo etiqueta al origen y no a las víctimas
    (ADR-2, `inject_lateral_movement` marca sólo al origen), y un host que sólo
    recibe tiene `out_flows` 0 y `distinct_peers` 0, que es la feature de más
    peso en ese nodo. Para el pilar de identidad eso es lo correcto: el activo
    comprometido es la credencial.
    **Corrección (oct-2026): con el checkpoint servido (`stgcn-t37s-s11`) un
    destino sí puede alertar.** Medido en la demo: los servidores que recibieron
    los logons de `u.corp016` dieron 0,80–0,95 (SRV-DB-01, SRV-REPORTES-01,
    WS-ADMIN-01), y la alerta de WS-ADMIN-01 absorbió después la de su propio caso
    con la explicación del logon. Por eso el escenario prohíbe que un destino sea
    el sujeto de otro caso (decisión D5, `test_ningun_destino_es_sujeto_de_otro_caso`)
    y cada escena verifica que no haya **alertas colaterales**.
  - **La cola de una inyección produce una ráfaga de falsos positivos sobre las
    víctimas.** Es el mismo fenómeno del `10.20.0.40` de arriba, amplificado:
    cuatro y cinco minutos después de `replay`, con nada más en la ventana, el
    grafo todavía tiene todas las aristas del barrido (`last_seen` = hora de
    escritura) pero ClickHouse sólo el último 25 % de los eventos, y el modelo
    alertó a **9 víctimas** de WS-CONTA-014 (una arista novedosa cada una, un
    hilo de volumen; salieron escaladas porque su par estaba confirmado
    malicioso —desde M-02 la política escala **sólo** al sujeto confirmado, no a
    sus pares—). Después la
    **deduplicación** absorbió las detecciones reales de los pilares sobre
    `WS-CORP-017` y `WS-CORP-012` en esas alertas vivas (`occurrences=6`, con
    el título reescrito a «Ejecución inusual»): el sistema detectó y no
    duplicó. Por eso `ciclo` cuenta como detección **también la reobservación
    de una alerta viva** (`occurrences` creció desde la marca), no sólo un id
    nuevo. En la defensa no aparece: los actos van con minutos de distancia y
    el analista resuelve entre uno y otro.
- **La regla de supresión casi nunca llega a actuar, y conviene saber por qué.**
  En los replays el falso positivo no vuelve porque su score **cae solo** (graduar
  los pares baja `novel_edges` a 0): la regla no interviene. Medido en oct-2026 con
  el checkpoint servido, el **volumen** sobre los mismos pares tampoco alcanza para
  volver a cruzar el umbral (backup ×4, ×10 y con 15 puertos por par: nada); lo
  que sí lo hace es usar **muchos pares validados a la vez** (`distinct_peers`). La
  escena `supresion` muestra justo eso, y es también la contracara honesta de la
  regla: cierra volumen anómalo sobre relaciones ya validadas. Por eso sólo se
  aplica con un veredicto humano previo, queda en `audit_log`, y deja de aplicar
  apenas aparece una relación nueva.
- **Los objetos no tienen bandeja.** Sin la regla `graph.SUBJECT_TYPES`, los 8
  endpoints nuevos que pidió `WS-CORP-012` salían como **8 alertas `critical`**
  aparte de la del puesto (medido: scores 0,96–0,98; cada URL «recibe flujos,
  novedad 1, nada validado», el patrón de receptor de NF). Una alerta se emite
  sobre un sujeto —algo que un analista puede aislar, confirmar o conservar—;
  el binario o la URL son evidencia de la anomalía de quien los tocó. Es una
  regla determinista sobre la selección, no comportamiento aprendido, y
  `ciclo` la verifica («ningún objeto genera una alerta propia»).

---

## 6. Si algo sale mal

| Síntoma | Causa probable | Qué hacer |
|---|---|---|
| **`docker compose up -d` deja `soc-api` (y `inference`, `xai-nlg`, `graph-maintenance`) sin arrancar**, y `docker compose logs postgres-init` dice `$'\r': command not found` / `set: pipefail: invalid option name` | `apply_migrations.sh` quedó con **CRLF** en el clon (Windows con `core.autocrlf=true`). Bash ejecuta `set -euo pipefail\r`, sale con código 2, y todo lo que depende de él por `service_completed_successfully` no arranca | `sed -i 's/\r$//' db/postgres/apply_migrations.sh` y `docker compose up -d`. Ya no debería pasar: el `.gitattributes` fija `*.sh text eol=lf` y hay un test que lo verifica |
| `ModuleNotFoundError` al correr el guion | la terminal está usando otro Python del que se instalaron las dependencias | el propio error dice cuál es y el `pip install` exacto; o activá `.venv` (§1) |
| **«X: 0 de N pares son novedosos»** (sale en 1 s, código 3) | el grafo **ya tiene graduadas** las relaciones de ese caso: al resolverlo como falso positivo, se graduaron al backbone y dejaron de ser novedad | `python -m demo.demo_defensa --escena preparar` |
| **«✕ ninguna alerta colateral»** | un activo que sólo **recibió** una relación nueva alertó solo (ver §5) | no es un error del guion: anotá el activo y el score; el escenario está armado para que no pase (D5) |
| «gateway NO RESPONDE» | el stack no está arriba | `docker compose up -d` |
| «componentes sin responder: neo4j» | esa base está caída | `docker compose up -d neo4j` |
| `GET /settings` en HTTP 500 | al volumen le faltan migraciones | `docker compose up -d postgres-init` |
| «ingesta SIN INGEST_API_KEY» | falta la clave compartida en el `.env` | generarla (§1) y `docker compose up -d ingest-gateway` |
| `soc-api` no queda `Up` y el log dice `SOC_JWT_SECRET` | el secreto falta o es el publicado | generarlo (§1) y `docker compose up -d soc-api` |
| la inyección devuelve 401 | el `.env` del host y el del contenedor no coinciden | `docker compose up -d ingest-gateway` para recargarlo |
| No aparece ninguna alerta | el script **diagnostica solo** al agotar la espera | leé lo que imprime: dice si llegó la telemetría, si hay novedad estructural y qué ventana vio la inferencia |
| La alerta tarda >2 min | intervalo de inferencia alto | `docker compose logs --tail 40 inference`; revisar `INFERENCE_INTERVAL_SEC` |
| La explicación nunca llega | `xai-nlg` caído | `docker compose logs --tail 40 xai-nlg` |
| «sin checkpoint promovido» | `model-init` falló o `STGCN_PROMOVER_AL_ARRANCAR` está vacía | `docker compose logs model-init` y registrarlo (§1). **No** es la causa de que no alerte |
| El login rechaza `admin`/`admin` | falta la migración 0006 | `docker compose up -d postgres-init` |
| El frontend muestra 401 y vuelve al login | el token venció | volver a entrar |
| Un usuario recién creado ve 403 en todo | es lo esperado: arrastra la clave temporal | que la cambie en «Primer ingreso» |
| `+ Crear usuario` está deshabilitado | la sesión no es de un admin | entrar como `admin` |
| **«el reset dejó estado sin borrar»** (código 2) | PostgreSQL no respondió al limpiar | `docker compose ps postgres`. **No sigas**: la corrida arrancaría con los veredictos de la anterior |
| Repetís un acto y el script espera hasta el timeout | la alerta anterior del mismo activo seguía abierta y **absorbió** la reobservación (deduplicación, migración 0005) | el diagnóstico lo dice y muestra `occurrences`. Resolvela en la UI o corré `preparar` |
| Alertas `critical` en activos que no participan del acto | ventanas de cola con 2-3 nodos, fuera del dominio del modelo | ya no pasa: `INFERENCE_MIN_NODES` (§7) las descarta salvo que traigan novedad estructural |
| Una alerta sobre un activo sin novedad tras `preparar` | falso positivo del modelo sobre un hub de la línea de base | esperado, ver §5: resolvelo en la UI como FP (es una demostración más del bucle) |

**Reinicio limpio del escenario** (borra sólo el namespace `demo`):

```bash
python -m demo.demo_defensa --escena preparar
```

**Repetir la vuelta entera hasta que falle** (útil para cazar intermitencias):

```bash
for i in 1 2 3; do python -m demo.demo_defensa --escena ciclo || break; done
```

---

## 7. Referencia del script

```
python -m demo.demo_defensa --escena {preflight,preparar,p1,p2,p3,p4-web,p4-db,supresion,replay,ciclo}

  --pilar        todos                    para `replay`: qué escena reemitir
  --veredictos   manual | auto            manual (default en las escenas): resuelve el
                                          analista en el frontend; auto (default en ciclo)
  --gateway      http://localhost:8000    gateway de ingesta
  --soc-api      http://localhost:8001    API del SOC (para narrar lo que pasa)
  --frontend     http://localhost:5173    se imprime al empezar
  --user/--password  admin / admin        login JWT
  --minutes      4.0                      reparto temporal (< la ventana de inferencia)
  --intensity    1.0                      multiplicador de volumen
  --rate / --batch  2000 / 200            eventos por segundo / por POST /events/batch
  --seed         27                       semilla (el escenario es determinista)
  --timeout      0                        segundos de espera (0 = 3× el intervalo + 60)
  --pausa        auto                     entre escenas: ventana + 15 s, o segundos
  --espera-manual 900                     segundos que se espera al analista
  --forzar                                inyectar aunque el caso ya no sea novedad
  --sin-reset-final                       en `ciclo`: dejar el escenario armado
  --reporte-json RUTA                     el informe de la corrida, con cada alerta,
                                          su explicación y sus técnicas MITRE
```

La demo remota (`python demo/remota/demo_remota.py --help`) tiene las mismas escenas
y los mismos criterios; sus parámetros de conexión van por `METRIAGE_*`.

Códigos de salida: `0` ok · `1` algún criterio sin cumplir (con diagnóstico) · `2`
el sistema no está en condiciones · `3` precondición no cumplida · `4` `preparar`
corrió pero el escenario **no** quedó virgen.

**Antes de inyectar** una escena, el guion compara los pares de sus dos casos contra
el backbone que lee la propia inferencia (`fetch_backbone`). Si un caso ya no tiene
ningún par novedoso —lo graduó un veredicto anterior—, **no puede** alertar y corta
ahí en vez de gastar cuatro minutos de espera delante del jurado.

**Si una alerta no llega**, el guion diagnostica por qué, parando en la primera
causa: la telemetría no llegó a ClickHouse, llegó pero no hay aristas de actividad,
o los pares ya no son novedad. Y «el sistema alerta» cuenta de dos formas: una
alerta **nueva** o la **reobservación** de una alerta viva del activo
(`occurrences` creció desde la marca de agua): la deduplicación actualiza la alerta
abierta en vez de duplicarla.

**Con LANL en el grafo.** El ensayo corre **sin borrar** el backbone de LANL (~880k
pares): `fetch_backbone` se acota a los nodos de la ventana.

### Ventanas demasiado chicas para puntuar por volumen

`INFERENCE_MIN_NODES` (default **10**) es el tamaño de ventana por debajo del
cual una anomalía de **volumen** no alcanza para alertar. La **novedad
estructural sigue alertando** siempre.

Existe porque el score de volumen es un z-score **entre nodos**: con dos nodos
vale ±0.707 por construcción, diga lo que diga el tráfico. Y el STGCN nunca vio
ventanas así — `entrenamiento/train.py` submuestrea subgrafos de 10…N nodos. Medido: la
cola de una inyección ya casi vacía (`nodos=2 aristas=1 novedosas=0`) producía
dos alertas **critical** con `target_edges = []`.

Lo que **no** se descarta es la novedad estructural, y es deliberado: un
movimiento lateral a las 3 de la mañana, con media red apagada, cae justo en una
ventana chica y tiene que seguir alertando.

> **En producción:** si la red vigilada tiene menos de 10 activos, hay que bajarlo
> o no habrá nunca detección por volumen.
