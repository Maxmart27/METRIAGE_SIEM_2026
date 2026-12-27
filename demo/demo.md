# Demo en vivo del bucle de feedback

> Guion que recorre el ciclo completo en los **cuatro pilares** y las **cinco clases
> de arista**: **trigger del incidente → revisión en el grafo → explicación de IA →
> cierre por el analista → efecto del cierre sobre las alertas siguientes**.
>
> Lo que hay que dejar demostrado: el mismo tráfico, reemitido después del cierre,
> produce **dos desenlaces opuestos** según cómo lo haya cerrado el analista; y la
> regla determinista de supresión, actuando sobre un activo ya validado.

---

## 1. Por qué hace falta un escenario propio

Los datasets NF-\* sirven para **entrenar** (ver [`entrenamiento/training.md`](../entrenamiento/training.md)), pero no
para **demostrar** la consecuencia del feedback sobre el grafo:

- en ese dataset los pares atacante↔víctima **también tienen tráfico benigno**, así
  que la novedad estructural nunca dispara y el efecto del feedback queda invisible;
- las IPs son públicas anonimizadas (`59.166.0.5`): ilegibles en una defensa.

El escenario inyecta una empresa determinista **por el mismo camino que la
telemetría real** (POST al gateway → Redis Streams → workers → ClickHouse/Neo4j).
No es un atajo: no escribe alertas a mano ni saltea capas.

**Hay un solo escenario.** Vive en
[`demo/remota/demo_remota.py`](remota/demo_remota.py) —la demo para un despliegue,
que sólo ve las dos superficies HTTP— y la demo local
([`demo_defensa.py`](demo_defensa.py), [`demo_scenario.py`](demo_scenario.py)) lo
importa: mismos activos, mismos casos, mismo motor de escenas y de criterios. Lo
único que cambia es el camino de la siembra y el reset (la local abre las bases
desde el host; la remota usa el sandbox `POST /admin/demo/seed|reset`).

### La topología

Todo activo es una clave del ADR-10 del namespace `demo` (`host:demo:WS-CONTA-014`,
`usuario:demo:u.soporte`, `cuenta:demo:svc_bi`, `objeto_db:demo:rrhh.salarios`):
el reset borra `*:demo:*` y nada más. 79 activos con su **ficha** (`role`,
`criticality`, `owner`), que se siembra en el nodo y en `asset_metadata`; 100
relaciones ya autorizadas (`[:VALIDADO]`).

| Activo | Rol | Criticidad | Dueño |
|---|---|---|---|
| SRV-DC-01, SRV-FILE-01, SRV-DB-01 | DC, file server, base | alta | Infraestructura / Datos |
| SRV-ERP-01, SRV-TESORERIA-01, SRV-RRHH-01 | servidores de negocio | alta | Finanzas / RRHH |
| **SRV-BACKUP-02** | backup | media | Infraestructura |
| **SRV-REPORTES-01** | reportes de ventas | baja | Inteligencia de negocio |
| **SRV-ETL-01** | integración de datos | media | Inteligencia de negocio |
| **WS-ADMIN-01** | estación de administración | media | Mesa de Ayuda TI |
| **WS-CONTA-014** | puesto de la contadora | alta | Contaduría |
| **WS-CORP-017** · **WS-CORP-012** | puestos de Compras · RRHH | media | |
| WS-CORP-010…019 (los otros 7) | puestos de Administración | baja | |
| **u.soporte** · **u.corp016** · u.admin01 · u.corp0xx | cuentas | media · baja · media · baja | |
| **svc_bi** | cuenta de servicio del data warehouse | alta | Inteligencia de negocio |

La criticidad es el eje de impacto de la matriz de severidad (score × criticidad) y
está elegida para que la historia se lea: medido en oct-2026, con los servidores
legítimos en `media` y los puestos atacados en `baja`, el FP de reportes salía
`critical` y el robo de datos `high`. El modelo no la ve: no cambia ningún score.

### Los diez casos y la supresión

Una escena por clase de arista, cada una con su **falso positivo** (una operación
legítima de TI) y su **amenaza**:

| Escena | Clase | Falso positivo (legítimo) | Amenaza |
|---|---|---|---|
| `p1` | `[:AUTENTICO_EN]` | `u.soporte` entra a 6 puestos (ronda de Mesa de Ayuda) | `u.corp016` falla y entra en 6 servidores de negocio (T1078) |
| `p2` | `[:EJECUTO]` | `WS-ADMIN-01` ejecuta 6 herramientas de despliegue | `WS-CORP-017` ejecuta mimikatz, psexec, procdump, rclone… (T1204) |
| `p3` | `[:CONECTO]` | `SRV-BACKUP-02` respalda 7 puestos, el file server y el ERP | `WS-CONTA-014` barre 8 equipos por SMB y abre RDP a tesorería y al ERP (T1021.002, T1021.001, T1046) |
| `p4-web` | `[:PIDIO]` | `SRV-REPORTES-01` estrena los 6 endpoints de `/api/v2` | `WS-CORP-012` pide `/admin/export`, `/rrhh/export`, `/api/v1/dump`… (T1213) |
| `p4-db` | `[:CONSULTO]` | `SRV-ETL-01` consulta 6 tablas contables (cierre de mes) | la cuenta `svc_bi` consulta salarios, legajos, pagos, tarjetas… (T1213.006, la subtécnica de bases de datos) |
| `supresion` | — | `SRV-REPORTES-01`, ya validado, genera el cierre de mes con **todo lo que tiene validado** a la vez y 5× el volumen: cruza el umbral sin ninguna relación nueva y **la regla la cierra** | — |

Tres reglas del escenario, cada una fijada por un test
(`demo/tests/test_demo_scenario.py`):

- **El sujeto es quien inicia** (ADR-2): cada caso sale de su sujeto.
- **Ningún destino de un caso es el sujeto de otro.** Un activo que
  *recibe* una relación nueva también puede alertar —medido: SRV-DB-01 0,85 y
  WS-ADMIN-01 0,80 como destino de los logons de u.corp016—, y esa alerta absorbía
  (deduplicación) la del caso propio con la explicación de otro pilar. Además cada
  escena verifica en vivo que no haya **alertas colaterales**.
- **Los casos no comparten aristas**: cada desenlace se lee aislado.

`p3` va en **dos ventanas** (el FP y la amenaza por separado): juntos, el barrido
hundía al backup por el z-score entre nodos y el backup no llegaba a alertar.

---

## 2. Preparación (antes de la defensa, no en vivo)

```bash
# una sola vez: los dos secretos vienen vacíos y nada arranca sin ellos
python -c "import secrets; print('SOC_JWT_SECRET=' + secrets.token_urlsafe(48))" >> .env
python -c "import secrets; print('INGEST_API_KEY=' + secrets.token_urlsafe(32))" >> .env

docker compose up -d --build                            # 4 bases + gateway + soc-api + workers
                                                        # + inference y xai-nlg (en bucle) + graph-maintenance
docker compose --profile web up -d --build frontend     # nginx en :5173

curl -s localhost:8000/health && curl -s localhost:8001/health
```

Los scripts de datos corren **desde el host**, donde los hostnames de Docker no
resuelven. **Ya no hay que exportar nada**: `demo/demo_defensa.py` y
`demo_scenario.py` detectan que `neo4j`/`postgres`/`clickhouse` no responden y
redirigen a `localhost`, que es donde compose publica los puertos
(`herramientas_dev/db_hosts.py`). La redirección se imprime en el preflight y se
desactiva o se reapunta con `SIEM_DEMO_DB_HOST`.

Las **migraciones** las aplica solo el servicio `postgres-init` en cada
`docker compose up`, con registro en `schema_migrations` para no re-ejecutar lo
ya aplicado. Si sospechás que a la base le falta alguna:

```bash
docker compose up -d postgres-init && docker compose logs --tail 20 postgres-init
```

---

## 3. El guion

Las escenas se corren con el guion (`demo/demo_defensa.py`, local) o con la demo
remota (`demo/remota/demo_remota.py`, contra un despliegue): **los mismos nombres
de escena y los mismos criterios**. En las escenas el analista resuelve en el
frontend; el ensayo `ciclo` firma por la API (ver `demo/demo-defensa.md` §3).

### Paso 0 — Topología y línea de base

```bash
python -m demo.demo_defensa --escena preparar
```

Resetea el escenario, siembra los 79 activos con su ficha y las 100 relaciones
autorizadas, y emite el tráfico normal de los cuatro pilares. El reset toca **sólo**
lo del namespace `demo` (y las IPs `10.20.*`, que el escenario ya no usa):

| Base | Qué borra |
|---|---|
| Neo4j | los nodos `*:demo:*` con **todas** sus aristas (`VALIDADO`, actividad, `MANTIENE_AUTORIZADO`, `CONFIRMADO_MALICIOSO`) |
| PostgreSQL | `alerts` de esos activos — con cascada a `alert_resolutions` y `explanations`, que es lo que borra los **veredictos** previos |
| PostgreSQL | `asset_metadata` y `edge_metadata` — las fichas editables, incluida la marca `retained` con su razón |
| ClickHouse | los eventos del escenario (mutación asíncrona, best-effort; el sandbox de la remota no los borra y espera a que salgan de la ventana) |

`audit_log` **no** se borra: es la traza inmutable. Las tarjetas de aristas
graduadas/confirmadas del Dashboard salen de `alert_resolutions`, que el
reset sí borra, así que vuelven a cero en cada corrida.

> **El reset local deja lotes de evidencia que ya no verifican.** Los eventos que borra de
> ClickHouse pertenecen a lotes con raíz de Merkle (ADR-26): la verificación de custodia va a
> informar que la raíz de esos lotes no coincide, igual que si alguien los hubiera alterado. Es
> esperable en el stack de la demo; no corras la demo local sobre un despliegue cuya evidencia
> haya que preservar. La remota no borra eventos y no tiene este efecto.

**Los tres primeros importan para poder repetir.** Sin el grafo, la corrida
siguiente ve las relaciones del caso ya en el backbone y **no puede alertar**. Sin
las resoluciones, nace escalada o suprimida sin que nadie haya firmado nada. Sin las
fichas, el activo aparece ya conservado con la razón de la corrida anterior.

### Paso 1 — Una escena: el falso positivo y la amenaza de una clase de arista

```bash
python -m demo.demo_defensa --escena p3        # o p1, p2, p4-web, p4-db
```

Antes de inyectar, el guion imprime la **ficha del presentador** de cada caso:

```
FALSO POSITIVO esperado · SRV-ETL-01 — SRV-ETL-01 consulta por primera vez 6 tablas contables
  [Negocio]    SRV-ETL-01 · Servidor de integración de datos · criticidad media · dueño: …
               Cierre de mes: el ETL de Inteligencia de negocio estrena la carga contable…
  [Telemetría] 48 eventos · 6 pares nuevos que salen de SRV-ETL-01 (consultas a base de datos, [:CONSULTO])
  [Observá]    Bandeja: «Consulta inusual — SRV-ETL-01 → …» (T1213.006, la subtécnica de bases…
  [Veredicto]  Falso positivo → gradúa los 6 pares a [:MANTIENE_AUTORIZADO]; en el replay no vuelve…
```

Después inyecta y espera: cada alerta se narra apenas aparece en la bandeja
(`http://localhost:5173/incidents`, que se refresca sola), con su título por clase
de arista y nombres legibles («Movimiento lateral — WS-CONTA-014 → DB (+9)»), su
severidad, la evidencia y las técnicas MITRE (en red, por puerto: T1021.002 SMB,
T1021.001 RDP, T1046 por el barrido).

### Paso 2 — Revisión en el grafo y explicación de IA

- **Grafo** (botón *Investigar*): el activo del incidente, sus relaciones
  autorizadas en gris y las **no validadas en rosa punteado**.
- **IA Análisis**: el gauge, las barras de GNNExplainer (magnitud, sin signo) y las
  de Integrated Gradients (con signo), y la justificación en español redactada por
  **plantillas deterministas** (`services/xai_nlg/nlg.py`), sin LLM. Desde oct-2026
  la justificación habla el idioma de cada pilar —«se autenticó en 6 hosts donde
  nunca lo había hecho», «consultó 6 objetos de base de datos que nunca había
  consultado»—, nombra **sólo** pares novedosos y cita rol, criticidad y dueño del
  activo.

### Paso 3 — Cierre por el analista ← *el momento clave*

Panel **Resolución del analista**: el falso positivo como **Falso positivo** (sus
pares gradúan a `[:MANTIENE_AUTORIZADO]`), la amenaza como **Amenaza confirmada**
(sus pares quedan `[:CONFIRMADO_MALICIOSO]`). El guion espera los dos veredictos.

### Paso 4 — El mismo tráfico otra vez → los dos desenlaces

```bash
python -m demo.demo_defensa --escena replay --pilar p3
```

| Activo | Antes | Después del cierre |
|---|---|---|
| el del falso positivo | alerta abierta | **no vuelve a la bandeja**: sus pares ya son backbone, `novel_edges` cae a 0 y el score baja solo |
| el de la amenaza | alerta abierta | **vuelve un escalón más arriba**, con el motivo (`severity_reason`) |

### Paso 5 — La regla determinista de supresión, actuando

```bash
python -m demo.demo_defensa --escena supresion     # después de resolver el FP de p4-web
```

En el replay el falso positivo no vuelve porque su score cae solo: la regla nunca se
ve. **Medido en oct-2026 con el STGCN servido:** el volumen solo, sobre los mismos
pares, no lleva a un activo validado sobre el umbral (backup ×4, ×10 y con 15
puertos por par: nada); lo que sí lo hace es usar **muchos pares validados a la
vez**. En esta escena el servidor de reportes genera el cierre de mes con todo lo
que tiene validado —la API v1, los 6 endpoints v2 que el analista acaba de validar,
la tabla de pedidos y la base— y 5× el volumen. Cruza el umbral (0,98) **sin ninguna
relación nueva**, y `apply_feedback_policy` la cierra: no entra a la bandeja
abierta; con *«Incluir suprimidas»* aparece cerrada por la regla
(`feedback_fp_sin_novedad`), con el incidente del falso positivo que la originó.
Mientras el tráfico siga en la ventana, cada pasada de la inferencia vuelve a
cruzar el umbral y se suma a **esa misma** suprimida (`occurrences`): la
deduplicación también vale para ellas, y el KPI de cerradas por la regla cuenta
incidentes, no corridas.

---

## 4. Verificación por API

```bash
# con el token del login de api.md (-H "Authorization: Bearer $TOKEN")
# el FP de reportes NO está entre las abiertas…
curl -s -H "Authorization: Bearer $TOKEN" 'localhost:8001/alerts?status=open&q=:demo:' | jq '.items[].title'
# …pero la cerrada por la regla sí está auditada
curl -s -H "Authorization: Bearer $TOKEN" 'localhost:8001/alerts?include_suppressed=true&q=:demo:' \
  | jq '.items[] | select(.suppressed) | {title, suppressed_reason}'
```

### Criterios de aceptación

`python -m demo.demo_defensa --escena ciclo` los verifica todos y termina con la tabla
PASA/FALLA (ver `demo/demo-defensa.md` §3). Por escena:

| Comprobación | Esperado |
|---|---|
| alerta del falso positivo y de la amenaza | las dos, sobre su sujeto, con la evidencia de **su** clase de arista |
| la amenaza | sale sin escalada (nadie la confirmó todavía) |
| objetos (binario, endpoint, tabla) | ninguno genera una alerta propia |
| alertas colaterales | ninguna: sólo los sujetos del caso |
| veredictos | el FP gradúa sus pares, la amenaza confirma los suyos |
| replay | la amenaza vuelve con la escalada aplicada; el FP ya no molesta |
| supresión | el activo vuelve sin relación nueva y la regla lo cierra, con la explicación que la nombra |

### La pregunta que va a hacer el tribunal

> *«¿No es entonces un botón de silenciar?»*

No. La supresión exige **dos condiciones**: veredicto de falso positivo previo sobre
ese activo **y** cero aristas estructuralmente novedosas en la ventana. Si el activo
contacta un par con el que no tenía relación validada, `novel_edges` deja de estar
vacío y la alerta **vuelve a dispararse**. La contracara, para decirla antes de que
la pregunten: la regla **sí** cierra volumen anómalo sobre relaciones ya validadas
—es exactamente lo que muestra la escena `supresion`—, y por eso sólo se aplica con
un veredicto humano previo y queda en `audit_log`.

El comportamiento está fijado por
[`tests/test_feedback_loop.py`](../tests/test_feedback_loop.py)
(`test_fp_previo_con_novedad_nueva_vuelve_a_alertar`) y por la precedencia
*«un activo confirmado como amenaza nunca se silencia»*
(`test_tp_gana_sobre_fp_en_el_mismo_activo`).

---

## 5. Cómo funciona por dentro

```
analista cierra en la UI
   │  POST /alerts/{id}/feedback          services/soc_api/routers/feedback.py
   ├─ false_positive → MERGE [:MANTIENE_AUTORIZADO]   (entra al backbone)
   ├─ true_positive  → MERGE [:CONFIRMADO_MALICIOSO]  (NO entra al backbone)
   └─ siempre        → alert_resolutions + audit_log  (PostgreSQL)
                                    │
ventana siguiente de inferencia     │  services/inference/
   ├─ loader.fetch_backbone()  ─────┘  la arista graduada ya es backbone:
   │      → novel_edges 7→0, validated_frac 0→1        (features 5 y 6 del STGCN)
   ├─ loader.fetch_confirmed()         pares marcados maliciosos
   ├─ scoring.score_window()           el STGCN puntúa
   └─ scoring.apply_feedback_policy()  regla de negocio sobre el score:
          · TP previo sobre el mismo activo → sube un escalón (severity_reason)
          · FP previo Y sin novedad    → suppressed=TRUE (suppressed_reason)
```

**Qué cambia y qué garantiza la regla** — conviene decirlo así en la defensa, en vez
de atribuirle a la red un aprendizaje que no existe:

- **El grafo cambia**: al graduar la arista, `novel_edges` cae y `validated_frac`
  sube. Son las features 5 y 6 del STGCN (ADR-4): el modelo, con los mismos pesos de
  siempre, recibe otra entrada y puntúa más bajo; el efecto es continuo, no binario.
  **No hay aprendizaje**: nada del feedback toca los pesos.
- **La regla garantiza**: `apply_feedback_policy` es determinista, basada en la
  topología, auditable y no toca los pesos. Es la **red de seguridad** para cuando el
  modelo igual puntúa alto por comportamiento temporal (con el checkpoint servido el
  score del backup ya cae solo por debajo del umbral, ver §3 Paso 5). Sin la regla, la
  promesa que el NLG le hace al analista ("no volverá a dispararse") no estaría
  garantizada por código.

La política **no toca el tensor de entrada**: el checkpoint servido se sigue
sirviendo tal cual.

### El feedback no reentrena el modelo (por diseño)

Los veredictos **no alimentan el entrenamiento del STGCN**: `entrenamiento/dataset.py`
etiqueta `y` desde `siem.events.label` (ground truth del dataset), y `alert_resolutions`
sólo alimenta las reglas deterministas, el Dashboard y la auditoría. La única consecuencia
de una resolución es el cambio topológico en el grafo (graduar o confirmar conexiones) más
esas reglas; no hay fine-tuning a partir del feedback.

---

## 6. Resultado de la ejecución real (ago-2026)

> **Registro histórico.** Esta sección y la siguiente documentan corridas con la
> topología anterior a oct-2026 (IPs `10.20.*`, dos incidentes de red). Se dejan
> como se midieron; el escenario vigente es el de §1.

Corrido de punta a punta sobre el stack `docker compose`. (Esta corrida usó el
**baseline de cold-start**; desde la Fase 10 el checkpoint promovido
`stgcn-v3-tri-sw` produce las mismas dos alertas cabecera sobre esta ventana —
`10.20.1.14` 1.000 y `10.20.0.30` 0.999, verificado con runner + XAI — así que
el guion es idéntico con modelo o sin él, ver §7.)

| Momento | Observado |
|---|---|
| Ventana inicial | 13 nodos, 18 aristas, **16 novedosas** (7 del backup + 9 del barrido) |
| Alertas | 11; las dos cabecera con score 1.000 `critical`: `10.20.1.14` (9 novedosas) y `10.20.0.30` (7) |
| Cierre FP de `10.20.0.30` | `graduated_edges = 7` → 7 × `[:MANTIENE_AUTORIZADO]` en Neo4j |
| Cierre TP de `10.20.1.14` | `confirmed_edges = 9` → 9 × `[:CONFIRMADO_MALICIOSO]` |
| **Replay** (mismo tráfico) | novedosas **16 → 9**: las 7 del backup ya son backbone |
| `10.20.0.30` | **no genera alerta**: `novel_edges 7→0`, `validated_frac 0→1` hicieron caer el score de 1.000 a 0.62, bajo el umbral |
| `10.20.1.18` / `.19` | `low` → **`medium`**: tienen una conexión confirmada maliciosa con `10.20.1.14` |
| `10.20.1.14` | reaparece `critical` con `prior_alert_id = 5` y su `severity_reason` |
| KPI del dashboard | `suppressed_by_feedback=1 · graduated_edges=7 · confirmed_edges=9` |

**Detalle que conviene contar en la defensa:** en la corrida real la alerta del backup
no llegó a necesitar la regla de supresión — **la atenuación por features bastó**. Las
dos features del feedback (`novel_edges`, `validated_frac`) tiraron el score de 1.000 a
0.62 por sí solas. La supresión dura es la red de seguridad para cuando el modelo
igual puntúa alto por comportamiento temporal; se verificó bajando el umbral:

```bash
docker compose run --rm -e ALERT_THRESHOLD=0.20 inference \
    python -m services.inference.runner --once
# → alertas creadas: [19..28, 30, 31]
#   alertas suprimidas por feedback previo: [29]   ← 10.20.0.30, prior_alert_id=6
```

---

## 7. Estado del modelo: del baseline de cold-start al checkpoint entrenado

> **Resuelto (ago-2026) con `stgcn-v3-tri-sw`; superado (oct-2026) por
> `stgcn-t23b-s9`**, el primer checkpoint multipilar (`entrenamiento/training.md` §5.quinquies), y
> éste por **`stgcn-t32c-s9`** (`entrenamiento/training.md` §8.4) y por
> **`stgcn-t37s-s11`** (T-37, el servido hoy; `entrenamiento/training.md` §5.septies.3).
> Lo que sigue es la historia de por qué
> el primer checkpoint no servía: se conserva porque la cadena causal es material de
> defensa, no porque siga vigente.

El primer checkpoint promovido (`stgcn-20260804-101035`, val F1 0.968 sobre
NF-UNSW-NB15-v2) **no generalizaba a la topología de la demo**. Medido sobre la ventana real:

```
LOGITS: [-45.8, -45.8, -43.2, -45.8, -30.2, …, -48.5, …]   → sigmoid ≈ 0.0000 en los 14 nodos
```

Y peor que saturar: el orden está **invertido** — `10.20.1.14`, el activo comprometido,
tiene el logit *más* negativo (−48.5). Escalar el volumen ×1000 no mueve el score.

### El modelo no está roto: está sobreajustado al dataset

Sobre ventanas del propio NF-UNSW-NB15-v2 sigue siendo excelente:

| | n | score medio | sobre umbral 0.80 |
|---|---|---|---|
| nodos de ataque | 168 | **0.9963** | **168 / 168** |
| nodos benignos | 260 | 0.0004 | 0 / 260 |

El problema no es la escala (los flujos por nodo/minuto son comparables: 52 en NF vs 25
en la demo). Es **qué** aprendió. Ablación de features sobre la ventana de la demo
(logit medio −42.9; se pone cada feature en cero y se mide cuánto se mueve):

| Feature puesta en cero | Δ logit | Lectura |
|---|---|---|
| `in_bytes_log` | **−19.2** | es **la** señal de ataque del modelo: bytes **recibidos** |
| `out_bytes_log` | −10.7 | también suma al riesgo |
| `out_flows` | +16.5 | conexiones **salientes** → el modelo las lee como **benignas** |
| `novel_edges` | **+11.9** | **signo invertido**: más novedad estructural → *menos* anómalo (contradice ADR-2) |
| `validated_frac` | +8.8 | correcto (ADR-4): validado → menos anómalo |
| `distinct_peers` | +0.1 | prácticamente ignorada |
| *(todas en cero)* | logit **−9.32** | sesgo puro: sin ninguna evidencia ya dice «benigno» con `sigmoid ≈ 0.0001` |

**Tres causas, en orden de importancia:**

1. **Aprendió el ataque *de ese dataset*, no el ataque.** En UNSW-NB15 los ataques
   (DoS, exploits, fuzzers) son hosts que **reciben** mucho tráfico. Nuestro movimiento
   lateral es un host que **envía** (barrido + exfiltración): `10.20.1.14` tiene
   `in_flows = 0.4`, el valor más bajo de la red. Para el modelo, eso es la firma de un
   equipo perfectamente sano — por eso el orden sale invertido y el DC (que sí recibe)
   puntúa *más* alto que el atacante.
2. **`novel_edges` quedó con el signo al revés.** Está documentado en `entrenamiento/training.md` que
   en ese dataset la novedad estructural no dispara (atacante↔víctima también tienen
   tráfico benigno). Con la feature ≈ 0 en todo el entrenamiento, el modelo le ajustó
   **ruido**, y le tocó un peso negativo. Es decir: la feature que es el corazón del
   diseño (ADR-2, movimiento lateral = conexión nunca vista) hoy **resta**.
3. **Sesgo aplastado por el desbalance.** 3.269 ataques sobre 200.000 flujos (1,6 %).
   Con `X = 0` el logit ya es −9.32: la respuesta por defecto es «benigno» con
   confianza extrema, y hace falta muchísima evidencia para moverla.

Es un hallazgo del sistema, **no del bucle de feedback**: el bucle quedó verificado punta
a punta (§6).

### Corrección: la causa raíz era un bug del pipeline (Fase 10)

El punto 2 de arriba —`novel_edges` con el signo invertido— **no era una propiedad del
dataset**, como se documentó al principio. Era **fuga temporal del backbone**:
`seed_backbone.py` sembraba `[:VALIDADO]` recorriendo **las mismas filas que después se
entrenaban**, sin ningún corte temporal. Cualquier par benigno *en algún punto* del archivo
quedaba como no-novedoso *en todas* las ventanas, así que la feature valía ≈ 0 siempre y el
modelo le ajustó ruido.

Corregido (ver [`entrenamiento/training.md`](../entrenamiento/training.md) §2), con el baseline temporal al 30 %:

| | Antes | Después |
|---|---|---|
| Pares en el backbone | 268 | **131** |
| Ventanas con novedad estructural | **0 %** | **95,7 %** (465 de 486) |

Y reentrenando sobre datasets **v3** con timestamps reales:

| Entrenamiento | Val F1 | `novel_edges` | `validated_frac` | Promovido |
|---|---|---|---|---|
| `unsw` solo | **1.000** | +3.14 ✅ | **+0.02 ❌** | **NO** — lo bloqueó el gate de signo |
| `unsw` + `cse-cic` | **0.485** | +9.33 ✅ | −0.019 ✅ | sí |

Los dos signos salen correctos con dos regímenes de tráfico. **Que el F1 baje al agregar
datos no es una regresión: es la primera medición creíble** — el 1.000 de un solo dataset es
un atajo (en UNSW-NB15 los ataques salen de un puñado de IPs, así que la etiqueta por nodo
es casi «¿es una de esas IPs?»).

Los **gates de promoción** (`models/gates.py`) quedaron probados contra la historia: el de
signo **rechaza los dos checkpoints anteriores**, incluido el de F1 0.968.

### Resuelto (ago-2026): la demo corre con el modelo entrenado

La causa final era **arquitectónica**: con la normalización simétrica del
`GraphConv`, el nodo pesa `1/(grado+1)` en su propio agregado — un atacante que
barre 9 víctimas veía su propia evidencia (novedad, abanico de pares) **diluida
10:1 por las features benignas de sus vecinos**. Medido sobre la ventana real:
logit del atacante **aislado del grafo +23.3**, dentro del grafo **−5.8**.
Cuanto más agresivo el barrido, más se escondía.

El checkpoint promovido (`stgcn-v3-tri-sw`) corrige eso (camino propio
`x' = W₁·x + W₂·agg`, el `GraphConv` de PyG) y suma: entrenamiento con los
**tres** regímenes v3, restricción de monotonicidad (ADR-2/ADR-4 en la
pérdida), inyección de movimiento lateral sintético sobre ventanas reales, y
submuestreo de subgrafos. Detalle completo en [`entrenamiento/training.md`](../entrenamiento/training.md) §5.

Sobre la ventana **real** de este runbook (regenerada con `demo_scenario.py`):

| # | Activo | Score | Lectura |
|---|---|---|---|
| 1 | **`10.20.1.14`** | **1.000** | el movimiento lateral (TP del guion) |
| 2 | `10.20.0.30` | 0.999 | el backup sin backbone (FP del guion) |
| 3… | víctimas y hubs validados | ≤ 0.35 | **nadie más cruza el umbral 0.80** |

El runner de inferencia crea exactamente las **2 alertas critical** del guion y
el XAI+NLG genera sus explicaciones — la demo completa (trigger → grafo →
explicación → cierre → consecuencia) corre con el STGCN entrenado, ya sin el
baseline de cold-start.

> **Para la defensa:** la cadena causal completa es el resultado: «el F1 0.968
> estaba inflado por una fuga de backbone; al corregirla, el modelo seguía sin
> transferir y los **gates se negaron a promoverlo** — tres veces, cada una
> exponiendo un defecto real (signo de `validated_frac`, dependencia del
> volumen, dilución por grado). El modelo que hoy se sirve pasa los gates *y*
> la demo reproducible.» El F1 NF del promovido (0.280) es **más bajo** que el
> de los checkpoints descartados, y está bien que así sea: aquéllos acertaban
> por la razón equivocada y fallaban en una red real. XAI y el bucle de
> feedback siguen siendo la red de seguridad para lo que el modelo aún no ve.

---

## 8. Referencia del script

```
python -m demo.demo_scenario [--act ACTO] [opciones]
```

| Flag | Default | Para qué |
|---|---|---|
| `--act` | `baseline` | `baseline` · `<escena>-fp` · `<escena>-tp` (con `<escena>` en `p1`, `p2`, `p3`, `p4-web`, `p4-db`) · `supresion`. Para correr una escena completa, con su narración y sus criterios, está `demo_defensa.py` |
| `--gateway` | `http://localhost:8000` | URL del gateway de ingesta |
| `--rate` | `2000` | eventos por segundo (usa `POST /events/batch`) |
| `--batch` | `200` | eventos por request |
| `--minutes` | `4` | ventana hacia atrás en la que reparte los eventos (< `INFERENCE_WINDOW`) |
| `--intensity` | `1.0` | multiplicador de volumen — subilo si el score no cruza el umbral |
| `--seed` | `27` | semilla (el escenario es determinista) |
| `--reset --yes` | — | borra el estado previo del escenario (sólo `*:demo:*` y las IPs viejas `10.20.*`) |
| `--no-seed-topology` | — | no volver a sembrar activos/backbone |
