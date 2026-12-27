# Entrenamiento del STGCN

Cómo se entrena el detector espaciotemporal (STGCN, Opción A) sobre datos
etiquetados, y cómo el modelo entrenado reemplaza al *baseline* de cold-start.

> **Si venís de la versión anterior de este documento:** el resultado «val F1
> 0.968» de agosto 2026 **no es comparable** con los de este runbook. Estaba
> inflado por una fuga temporal en la siembra del backbone y medido sobre el
> mismo régimen de tráfico con el que se entrenó. Ver §«Qué salió mal».

---

## 1. Qué salió mal la primera vez

El primer checkpoint alcanzó val F1 0.968 sobre NF-UNSW-NB15-v2 y **no
generalizó**: servido sobre una topología corporativa de 14 nodos dio logits
≈ −45 en todos (sigmoid 0.0000) y con el **orden invertido** — el activo
comprometido tenía el logit *más* negativo. Tres causas, todas corregidas:

### a) Fuga temporal del backbone — un bug del pipeline, no del dataset

`seed_backbone.py` recorría **las mismas filas que después se entrenaban** y metía
en `[:VALIDADO]` todo par con `label == 0`, **sin ningún filtro temporal**. Encima
`--shuffle` destruía la correspondencia fila→tiempo, y `dataset.build_samples` lee
el backbone una sola vez con `fetch_backbone`, que no tiene predicado temporal.

Resultado: el backbone de la ventana `t=0` contenía pares derivados de tráfico de
`t=239min`. Cualquier par benigno **en algún punto** del archivo era no-novedoso
**en todas** las ventanas → `novel_edges` valía ≈ 0 siempre → el modelo le ajustó
**ruido**, y le tocó un peso **negativo**. Es decir: aprendió que *más conexiones
nunca vistas = menos sospechoso*, lo contrario del ADR-2.

> La versión anterior de este documento atribuía el «`novel_edges` no dispara» a
> una propiedad del dataset (atacante y víctima también tienen tráfico benigno).
> Eso es cierto, pero es **la mitad**: el procedimiento de siembra garantizaba el
> resultado **independientemente del dataset**. Cambiar de dataset sin arreglar
> esto no habría servido de nada.

### b) Sin normalización de entrada

`models/stgcn.py` no tenía ninguna capa de normalización, y de las 7 features sólo
2 llevaban `log1p`. Las otras eran conteos crudos sin acotar que entraban directo
a un `nn.Linear`, así que la frontera aprendida quedó pegada a la **escala
absoluta** del dataset.

### c) Nada impedía promover un modelo malo

`promote=True` estaba hardcodeado; el único control era `--no-promote`. Con una
validación vacía, `_evaluate` devolvía `f1 = 0.0` y **se promovía igual**.

---

## 2. Las correcciones

### Período de baseline (elimina la fuga)

El backbone tiene que representar **lo que la organización ya conocía**, no todo el
dataset. `seed_backbone.py` ahora exige elegir un corte, y `nf_bulk_load.py` carga
el tramo **complementario**:

| Modo | Seed | Carga | Cuándo |
|---|---|---|---|
| Temporal | `--baseline-frac 0.3` | `--since-baseline-frac 0.3` | v3 (tiene `FLOW_START_MILLISECONDS`) |
| Por filas | `--seed-rows N` | `--offset N` | v2 y cualquier dataset sin tiempo |
| Ninguno | `--no-cutoff` | — | sólo para reproducir resultados viejos; **reintroduce la fuga** |

`build_samples` avisa si **ninguna** ventana tiene aristas novedosas — el síntoma
de que la fuga sigue ahí.

### Normalización por ventana

`models.stgcn.normalize_features` estandariza X sobre el **eje de nodos**, por
bucket y feature: la pregunta pasa a ser *«¿este activo es raro respecto de sus
pares ahora mismo?»* en vez de *«¿supera N flujos por minuto?»*.

La invariancia a escala (`f(a·x) = f(x)` para todo `a > 0`) es **exacta** en `count` y
aproximada en `log`, y está fijada por test. Cómo, según el tipo de feature:

- `count` — se divide por la media de la ventana (ya invariante) y **después** se
  aplica `log1p` para comprimir colas. Aplicar `log1p` directo sobre el crudo *no*
  sería invariante.
- `log` (bytes, ya `log1p` desde el loader) — escalar los bytes suma casi `log(a)`, una
  constante que el z-score elimina. Es aproximado porque `log1p(a·x) ≠ log1p(x) + log(a)`:
  la diferencia sólo pesa con pocos bytes.
- `bounded` (`validated_frac`, ya en [0,1]) — no se toca; normalizarla la
  colapsaría a 0 cuando todos los nodos valen lo mismo.

Es **sin estado**: se calcula desde la propia ventana, así que no hay estadísticas
que persistir ni que puedan desincronizarse entre entrenamiento e inferencia. El
`WindowGraph.features` sigue siendo **crudo** — el baseline heurístico y el XAI lo
leen por índice — y la normalización se aplica sólo en el borde del modelo
(`prepare_input`). El checkpoint registra `input_norm`, y los `.pt` anteriores
(sin la clave) se siguen leyendo con entrada cruda — hoy sólo para gates y tests:
ninguno de ellos pasa el contrato de esquema que sí decide qué se sirve (§2.bis).

### Transferencia a redes chicas (v2 + submuestreo)

La primera versión del z-score (`window_zscore_v1`) corrigió la dependencia de la
**escala** pero dejó una dependencia del **tamaño de la red**: el |z| máximo de
un outlier entre N nodos es √(N−1). En un testbed con decenas o cientos de hosts
activos un atacante llega a z ≈ 6–20; en una red empresarial de 14 activos el
máximo físico es **3.6**. Un modelo entrenado sólo en grafos grandes aprende
umbrales que una red chica no puede producir — por eso el checkpoint reentrenado
con v1 seguía dejando al activo comprometido de la demo al fondo del ranking
(logits ≈ −42 en los 14 nodos). Dos mecanismos lo corrigen:

- **`window_zscore_v2`** (`models.stgcn`): el z-score se **acota a ±3**
  (`Z_CLAMP`). «Ser el outlier extremo de la ventana» vale lo mismo sin importar
  N. `prepare_input` despacha por versión: un checkpoint `v1` se sigue sirviendo
  exactamente como se entrenó.
- **Submuestreo de subgrafos** (`entrenamiento.train.subsample_nodes`, activo por
  defecto; `--no-subsample` lo apaga): cada ventana se entrena sobre un
  subconjunto aleatorio de 10…N nodos, con tamaño log-uniforme (sesgado hacia
  grafos chicos). Es el régimen «sensor con visibilidad parcial»: las features
  son los contadores reales del activo, aunque no todos sus pares estén en el
  grafo. La normalización se calcula sobre el subconjunto — igual que en
  servicio sobre una red chica.

### Gates antes de promover

`models/gates.py` corre entre guardar el checkpoint y promoverlo.

**Bloqueante — `gate_feature_sign`.** Perturba una feature en un subconjunto de
nodos y verifica la dirección del **logit** (no del score: la sigmoide satura y el
signo se mediría sobre ruido):

- `novel_edges` ↑ debe **subir** el riesgo (ADR-2)
- `validated_frac` ↑ debe **bajarlo** (ADR-4)
- `p1_failed_logins` ↑ debe **subir** (T-13): la evidencia del pilar de identidad
- `p2_novel_binaries` ↑ debe **subir** (T-13): el ADR-2 aplicado al pilar de host
  —«este host nunca había ejecutado este binario»— es la misma pregunta que
  `novel_edges` contra otra clase de evidencia

Sensibilidad ≈ 0 también falla: un modelo que ignora la feature no puede respetar
su signo, y suele ser el síntoma de haberla tenido constante al entrenar.

Corrido contra los checkpoints históricos:

```
stgcn-20260804-101035  [FALLA] signo:novel_edges     el modelo lo baja (Δ logit -0.5363)
stgcn-20260804-065635  [FALLA] signo:validated_frac  el modelo lo sube (Δ logit +0.0072)
```

**Los dos habrían sido bloqueados.** El de F1 0.968 incluido.

**Bloqueante — `gate_small_graph_ranking` («red chica»).** El criterio de
despliegue codificado como gate: sobre una red sintética determinista de 14
nodos con un movimiento lateral de libro (`lateral_movement_window`: un
atacante con 9 aristas novedosas, fan-out saliente y casi nada validado, sus
víctimas con UNA novedosa cada una), el atacante debe tener el **logit máximo**.
Distingue además al *origen* del movimiento de sus víctimas. Corrido contra la
historia:

```
stgcn-v3-multi         [FALLA] red_chica  atacante en puesto 12/14 (margen -14.3)
stgcn-v3-unsw-baseline [FALLA] red_chica  atacante en puesto 10/14 (margen -3.5)
stgcn-20260804-101035  [FALLA] red_chica  atacante en puesto 14/14 (margen -27.7)
```

Es el gate que reproduce, en forma determinista y sin bases, el síntoma de la
demo — incluso el checkpoint que pasaba los gates de signo lo falla.

**Bloqueante — `gate_pillar_dropout` (T-13, ADR-12).** El mismo movimiento
lateral, **con sólo el pilar de red disponible**: los bloques de P1, P2 y P4 en 0
y sus tres máscaras de disponibilidad en 0. Son las escenas de red de la demo
(`fp`/`tp`/`replay`, cuya ventana sólo tiene NetFlow) convertidas en test, y el
reverso del `pillar dropout`
de `train.py`: aquél enseña el régimen «sensor con visibilidad parcial», éste
verifica que se haya aprendido. Un modelo que sólo rankea bien al atacante con
los cuatro bloques prendidos no sirve donde se despliega, **y el F1 agregado no
lo muestra** porque en validación los cuatro están presentes.

La ventana se construye directamente en ese régimen, con los agregados
cross-pilar de `comunes` recalculados: sin sensor de identidad esos eventos no
existen, así que tampoco están contados en `out_flows`. Y se exige **margen de
logit estrictamente positivo**, no sólo puesto 1: con tres bloques en cero, un
modelo que sólo leía esas columnas produce logits idénticos para todos los nodos
y `argsort` devolvería el índice 0, que es justo el del atacante.

**Bloqueante — `gate_pillar_ranking` (T-23 bis).** El mismo movimiento de libro con
la novedad escrita en la columna de **otro** pilar (`p1_novel_auth`,
`p2_novel_binaries`, `p4_novel_objects`); la adyacencia es la misma y no lleva la clase de
arista del pilar, así que el peso aprendido de cada clase no se ejercita. Uno por pilar, los tres
bloqueantes, con el mismo criterio que el anterior: puesto 1
**y** margen estrictamente positivo. Cierra el hueco que la 1ª pasada de T-23 dejó
medido: los dos gates de arriba sólo ejercían el pilar de red (§5.quinquies.4 y
§5.quinquies.5 D).

**Con eso, en modo `default` bloquean nueve resultados**: signo ×4, red chica,
visibilidad parcial y ranking por pilar ×3 — son los «9/9» de §5.quinquies. El de
esquema (§2.bis) se evalúa antes y, si falla, corta el informe. Los cuatro de abajo
informan.

> **Las fixtures de los gates escriben todas las columnas del esquema, una por
> una** (T-13; 27 entonces, 29 desde T-14).
> Antes dimensionaban el tensor con `len(FEATURE_NAMES)` y llenaban siete por
> nombre; con el esquema multipilar las otras veinte quedaban con el `torch.rand`
> de base, **justo donde van las cuatro máscaras binarias del ADR-12**. Como
> `train.py` elige el checkpoint época por época con `gate_small_graph_ranking`,
> un entrenamiento hecho antes de T-13 no elige mal el informe: elige mal el
> checkpoint. Hoy la fixture **levanta nombrando la columna** si alguna queda sin
> escribir (`tests/test_gates_multipilar.py`).

**Informativos** (bloquean con `--gates strict`, que sólo ofrece
`entrenamiento.train`): `permutacion` (T-14, abajo),
`validacion` (val no vacía, con positivos y negativos, métricas no-NaN, F1 ≥
`--promote-min-f1`), `roundtrip` (el `.pt` recargado reproduce el forward,
comparado contra **el esquema que declara el propio checkpoint** y no contra el
vigente del loader) y `regresion` (no empeorar respecto del modelo servido).

**Informativo — `gate_permutacion` (T-14, ADR-13).** Permuta el orden de los
nodos de la ventana de movimiento lateral y exige que los logits se permuten
igual. Es informativo **por una razón que conviene decir**: con la arquitectura
de hoy la equivariancia no es algo que el modelo aprenda, es una propiedad de la
arquitectura —`TemporalConv` es un `Conv1d` sobre T, `head` un `Linear` sobre F y
`GraphConv` un einsum contra una `A` simétrica: no hay un solo parámetro indexado
por posición—, así que el gate **no puede fallar** salvo que alguien introduzca
una operación dependiente del orden. Medido: un `STGCN` real mueve los logits
`7·10⁻⁹` (unión) y `3·10⁻⁸` (pila multi-relación), contra una tolerancia de
`10⁻⁴`; un modelo que devuelve el índice del nodo los mueve `8.0`.

Ese margen de cinco órdenes de magnitud es justamente por qué **no** es
bloqueante: su único modo de fallo realista hoy es la coma flotante, y un gate
bloqueante que tira una corrida de entrenamiento por un no-bug cuesta más de lo
que protege. Lo que sí protege es lo que venga: **T-15 ya probó `gin`** (suma + MLP,
§5.ter) y la propiedad aguantó; cualquier atención o embedding posicional futuro
rompería la propiedad en silencio — el síntoma sería un F1 que sube
sin que nada mejore, que es como se ve una memorización.

---

## 2.bis El esquema multipilar (T-12) y qué hacer con los checkpoints viejos

**`input_dim` pasó de 7 a 27 (T-12), y a 29 con las dos estructurales de T-14.**
`X = [comunes | P1 | P2 | P3 | P4 | máscara]` (ADR-12) y la
adyacencia dejó de ser binaria: `A = Σ_r softplus(w_r)·Â_r` sobre seis clases de evidencia
—las cinco aristas de actividad del ADR-11 más el **backbone**, que es el ADR-4 en su forma
literal—. Los pesos `w_r` se aprenden y se reportan por época y en `model_registry`: cuánto
pesa cada clase de evidencia es un resultado, no un detalle de implementación.

**Ningún `.pt` anterior se puede servir, y el sistema lo dice.** No es una regresión: un
modelo servido con un esquema que no es el suyo puntúa desde columnas que significan otra
cosa, y eso **no aparece en ninguna métrica** (es exactamente cómo un checkpoint con
`novel_edges` invertida llegó a F1 0.968). Tres puertas, la primera decide:

| Puerta | Qué hace |
|---|---|
| `scoring.load_model` | **no sirve** el checkpoint: `ERROR` con las dos listas de features y caída al baseline de cold-start. No levanta — el runner lo llama cada 60 s |
| `stgcn.prepare_input` | levanta `ValueError` nombrando las dos listas, para quien pase un modelo a mano (XAI, gates, un test) |
| `gates.gate_schema` | **bloquea la promoción** devolviendo un `GateResult` fallado, no una excepción: un gate que explota no es un gate que bloquea |

```bash
# qué se está sirviendo, y por qué no es el checkpoint viejo
python -c "from services.inference.scoring import load_model; print(load_model())"
#   → None + ERROR nombrando el esquema del modelo (7) y el de la ventana (29)

# el intento de promover uno viejo termina en exit 2, con el checkpoint intacto
python -m models.registry --register models/checkpoints/stgcn-v3-tri-sw.pt --promote
#   → [FALLA] esquema: … no se puede servir ni promover (ADR-12)
```

**Antes de cargar o entrenar nada, la migración 04** (agrega `action` y `outcome`; sin ella
el INSERT del worker falla por columna ausente, y es a propósito que falle. Lo mismo vale
para la 03, que agrega `pillar`; en §3 se aplican las tres juntas):

```bash
docker compose exec -T clickhouse clickhouse-client --multiquery \
    < db/clickhouse/04_outcome_column.sql
```

`outcome` es lo que hace calculable a `p1_failed_logins`. Las filas anteriores a la migración
quedan en `'unknown'`, que es la verdad sobre ellas — no `'success'`. Si el productor dejó el
resultado en `raw_message` (el loader de LANL lo hace), se reconstruye desde ahí con una
mutación en vez de recargar: `db/clickhouse/repairs/` (ver §5.ter, el caso de `lanl-auth`).

**Reentrenar con el esquema nuevo** es el runbook de abajo más dos flags:

```bash
python -m entrenamiento.train --epochs 30 --window 5m --stride 1m --no-split-manifest \
    --train-datasets unsw,cse-cic --val-datasets ton-iot \
    --pillar-dropout 0.2          # anula el bloque de un pilar Y su máscara (ADR-12)
#   --no-relations                # ← sólo para comparar contra la adyacencia unión
```

El `pillar dropout` enseña el régimen **«sensor con visibilidad parcial»**, que es el
despliegue de la demo y probablemente el de la defensa: apaga el bloque de un pilar *y* su
columna de máscara, porque poner las features en 0 dejando la máscara en 1 le enseñaría al
modelo «el sensor está y no vio nada», que es lo contrario de lo que se quiere simular. El
bloque `comunes` no se toca nunca.

**El F1 va a bajar otra vez al sumar pilares**, igual que bajó de 1.000 a 0.485 al sumar el
segundo dataset. No es una regresión: es la primera medición del problema real. Si **sube**,
sospechar de una fuga antes de festejar.

**T-37 (4-oct-2026): lo que se sirve elige la época por ROC-AUC sobre sujetos.** Los
argumentos de `t23b`, con la selección de M1, sin el prior del ADR-24 (la corrida con prior
no cumplió el criterio, §5.septies.3) y con el manifiesto `split-v2`, que hay que nombrar
porque el vigente es `split-v3` (§2.quinquies):

```bash
python -m entrenamiento.train --window 5m --stride 5m --epochs 30 --patience 6 --pillar-dropout 0.2 \
    --conv gcn --no-promote --seleccion roc_sujetos --prior ninguno \
    --split-manifest entrenamiento/splits/split-v2.json \
    --seed 11 --version t37s-s11 --out models/checkpoints/stgcn-t37s-s11.pt
python -m models.registry --register models/checkpoints/stgcn-t37s-s11.pt --promote \
    --training-data-ref "clickhouse:siem.events?split=split-v2@e1b95b9ddc6c&train=…"
```

---

## 2.ter Protocolo de partición train / val / test (`split-v1`, oct-2026, ADR-22)

> Las reglas de esta sección rigen para todos los manifiestos. El vigente, que `train.py` y
> `evaluate.py` toman por defecto, es `split-v3` (§2.quinquies).

**Qué cambió y por qué.** Hasta acá `train.py` partía cada dataset 80/20 en el tiempo y usaba
el 20 % para elegir la época **y** para reportar: el número que eligió al modelo era el número
publicado. Además, con el corpus de oct-2026 esa validación no medía lo que parecía:

| dataset | ventanas (5m/5m) | train / val | positivos en val |
|---|---|---|---|
| `unsw` | 127 | 101 / 26 | sí |
| `cse-cic` | 9 | 7 / 2 | sí |
| `ton-iot` | 2 | 1 / 1 | sí (1 ventana) |
| `lanl-auth` / `-proc` / `-flows` | 67 × 3 | 53 / 14 cada uno | **0**: los 10 positivos están al principio de la franja |
| `csic` | **1** | **0 / 1** | `int(1 · 0,8) = 0`: CSIC entero en val, nada en train |

El ROC-AUC 0,920 / PR-AUC 0,242 de `t23b-s9` es, en la práctica, una métrica de NF-\*; el
modelo servido nunca entrenó con una ventana real de P4. Los números de §5.quater–§5.quinquies
siguen siendo válidos como lo que son —validación del protocolo anterior, comparables entre
sí— y no se comparan con el test de §8.

**El protocolo.** Tres tramos por dataset, cronológicos en el tiempo **nativo** (`baseline <
train < val < test`, con hueco de al menos una ventana), cada uno cargado como un `dataset`
propio. El manifiesto `entrenamiento/splits/split-v1.json` los enumera con su corte, su comando de
carga y la regla con la que se fijaron (≥ 10 nodos-ventana positivos sobre sujetos y las dos
clases, mirando sólo etiquetas, antes de evaluar ningún modelo):

| | baseline (ya sembrado) | train | val | test |
|---|---|---|---|---|
| **LANL** (P1/P2/P3) | segundos [1, 150 000) | [150 000, 170 000) **+** [720 000, 780 000) (`-t2`) | [1 060 000, 1 100 000) | [1 160 000, 1 260 000) |
| **CSE-CIC** (P3) | 30 % inicial | 14-feb 14:53–15:35 (FTP) | 14-feb 15:40–16:40 (FTP) | 28-feb 12:00–13:00 (**Infiltration**) |
| **ToN-IoT** (P3) | 30 % inicial | 23-abr 14:19–14:27 (scanning) | 23-abr 14:35–14:45 (scanning) | 28-abr 13:00–14:00 (**Backdoor**) |
| **UNSW** (P3) | 22-ene | 18-feb entero | — | — (**sólo train**: el archivo no tiene tramo posterior) |
| **CSIC** (P4) | filas normales [0, 20 000) | [34 000, 43 000) **+** normales [20 000, 25 000) y anómalas [43 000, 49 000) (`-t2`) | normales [25 000, 29 500) y anómalas [49 000, 55 000) | normales [29 500, 34 000) y anómalas [55 000, 61 065) |

Lo que cada pieza garantiza, y dónde:

- **`entrenamiento.train` no puede tocar test** (`splits.assert_no_test_leak`): con el manifiesto
  vigente, train y val salen de sus tramos por defecto, un dataset de test en cualquier lado o
  uno de val en el gradiente **levanta**, y la expansión de `--train-pillars` se restringe al
  tramo. La CLI lo toma por defecto (`--split-manifest auto`); `--no-split-manifest` vuelve al
  split viejo sólo para reproducir corridas anteriores.
- **Val se mide con ventanas disjuntas** (paso = ventana, del manifiesto); train conserva su
  paso.
- **Test se lee una vez, con el modelo congelado**, sólo desde `entrenamiento.evaluate`, que anota
  cada lectura en `entrenamiento/splits/test-usage.jsonl` y reporta por dataset, por pilar y en
  total, sobre **sujetos** (lo que puede alertar) y sobre todos los nodos, con IC por
  *bootstrap* remuestreando **ventanas** y siempre con el baseline de cold-start sobre las
  mismas ventanas.
- **Embargo** en el split temporal viejo (A3): con paso menor que la ventana, las ventanas de
  train que se solapan con la primera de validación se descartan.
- **Backbone de entrenamiento sólo de siembra** (A2, `loader.fetch_training_backbone`): una
  graduación por feedback sobre un nodo del corpus no tiene fecha de evidencia.
- **El checkpoint guarda los argumentos de la corrida y la traza del manifiesto** (A4:
  `meta.train_args`, `meta.split` con su `sha256`), también en `model_registry.metrics`.
- **El corpus no expira** (`db/clickhouse/05_corpus_ttl.sql`, `07_procedencia.sql`): el TTL de
  `siem.events` (365 días desde `ingest_time`) aplica sólo a `dataset = ''`.

```bash
# entrenar (val = tramo val del manifiesto; test no se lee)
python -m entrenamiento.train --window 5m --stride 5m --epochs 30 --patience 6 \
    --pillar-dropout 0.2 --conv gcn --seed 9 --no-promote

# medir sobre val (para decidir) o, una sola vez, sobre test (para reportar)
python -m entrenamiento.evaluate --partition val  --checkpoint models/checkpoints/X.pt --checkpoint baseline
python -m entrenamiento.evaluate --partition test --checkpoint models/checkpoints/X.pt --checkpoint baseline
```

**Cómo se cargaron los tramos.** Desde el contenedor `workers`, con `--rebase-end` en el
pasado para quedar fuera de la ventana viva; los comandos exactos están en la ficha de cada dataset del manifiesto. `nf_bulk_load.py` ganó
`--until`, `--rebase-end` y `--dry-run` para esto (A5); los loaders de LANL y CSIC ya los
tenían. Antes de cargar: en NF-\* se corrió el `--dry-run` de cada tramo y se comparó contra
una medición independiente del CSV (coinciden flujo por flujo y ataque por ataque); en LANL los
positivos por tramo se contaron directo de `redteam.txt.gz` (el tramo ya cargado da 18
nodos-ventana positivos, los mismos que midió §5.quinquies.10); en CSIC, el `--dry-run` del
loader. Los conteos de lo efectivamente cargado están en §8.

## 2.quater `split-v2`: un test leído se retira (T-37, oct-2026)

El test de `split-v1` se leyó dos veces (§8.3 y §8.4), y su resultado (ningún modelo le gana
al baseline) es lo que motivó T-37. Volver a medir con ese tramo sería elegir el modelo de la
ronda siguiente mirando test. `entrenamiento/splits/split-v2.json` hace tres cosas:

- **train y val son los de `split-v1`, sin cambios.** Los modelos de T-37 se eligen sobre el
  mismo val que `t32c-s9`, el checkpoint servido antes (§8.4).
- **El test de `split-v1` queda en `retirados`.** Sigue cargado, pero no pertenece a ningún
  tramo y `assert_no_test_leak` no lo deja entrar ni al gradiente ni a la validación.
- **test-2 lo reemplaza.** Es posterior a todo lo cargado, de las **mismas familias** que el
  test anterior (para que los dos se puedan comparar) y elegido mirando sólo etiquetas:

  | dataset | corte nativo | qué trae | nodos-ventana positivos (sujetos) |
  |---|---|---|---|
  | `lanl-{auth,proc,flows}-test2` | segundos [2.260.000, 2.560.000) | 54 filas de `redteam.txt`, **47 eventos distintos** (el archivo repite filas); las tres fuentes en la misma ventana (grupo `lanl-test2`), 1.000 ventanas de 5 min | 83 |
  | `cse-cic-test2` | 2018-03-01 [12:00, 13:00) | Infilteration, 3.011 ataques en 193.283 flujos | 162 |
  | `ton-iot-test2` | 2019-04-29 [01:00, 02:00) | Backdoor, 9.642 ataques en 14.804 flujos | 35 |

  CSIC no tiene filas sin usar y queda fuera: en val y en el test anterior da 1,000 para
  cualquier evaluador.

  Medido en ClickHouse **tras la carga y antes de evaluar ningún modelo** (los conteos y la
  carga de cada tramo están en las fichas del manifiesto). Un hallazgo del crudo, no del
  corte: **`flows.txt` es ralo en este tramo** —7.187 eventos en 300.000 s, contra 419.196 en
  los 100.000 s del test de `split-v1`, con el mismo `--benign-sample 20`— y su primera línea
  posterior al corte está en t = 3.126.927, así que el archivo trae un hueco. La ventana del
  grupo cubre la unión de los rangos, y el pilar de red de LANL llega a test-2 casi sin
  disponibilidad. Lo enfrentan igual el modelo y el baseline; se reporta, no se corrige.

  ```bash
  # desde el contenedor workers, de a una (estado de Drain3 compartido)
  python -m entrenamiento.datos.nf_bulk_load --path .../NF-CICIDS2018-v3.csv --namespace cse-cic --dataset cse-cic-test2 \
    --offset 16100000 --limit 300000 --since 2018-03-01T12:00:00 --until 2018-03-01T13:00:00 \
    --rebase-time --rebase-end 2026-10-03T11:00:00+00:00
  python -m entrenamiento.datos.nf_bulk_load --path .../NF-ToN-IoT-v3.csv --namespace ton-iot --dataset ton-iot-test2 \
    --offset 25470000 --limit 30000 --since 2019-04-29T01:00:00 --until 2019-04-29T02:00:00 \
    --rebase-time --rebase-end 2026-10-03T11:00:00+00:00
  for S in auth proc flows; do
    python -m entrenamiento.datos.loaders.lanl --source $S --mode load --path .../$S.txt.gz \
      --dataset lanl-$S-test2 --since-seconds 2260000 --until-seconds 2560000 \
      --benign-sample 20 --rebase-end 2026-10-03T11:00:00+00:00
  done
  ```

**Una guarda nueva:** `entrenamiento.evaluate --partition test` se niega a leer si algún dataset de
test ya figura en `entrenamiento/splits/test-usage.jsonl` leído bajo **otra** versión del manifiesto
(`splits.assert_test_not_reused`). Dentro de una versión, test se sigue leyendo una vez por
checkpoint adoptado.

## 2.quinquies `split-v3`: el manifiesto vigente, con AIT-LDS v2

`entrenamiento/splits/split-v3.json` es el default de `train.py` y `evaluate.py`
(`splits.DEFAULT_MANIFEST`). Respecto de `split-v2`:

- **CSIC sale del corpus**: es sintético (el loader le construye los clientes y el tiempo).
- **Entra AIT-LDS v2 en los cuatro pilares** (`datos/loaders/ait.py`, [`datasets.md`](datasets.md)),
  un testbed por tramo: `russellmitchell` en train, `santos` en val y `fox` en test. Las seis
  fuentes de un testbed comparten ventana.
- **Train suma cuatro tramos de LANL** (`-t3` a `-t6`).
- **test-2 queda retirado** y lo reemplaza test-3: `ait-fox` y cuatro sub-tramos de LANL.
- **El criterio de adopción y las celdas de val** (unidad × pilar) están escritos en el
  manifiesto; `--seleccion celdas` elige la época con ellos.

**El checkpoint entregado, `stgcn-t37s-s11`, no se entrenó con este corpus** sino con el de
`split-v2`: los candidatos entrenados con `split-v3` no cumplieron el criterio
([`design-decisions.md`](../docs/design-decisions.md), «Alternativas evaluadas y no
incorporadas»). Un `python -m entrenamiento.train` sin `--split-manifest` entrena sobre
`split-v3`; para reproducir el entregado, el comando de §2.bis.

El umbral por pilar se calibra en val y se aplica a test **sin recalibrar**:

```bash
python -m entrenamiento.herramientas.umbral_por_pilar --crudo <val>.npz --out umbral.json
python -m entrenamiento.herramientas.umbral_por_pilar --crudo <test>.npz --thetas umbral.json
python -m entrenamiento.herramientas.p4_familias --testbed fox --abrir-test \
    --rebase-end <el de la carga> --crudo <test>.npz --thetas umbral.json
```

---

## 3. Runbook

Requisitos: bases levantadas (`docker compose up -d`), datasets en
`entrenamiento/datos/raw/` (ver [`datasets.md`](datasets.md)) y `pip install -e .` en
el host. El `.env` usa nombres de red Docker: los scripts de carga y la demo redirigen
solos las bases a `localhost` (`herramientas_dev/db_hosts.py`), pero `train.py`,
`evaluate.py` y las herramientas de medición no, y desde el host necesitan:

```bash
export CLICKHOUSE_HOST=localhost NEO4J_URI=bolt://localhost:7687 \
       REDIS_HOST=localhost POSTGRES_HOST=localhost

# sobre un volumen de ClickHouse anterior a las migraciones, aplicarlas a mano
# (02 `dataset`, 03 `pillar`, 04 `action`/`outcome`; initdb sólo las corre en un
# volumen nuevo — ver architecture.md, checklist):
for M in 02_dataset_column 03_pillar_column 04_outcome_column; do
  docker compose exec -T clickhouse clickhouse-client --multiquery < db/clickhouse/$M.sql
done
```

Por cada dataset, dos pasos **disjuntos** — baseline y tráfico:

```bash
DS=entrenamiento/datos/raw/NF-UNSW-NB15-v3.csv

# 1) backbone = primer 30 % de la línea temporal, sólo flujos benignos.
#    --limit = el --scan-limit de la carga (2M): sin él, los dos cortes no coinciden
python -m entrenamiento.datos.seed_backbone --path "$DS" \
    --namespace unsw --baseline-frac 0.3 --limit 2000000 --reset-namespace

# 2) eventos = el 70 % restante (disjunto del backbone)
python -m entrenamiento.datos.nf_bulk_load --path "$DS" \
    --namespace unsw --dataset unsw --since-baseline-frac 0.3 \
    --rebase-time --limit 300000 --batch 4000
```

**Con la v3 va `--rebase-time`.** Sus timestamps son reales y viejos
(NF-UNSW-NB15-v3 es de febrero de 2015). El rebase aplica un **desplazamiento
constante** para que el último flujo caiga *ahora*, así que preserva exactamente el
orden y los intervalos relativos — lo único que le importa al STGCN. El corte de
baseline se calcula sobre la línea temporal **original**, de modo que sigue
emparejado con el `--baseline-frac` del seed.

Repetir con `--namespace cse-cic --dataset cse-cic` (el archivo de UQ se llama
`NF-CICIDS2018-v3.csv`) y `--namespace ton-iot --dataset ton-iot`. **El namespace no
es opcional con más de un dataset**: los tres testbeds usan rangos RFC1918
solapados, y sin prefijo el `10.0.0.1` de uno y el de otro serían el mismo nodo del
grafo. El tráfico en vivo **no** lleva namespace y la demo usa el suyo (`demo`), así que
ningún dataset los toca.

> **ToN-IoT es mucho más denso**: sus primeras 2M filas cubren ~32 minutos, así
> que con `--limit 300000` **todas** las filas leídas caen dentro del baseline y
> se descartan (carga 0). Subir el límite hasta atravesar el corte:
> `--limit 900000` descarta ~420k del baseline y carga ~480k flujos. Mirar
> siempre la línea `descartados por ser anteriores al corte` al final de la
> carga. Además el seed conviene correrlo con `--limit 2000000` para que el
> rango temporal se calcule sobre las mismas filas que el `--scan-limit` (2M)
> de la carga y los cortes coincidan exactamente.

> **Lo mismo vale para CSE-CIC, y para los tres seeds (reproducción del 2-oct-2026).**
> El `--limit 2000000` del seed no es sólo para ToN-IoT: `seed_backbone.py` calcula el
> rango temporal sobre las filas que lee, y `nf_bulk_load.py` sobre las primeras
> `--scan-limit` (2M). Sin el límite, en NF-CICIDS2018-v3 (18,9 M filas) el seed escanea el
> archivo entero y su corte del 30 % no es el del loader. Y con los dos cortes alineados
> (2018-02-14 14:53 UTC), el corte cae en la **fila 538.129**: `--limit 300000` carga **0
> flujos** (misma trampa que ToN-IoT); con `--limit 840000` carga 301.872 (55 % ataques). En
> UNSW el límite deja 243 pares de backbone en vez de los 131 de la primera corrida, que
> escaneaba el archivo entero. Los comandos exactos de esa reproducción, en §5.quinquies.9.

```bash
# 3) entrenar: el checkpoint servido, `t37s-s11`, sale del comando de §2.bis.
#    Variante histórica: la config de `t23b-s9`, protocolo anterior a los manifiestos
#    (LANL y CSIC se cargan con sus loaders, más abajo; detalle en §5.quater.2):
python -m entrenamiento.train --window 5m --stride 5m --epochs 30 --patience 6 \
    --pillar-dropout 0.2 --conv gcn --seed 9 --no-split-manifest \
    --train-datasets unsw,cse-cic,ton-iot,lanl-auth,lanl-proc,lanl-flows,csic

#    variante histórica: sólo red, con los tres NF-* (la config de `v3-tri-sw`)
python -m entrenamiento.train --no-split-manifest --train-datasets unsw,cse-cic,ton-iot \
    --window 5m --stride 1m --epochs 60 --patience 12

#    variante: validación CRUZADA (entrenar en dos, medir en el tercero)
python -m entrenamiento.train --no-split-manifest \
    --train-datasets unsw,cse-cic --val-datasets ton-iot \
    --window 5m --stride 1m --epochs 40

# 4) servir: la inferencia toma el modelo promovido del model_registry
python -m services.inference.runner --once
```

En Docker (`inference` y `xai-nlg` montan `./models`, y ya son parte del `up`
normal):

```bash
docker compose run --rm inference python -m entrenamiento.train --epochs 40
```

### LANL — tres pilares con las mismas identidades (T-10)

LANL no pasa por `seed_backbone.py` ni por `nf_bulk_load.py`: tiene su propio loader, porque
sus entidades no son IPs y sus tres archivos comparten identidades. Un solo módulo,
`--source auth|proc|flows`, y **nunca se descomprime a disco** (89 GB descomprimido).

```bash
# El ancla temporal se fija UNA vez y se comparte entre los tres --source. Sin
# esto cada carga usa el reloj de su corrida, los pilares aterrizan corridos
# unos minutos entre sí y las identidades compartidas de LANL —que son la razón
# de usar este dataset— dejan de coincidir dentro de la misma ventana.
ANCLA=$(python -c "from datetime import*;print((datetime.now(UTC)-timedelta(hours=2)).replace(microsecond=0).isoformat())")

AUTH=entrenamiento/datos/raw/auth.txt.gz
RAW=entrenamiento/datos/raw

# 1) baseline: la franja ANTERIOR al primer evento de red team (t = 150885).
#    El corte se mide en segundos de ejercicio, no en fechas.
python -m entrenamiento.datos.loaders.lanl --source auth  --mode seed --path $AUTH \
    --until-seconds 150000 --reset-namespace --batch 10000
python -m entrenamiento.datos.loaders.lanl --source proc  --mode seed --path $RAW/proc.txt.gz  --until-seconds 150000 --batch 10000
python -m entrenamiento.datos.loaders.lanl --source flows --mode seed --path $RAW/flows.txt.gz --until-seconds 150000 --batch 10000

# 2) carga: franja disjunta del baseline, con el muestreo declarado en el log
for S in auth proc flows; do
  P=$RAW/$S.txt.gz; [ $S = auth ] && P=$AUTH
  python -m entrenamiento.datos.loaders.lanl --source $S --mode load --path $P \
      --since-seconds 150000 --until-seconds 170000 \
      --benign-sample 20 --rebase-end "$ANCLA" --batch 4000
done

# 3) verificación: ventanas con novedad estructural (> 0 % o la fuga volvió)
python -m entrenamiento.datos.loaders.lanl --mode report \
    --datasets lanl-auth,lanl-proc,lanl-flows --window 5m --stride 1m
```

**Resultado de la corrida real (sep-2026), con esos comandos exactos:**

| | auth (P1) | proc (P2) | flows (P3) |
|---|---|---|---|
| pares del baseline `[1, 150000)` | 263.311 | 527.270 | 89.063 |
| eventos cargados `[150000, 170000)` | 169.869 | 58.592 | 85.551 |
| positivos (red team) | **10** | 0 | 0 |

> **Esa carga fue anterior a la migración 04** y dejó `outcome='unknown'` en las 169.869
> filas de `auth`; se reparó el 22-sep-2026 con una mutación sobre `raw_message`, sin
> recargar (§5.ter). Una carga hecha hoy escribe `outcome` y `action` directamente.

`report` → **334 ventanas con actividad, 334 con novedad estructural (100,0 %)**, 3.130 nodos
por ventana de media y 92 nodos-ventana positivos. El 100 % no es el número interesante —con
~3.700 aristas por ventana, que **alguna** sea nueva satura enseguida—; el que informa está en
las líneas de detalle del loader: **~105 aristas novedosas sobre ~3.700, ≈ 2,8 %** por ventana.
Lo que el criterio descarta es el 0 %, que sería la fuga de vuelta.

Y la prueba de que las identidades son de verdad compartidas: **1.769 hosts de LANL quedaron
con aristas de los tres pilares a la vez** (`CONECTO` + `EJECUTO` + `AUTENTICO_EN` sobre el
mismo nodo).

> **LANL puede quedarse en el grafo** (desde la Fase 20). Antes había que sacarlo
> (`--mode reset --namespace lanl`) para que la demo pasara: `loader.fetch_backbone` traía el
> grafo entero por Bolt en cada pasada —**54,7 s** con 864.689 pares—, la inferencia pasaba
> de 60 s a ~108 s, el XAI (que además lo hacía **por alerta**) de 15 s a ~230 s, y
> `demo/demo_defensa.py --escena ciclo` daba **11/12**. Hoy el backbone se pide acotado a los nodos
> de la ventana (`UNWIND` + índice `activo_id_unique`, O(Σ grado)): con ~880k pares de LANL
> sembrados, la consulta acotada a la ventana de la demo tarda milisegundos y la de una
> ventana de 3.130 nodos de LANL, del orden del segundo (medición en `architecture.md`
> §Consideraciones de escala). El `reset` sigue existiendo como operación, no como requisito.
>
> **`--mode load` ya no escribe actividad en el grafo (ADR-19).** El worker marca la arista
> con `last_seen = ahora`, así que la franja cargada aparecía entera en la ventana viva de la
> inferencia (5.565 nodos de LANL en `[ahora−5m, ahora)`). El entrenamiento no la necesita:
> `build_samples` lee la actividad de ClickHouse. Para volver a escribirla —p. ej. para mirar
> el grafo tipado de los tres pilares en el frontend, la verificación de T-09— pasá
> `--graph-activity`. El resumen de cada carga dice qué hizo.

**Por qué el ancla va en el pasado.** `--rebase-end` en «hace dos horas» deja la carga de
entrenamiento **fuera de la ventana viva** de la inferencia (`[ahora-5m, ahora]`), que si no
se llena de nodos de LANL y diluye los z-scores del tráfico real.

**El desbalance, dicho y no escondido.** 749 filas en `redteam.txt` (715 tuplas distintas: el
archivo repite 34) sobre ~1,05 × 10⁹ eventos de `auth` ≈ **0,0000713 %**. Cargar la franja
entera no es viable, así que `--benign-sample N` conserva 1 de cada N eventos **no** marcados
y **todos** los positivos; el resumen de cada carga imprime leídos, descartados, ratio y la
tasa base resultante. Ese número va al paper: es el que sostiene el ADR-17 y el que hace que
el F1 no sea la métrica a reportar.

**Las etiquetas están sólo en `auth`.** `redteam.txt` marca (tiempo, usuario, host origen,
host destino) — etiquetado a nivel de **arista**, que es lo que consume el ADR-2 sin
traducir. `proc` y `flows` entran con `label=0` y cada carga lo dice; propagar la etiqueta
desde los hosts comprometidos sería atribución sin evidencia, y un traductor mal hecho no
falla: entrena mal, en silencio.

**Elegir la franja.** Los 749 positivos van de t=150885 a t=2557047, con la ráfaga más densa
en [700000, 800000) (273 eventos). La franja de arriba, [150000, 170000), trae los 10 del
primer episodio y produce ~330 ventanas de 5 min con paso de 1 min — suficiente para
verificar el pipeline sin que el `report` tarde horas. Para entrenar de verdad conviene la
ráfaga densa, midiendo antes cuántos pares deja el baseline (`--mode seed --dry-run`).

### CSIC — el pilar 4, de punta a punta (T-11)

CSIC tampoco pasa por `seed_backbone.py` ni por `nf_bulk_load.py`: tiene su propio loader,
`entrenamiento/datos/loaders/csic.py`, con los mismos cuatro modos que el de LANL. **No tiene
línea temporal**, así que el corte de baseline es **por fila** (`--seed-rows` / `--offset`),
y **no trae IP de cliente**, así que el loader sintetiza la población de clientes. Las dos
cosas están explicadas en `datasets.md` y en el docstring del módulo; lo que importa acá es
que el `--seed-rows` del seed y el `--offset` de la carga **se emparejen**, y que los tres
flags del reparto (`--clients`, `--attacker-clients`, `--seed`) sean **los mismos** en los
dos pasos. Si no, el seed siembra pares de un cliente y la carga escribe los de otro: todo
sería novedad estructural y el 100 % del `report` sería un artefacto.

```bash
CSV=entrenamiento/datos/raw/csic_database.csv

# 0) seco: el mapeo, el reparto de clientes y las DOS familias de anomalía
python -m entrenamiento.datos.loaders.csic --mode load --path $CSV --offset 20000 --dry-run

# 1) backbone = primeras 20.000 filas (que por el orden del archivo son todas normales)
python -m entrenamiento.datos.loaders.csic --mode seed --path $CSV \
    --seed-rows 20000 --reset-namespace

# 2) carga: franja disjunta. --graph-activity es OBLIGATORIO para ver el incidente
#    en el frontend (la inferencia arma la ventana desde el grafo, ADR-19)
python -m entrenamiento.datos.loaders.csic --mode load --path $CSV \
    --offset 34000 --limit 9000 --minutes 4 --graph-activity --batch 1500

# 3) verificación: ventanas con novedad estructural (> 0 % o la fuga volvió)
python -m entrenamiento.datos.loaders.csic --mode report --datasets csic --window 5m --stride 1m

# 4) sacarlo del grafo cuando ya no se necesita (los eventos quedan en ClickHouse)
python -m entrenamiento.datos.loaders.csic --mode reset --namespace csic
```

**Resultado de la corrida real (sep-2026):**

| | valor |
|---|---|
| backbone del baseline `[0, 20000)` | **448 pares** = 16 clientes × 28 endpoints |
| eventos cargados | 9.000 (7.000 anómalos) |
| plantillas de Drain3 sobre la franja entera | **3.014** |
| `--mode report` | **9 ventanas, 9 con novedad estructural (100,0 %)**, 562 nodos de media |
| alertas | `ip:csic:10.90.0.24` y `.25` (los dos atacantes), score **1.000**, `critical` |
| evidencia | ~430 aristas **`PIDIO`** novedosas cada una · MITRE **T1213** |
| objetos sobre el umbral **sin alerta propia** | **624–814 `url:` por ventana** |

El subgrafo del incidente que dibuja el frontend: **300 nodos** (1 `:Ip:Activo:Host` marcado
`incident` + 299 `:Activo:Url` en `high`) y **327 aristas** — 299 `PIDIO` de actividad y las
**28 `VALIDADO`** que ese cliente tenía en el backbone. Es la adenda del ADR-11 a escala: sin
la regla sujeto/objeto habría 814 alertas `critical` en vez de 2.

> **Las plantillas de Drain3 son el precio de D3, y hay que mirarlas.** NetFlow produce **una**
> plantilla (`raw_message` sintetizado); el payload HTTP real produce **3.014**, contra el tope
> `drain_max_clusters=4096`. Eso es lo que se buscaba —texto de ataque real en vez de una
> línea fabricada— pero deja el margen corto: cargar el archivo entero sin baseline,
> o sumar otro dataset de aplicación, lo desborda. El síntoma sería silencioso (Drain3 empieza
> a fusionar plantillas distintas), así que el número va en el resumen de cada `--dry-run`.

> **Corregido en oct-2026 (A1).** `write_events` ahora manda instantes UTC **con zona**
> (`sinks.utc_aware`), así que una carga desde el host ya no se corre y un evento con offset
> explícito tampoco; verificado contra ClickHouse (12:00 UTC entra como 12:00, no como 15:00)
> y fijado por `tests/test_event_time_utc.py`. Lo de abajo queda como registro de lo que se
> midió mientras el bug estuvo abierto.
>
> **El corrimiento de +3 h muerde también acá.** `write_events` manda un `datetime` naive y
> clickhouse-connect lo localiza en la zona del host, así que una carga **desde el host** entra
> a ClickHouse 3 h en el futuro (pendiente conocido, Fase 20). El grafo no se ve afectado —el
> worker escribe `last_seen = ahora`—, así que la ventana **tiene las aristas pero no las
> features**: todas las columnas de volumen quedan en 0 y sólo sobreviven `novel_edges` y
> `validated_frac`, que salen de Neo4j. Se detecta igual, por novedad estructural, pero la
> medición no es la del modelo completo. Mientras el pendiente siga abierto, para una
> verificación E2E hay que compensar a mano:
>
> ```bash
> FIN=$(python -c "from datetime import*;print((datetime.now(UTC)-timedelta(hours=3)+timedelta(seconds=150)).replace(microsecond=0).isoformat())")
> python -m entrenamiento.datos.loaders.csic --mode load --path $CSV --offset 34000 \
>     --limit 6000 --minutes 4 --rebase-end "$FIN" --graph-activity
> ```
>
> **Medido, y es el dato interesante:** con las features en 0, el modelo le da **0,9661 a los
> 16 clientes por igual** —incluidos los 14 benignos, con `novel_edges = 0` y
> `validated_frac = 1`—; con las features reales, **alerta sólo sobre los 2 atacantes**. Es el
> diagnóstico del ADR-16 (T-24) en su forma más nítida: sobre una ventana uniforme y
> enteramente validada el modelo no sabe decir «acá no está pasando nada».

### Restaurar un checkpoint ya entrenado

La promoción es una fila de `model_registry`, no parte del repo: **una base nueva
arranca sin modelo** y la inferencia cae al baseline heurístico de cold-start. Desde
oct-2026 el servicio `model-init` del compose promueve en cada `up` el checkpoint
de `STGCN_PROMOVER_AL_ARRANCAR` (por defecto `stgcn-t37s-s11.pt`, que está
versionado), con los gates; vacía, no promueve nada. Para servir otro checkpoint
que ya existe en `models/checkpoints/`, sin reentrenar, cambiar esa variable o, a
mano —una promoción a mano dura hasta el próximo `up`, que vuelve a imponer el de
la variable—:

```bash
docker compose run --rm --no-deps inference python -m models.registry \
    --register models/checkpoints/stgcn-t23b-s9.pt --promote
```

La inferencia y `xai-nlg` lo toman en su próxima pasada, sin reiniciar.

Corre **los mismos gates** que el entrenamiento antes de promover. Los nueve
bloqueantes en modo `default` —signo de las cuatro features del diseño, ranking en
red chica, visibilidad parcial por pilar y ranking en los otros tres pilares (§2)—
se evalúan sobre ventanas **sintéticas** deterministas, así que **no
hacen falta los datasets**: un checkpoint restaurado se valida igual que uno
recién entrenado. Los que sí dependen del dataset (`validacion`, `regresion`)
quedan como aviso y se ven en el informe.

`--force-promote` saltea los gates, deja un WARNING y anota
`{"gates_bypassed": true}` en `model_registry.metrics`, para que la decisión
quede auditable en vez de invisible.

### Con datasets v2 (sin columna temporal)

```bash
python -m entrenamiento.datos.seed_backbone --path "$DS" --namespace unsw --seed-rows 300000
python -m entrenamiento.datos.nf_bulk_load --path "$DS" --namespace unsw --dataset unsw \
    --offset 300000 --limit 200000 --synthetic-time --minutes 240 --shuffle
```

`--shuffle` sigue haciendo falta **sólo en v2**: esos datasets vienen agrupados por
tipo de tráfico y sin barajar los ataques caen todos en un tramo de la línea
temporal sintética, dejando la validación sin positivos (F1=0, AUC=nan).

---

## 4. Qué hace `entrenamiento/train.py`

- Construye ventanas etiquetadas desde ClickHouse (`entrenamiento.dataset`).
  **Con el manifiesto vigente (por defecto)**, train y val son los tramos de
  `entrenamiento/splits/split-v3.json` (§2.quinquies) y test no se lee. Sin manifiesto
  (`--no-split-manifest`), el protocolo anterior:
  **split temporal** train/val **dentro de cada dataset** (`_split_por_grupo`,
  §5.quinquies.5 C, con embargo desde oct-2026) — o **validación cruzada** si `--val-datasets` difiere de
  `--train-datasets`, o `--val-pillars` de `--train-pillars` (*leave-one-pillar-out*,
  §5.quater.6). Con varios datasets, las ventanas se construyen
  **por dataset** y se concatenan (cada uno se cargó con su propio rebase; un
  rango fusionado mezclaría testbeds en la misma ventana).
- `STGCN` + **BCE sobre logits con `pos_weight`** (desbalance), Adam,
  `weight_decay`, **early-stopping** sobre la clave `(elegible, PR-AUC, F1)`
  (`_clave_de_seleccion`, §5.quinquies.5 C: primero pasar el gate de red chica,
  después PR-AUC; `--seleccion` cambia la métrica). X normalizada por ventana antes de cada forward; por defecto,
  **submuestreo de subgrafos** (§2), inyección de movimiento lateral (§5), inyección
  de novedad por pilar (§5.quinquies.5 A) y `pillar dropout` (§2.bis).
- Métricas: **P / R / F1 @ `ALERT_THRESHOLD` (0.80)**, **ROC-AUC** y **PR-AUC**
  (esta última si `scikit-learn` está instalado).
- Guarda el mejor checkpoint, **corre los gates**, y sólo entonces registra +
  promueve en `model_registry`. Un checkpoint que no pasa queda en disco sin
  promover, y la inferencia sigue sirviendo el anterior. Lo mismo una corrida **sin época
  elegible** (ninguna pasa la red chica o, con `--seleccion celdas`, todas tienen veto),
  salvo `--force-promote`.

### Parámetros

| Flag | Default | Descripción |
|------|---------|-------------|
| `--window` / `--stride` | `5m` / `1m` | tamaño y paso de la ventana |
| `--epochs` / `--patience` | `30` / `6` | épocas y paciencia de early-stopping |
| `--hidden` | `64` | dimensión oculta del STGCN |
| `--lr` / `--val-frac` | `1e-3` / `0.2` | learning rate y fracción de validación |
| `--start` / `--end` | rango de `events` | acotar el rango temporal; el extremo que falta sale de los eventos y una fecha sin zona es UTC |
| `--split-manifest` | `split-v3.json` | manifiesto de partición; `--no-split-manifest` vuelve al split temporal por dataset |
| `--seleccion` | `pr_auc` | métrica de val que ordena las épocas elegibles: `pr_auc` · `roc_sujetos` (la de `t37s-s11`) · `celdas` (el criterio de `split-v3`) |
| `--pos-weight` | `global` | peso de los positivos: uno para todo train, por `unidad` de ventana o por `organizacion` |
| `--ema-epocas` | `0` | horizonte, en épocas, del promedio exponencial de los pesos que se evalúa y se guarda (0 lo apaga) |
| `--prior` | `ninguno` | `heuristico` suma al logit la cuenta del baseline (ADR-24) |
| `--train-datasets` | train del manifiesto | datasets de entrenamiento (coma); sin manifiesto, todos |
| `--val-datasets` | val del manifiesto | sin manifiesto, si difiere del anterior → **generalización cruzada** |
| `--train-pillars` / `--val-pillars` | — | pilares (`identity,host,network,appdb`); si difieren → ***leave-one-pillar-out*** (§5.quater.6) |
| `--gates` | `default` | `default` (bloquean los nueve de §2) · `strict` (todos) · `off` |
| `--promote-min-f1` | `0.5` | F1 mínimo del gate de validación |
| `--force-promote` | — | promueve saltándose los gates y aunque no haya época elegible |
| `--no-promote` | — | guardar el checkpoint sin registrarlo |
| `--no-subsample` | — | apaga el submuestreo de subgrafos (§2) |
| `--subsample-min` / `--seed` | `10` / `7` | mínimo de nodos del subgrafo y semilla |
| `--mono-weight` / `--mono-margin` | `1.0` / `0.05` | restricción de monotonicidad ADR-2/ADR-4 (§5; 0 la apaga) |
| `--inject-lateral` | `0.5` | prob. de inyectar movimiento lateral sintético por ventana (§5) |
| `--inject-pillar-novelty` | `0.5` | prob. de inyectar novedad estructural en identidad, host o app/DB (§5.quinquies.5 A; 0 la apaga) |
| `--pillar-dropout` | `0.2` | prob. por pilar y ventana de anular su bloque **y** su máscara (ADR-12; 0 la apaga) |
| `--conv` | `gcn` | agregación espacial: `gcn` · `gin` (medida y no adoptada, §5.ter) |
| `--no-relations` | — | adyacencia unión binaria (anterior a T-12) en vez de `Σ_r w_r·Â_r` |
| `--device` | `auto` | `auto` · `cpu` · `cuda` |
| `--out` / `--version` | `models/checkpoints/stgcn-<versión>.pt` / timestamp | ruta del checkpoint y versión registrada |

---

## 5. Resultados de la ejecución real (ago-2026)

> **Histórico (esquema de 7 columnas).** Lo que sigue es cómo se llegó a `v3-tri-sw`,
> servido hasta T-12 y hoy no servible (§2.bis). §5.bis a §5.quinquies son el camino hasta
> `stgcn-t23b-s9` (§5.quinquies.9). El checkpoint servido es **`stgcn-t37s-s11`** (§5.septies.3).

Dos rondas. **Primera ronda**: NF-UNSW-NB15-v3 y NF-CICIDS2018-v3, baseline
temporal al 30 %, ~264 k y ~284 k flujos cargados (tras descartar el tramo de
baseline), ventanas de 5 min / paso 1 min. **Segunda ronda** (más abajo): se suma
NF-ToN-IoT-v3 y se corrige lo que la primera dejó expuesto.

### La fuga estaba ahí, y se corrigió

| | Antes (v2, sin corte) | Ahora (v3, baseline 30 %) |
|---|---|---|
| Backbone sembrado | 268 pares | **131 pares** (sólo el baseline) |
| Ventanas con novedad estructural | **0 %** | **95,7 %** (465 de 486) |

`novel_edges` pasó de ser constante 0 —y por lo tanto ruido— a llevar señal en
casi todas las ventanas. Es el cambio que hacía falta para que el ADR-2 signifique
algo en el entrenamiento.

### El F1 alto era del régimen, no del modelo

| Entrenamiento | Val F1 | `novel_edges` | `validated_frac` | Promovido |
|---|---|---|---|---|
| `unsw` solo | **1.000** | +3.14 ✅ | **+0.02 ❌** | **NO** (gate) |
| `unsw` + `cse-cic` | **0.485** | +9.33 ✅ | −0.019 ✅ | **sí** |

Las dos filas dicen lo mismo desde ángulos distintos:

- Con **un** dataset el modelo llega a **F1 1.000** — y es una alarma, no un logro:
  encontró un atajo casi perfecto (en UNSW-NB15 el tráfico de ataque sale de un
  puñado de IPs, así que la etiqueta por nodo es casi «¿es una de esas IPs?»). Aun
  con ese F1, **leía `validated_frac` al revés sobre datos reales** y el gate lo
  bloqueó.
- Con **dos** regímenes el F1 cae a **0.485**. Ese es el número honesto: ya no hay
  atajo, el modelo tiene que aprender algo que valga en ambas redes. Y los dos
  signos quedan alineados con el diseño.

**Un F1 que baja al agregar datos no es una regresión: es la primera medición
creíble.** Reportar las dos cifras juntas.

### La segunda ronda: del gate a la demo real (los tres datasets)

Con NF-ToN-IoT-v3 cargado (~478 k flujos, 18,6 % ataques; los positivos por nodo
subieron a **30,6 %** y `pos_weight` bajó de ~60 a **2.27** — el «sesgo
aplastado» era en gran parte esto), se iteró **contra los gates**, y cada
iteración expuso un defecto real:

| Run | Cambio | signo | red chica | Demo real (`10.20.1.14`) |
|---|---|---|---|---|
| `v3-tri` | tres datasets, ventanas por dataset | `validated_frac` ❌ | 14/14 ❌ | — |
| `v3-tri-mono` | + restricción de monotonicidad | ✅ ✅ | 9/14 ❌ (margen −2.95) | — |
| `v3-tri-inj` | + inyección de mov. lateral | ✅ ✅ | 9/14 ❌ (−0.28) | — |
| `v3-tri-inj2` | + selección lexicográfica | ✅ ✅ | **1/14 ✅** (gate viejo) | **14/14 ❌** |
| `v3-tri-final` | gate endurecido (atacante sigiloso + señuelo) | ✅ ✅ | 1/14 ✅ (margen +0.006) | 14/14 ❌ |
| **`v3-tri-sw`** | + **camino propio en el GraphConv** | ✅ ✅ | **1/14 ✅ (margen +3.23)** | **1/14 ✅ · score 1.000** |

Los mecanismos, en orden de aparición (todos en `entrenamiento/train.py` / `models/gates.py`):

1. **Restricción de monotonicidad** (`monotonicity_penalty`, `--mono-weight` /
   `--mono-margin`): los testbeds no enseñan el ADR-4 por sí solos (los
   atacantes reutilizan pares ya validados en el baseline), así que el diseño
   entra como término de pérdida: ∂logit/∂`novel_edges` ≥ +margen,
   ∂logit/∂`validated_frac` ≤ −margen. Arregló los signos de forma estable.
2. **Inyección de movimiento lateral sintético** (`inject_lateral_movement`,
   `--inject-lateral`): los NF-* casi no traen el patrón del ADR-2 —un origen
   que barre hacia pares nunca vistos— *etiquetado como tal*. Se inyecta sobre
   ventanas **reales**, con intensidades sorteadas (a veces sigiloso: el volumen
   no puede ser el apoyo), y **sólo el origen** pasa a positivo: sus receptores
   no están comprometidos. Es lo que enseña a distinguir al atacante de sus
   víctimas.
3. **Selección lexicográfica del checkpoint**: el F1 se mide sobre etiquetas NF,
   donde el ataque dominante es el *receptor* — si fuera el único árbitro,
   descartaría justo las épocas que aprenden el patrón lateral. La selección
   exige primero pasar el gate de red chica y recién después compara F1.
4. **El gate se endureció cuando mintió**: `v3-tri-inj2` pasaba el gate viejo
   (atacante con fan-out *ruidoso*) y aun así dejaba al atacante real último —
   el modelo se apoyaba en el volumen. El gate ahora usa un atacante
   **sigiloso** (lo delatan sólo la novedad, el abanico de pares y la falta de
   validación) más un **señuelo** ruidoso 100 % validado que no debe superar al
   atacante. Es la afirmación central de la tesis convertida en test.
5. **Camino propio en el `GraphConv`** (`self_weight=True`, la formulación de
   PyG `x' = W₁·x + W₂·agg`): el diagnóstico sobre la ventana real mostró el
   defecto arquitectónico — con normalización simétrica el nodo pesa
   `1/(grado+1)` en su propio agregado, así que un atacante que barre 9
   víctimas ve su evidencia **diluida 10:1 por las features benignas de sus
   vecinos** (logit aislado del grafo: **+23.3**; dentro del grafo: **−5.8**).
   Cuanto más agresivo el barrido, más se escondía. Con el camino propio, la
   evidencia del nodo llega intacta a la cabeza. El flag viaja en el
   checkpoint; los `.pt` viejos reconstruyen la arquitectura anterior.

**Resultado final (`v3-tri-sw`, promovido):** val F1 0.280 / R 0.401 / ROC-AUC
0.603 sobre etiquetas NF, y sobre la ventana **real** de la demo (regenerada con
`demo_scenario.py`): `10.20.1.14` **primero** con score **1.000**, el backup sin
backbone (`10.20.0.30`) segundo con 0.999 —los dos incidentes del guion, y nada
más cruza el umbral 0.80—, víctimas y hubs validados ≤ 0.35. El runner de
inferencia creó las **2 alertas critical** contra PostgreSQL y el XAI+NLG generó
las explicaciones. La demo del bucle de feedback corre ahora **con el modelo
entrenado**, no con el baseline de cold-start.

**Leer el F1 0.280 con honestidad:** las etiquetas NF de validación están en
tensión parcial con el diseño (allí «ataque» es sobre todo el *receptor* de un
DoS; el modelo ahora también rankea al *origen* de un barrido). El modelo
promovido cambia F1 sobre un régimen NF por cumplimiento del diseño y
transferencia real — y los checkpoints con F1 más alto (0.485, 0.968) fallan
los gates y fallan la demo. Es el mismo argumento de siempre: **la métrica
agregada sola no defiende la tesis; los gates + la demo reproducible, sí.**

## 5.bis Fuga de identidad por feature (T-14, ADR-13)

**Qué mide y por qué existe.** El primer checkpoint dio F1 **1.000** sobre un solo
dataset porque *«en UNSW-NB15 el tráfico de ataque sale de un puñado de IPs, así
que la etiqueta por nodo es casi ¿es una de esas IPs?»*. El id del nodo nunca fue
feature —el modelo es equivariante a permutaciones y desde T-14 hay un test que lo
fija—, así que la identidad no entró por la puerta: entró por una columna que la
correlacionaba. Una columna así tiene una firma medible, **es casi constante para
cada nodo a lo largo del dataset**, y `entrenamiento/identity_leak.py` le pone número:

```
ratio(f) = varianza INTRA-nodo(f) / varianza ENTRE-nodos(f)
```

Es la descomposición de un ANOVA de una vía agrupando por nodo (`ratio = 1/F`),
invariante a escala, sobre las features **crudas** del loader. Sólo entran los
nodos con ≥2 observaciones: uno con una sola tiene varianza intra 0 por
definición y sesgaría el cociente hacia el veredicto que se busca.

```bash
export CLICKHOUSE_HOST=localhost NEO4J_URI=bolt://localhost:7687 \
       REDIS_HOST=localhost POSTGRES_HOST=localhost

# --stride igual a --window: ventanas DISJUNTAS (ver la trampa de abajo)
python -m entrenamiento.identity_leak --datasets lanl-auth --stride 5m --max-windows 40
```

### La trampa del solapamiento, medida

El runbook de entrenamiento usa ventana 5 m con paso 1 m, así que **dos
observaciones consecutivas del mismo nodo comparten el 80 % de sus eventos**: la
varianza intra queda deprimida por construcción y *todo* parece fuga. Medido sobre
`lanl-auth`, el mismo corpus con paso 1 m y con paso 5 m:

| | paso 1 m (solapado) | paso 5 m (disjunto) |
|---|---|---|
| columnas bajo 0,10 | **19 de 29** | **15 de 29** |
| `degree` | 0,001 | 0,002 |
| `local_clustering` | 0,019 | 0,080 |
| `novel_edges` | 0,068 (fuga) | **0,132 (ok)** |
| `validated_frac` | 0,032 (fuga) | **0,209 (ok)** |

El solapamiento infla el veredicto entre 2× y 4×, y **no uniformemente**: las dos
columnas que el diseño quiere que el modelo use (ADR-2 y ADR-4) cruzan el umbral
al medirse limpio, y las estructurales no. **El número que vale es el disjunto**;
el umbral 0,10 es un corte de lectura, no un veredicto — lo que informa es el
orden.

### El resultado (lanl-auth, 40 ventanas disjuntas, 11.656 nodos, 62.405 obs)

| ratio | columna | | ratio | columna |
|---|---|---|---|---|
| **0,002** | `degree` | | 0,067 | `mask_network` |
| **0,003** | `k_core` | | 0,076 | `p1_auth_events` |
| 0,004 | `in_flows` | | **0,080** | `local_clustering` |
| 0,005 | `total_events` | | 0,083 | `p2_exec_events` |
| 0,010 | `out_bytes_log` | | 0,088 | `p2_distinct_binaries` |
| 0,014 | `p3_flow_events` | | 0,132 | `novel_edges` · `p1_novel_auth` |
| 0,015 | `p3_distinct_ports` | | 0,135 | `mask_host` |
| 0,039 | `distinct_peers` | | 0,209 | `validated_frac` |
| 0,062 | `p1_auth_targets` · `out_flows` | | — | 10 constantes (sin señal) |

**Las dos features que T-14 agregó son la advertencia, no el logro.** El ADR-13
las pide explícitas para que el rol estructural se aprenda como rol; la medición
dice que en una red estable **`degree` y `k_core` son las dos columnas más
determinadas por el nodo de todo el esquema** — entre 30 y 100 veces más que
`novel_edges`. En una topología que no cambia, la estructura de un activo *es* su
huella. Eso no las invalida, pero fija cómo hay que leerlas: **una feature
estructural sólo sirve si el modelo ve topologías distintas**, y quien la defienda
tiene que hacerlo con el *leave-one-dataset-out*, nunca con este reporte solo.

### Por pilar (paso 1 m; comparables entre sí, no con la tabla de arriba)

| columna | lanl-auth (P1) | lanl-proc (P2) | lanl-flows (P3) | csic (P4) |
|---|---|---|---|---|
| `degree` | 0,001 | 0,001 | 0,002 | 0,066 |
| `k_core` | 0,001 | 0,005 | 0,001 | **0,000** |
| `local_clustering` | 0,019 | 0,012 | 0,041 | **sin señal** |
| `validated_frac` | 0,032 | 0,033 | 0,048 | 0,001 |

Dos lecturas que sólo aparecen mirando la fila completa:

- **`local_clustering` no existe en el pilar 4.** El grafo de CSIC es
  `cliente → endpoint`: **bipartito**, y un grafo bipartito no tiene triángulos,
  así que el coeficiente es 0 en todos los nodos por construcción. Verificado
  sobre una ventana real de 612 nodos (16 clientes, 596 URLs): `min = max = 0`,
  un único valor distinto. No es un bug ni un dataset pobre — es una propiedad del
  pilar, y significa que **P4 aporta cero gradiente a esa columna**. Vale saberlo
  antes de interpretar su peso en el modelo.
- **`k_core` en CSIC da 0,000, el peor de toda la medición.** En esa misma ventana
  los 16 clientes valen **todos 16** y las URLs valen 1 o 2 — salvo las que piden
  los 16 clientes, que también llegan a 16. No es una separación perfecta cliente/
  endpoint, pero sí es una columna que reparte los nodos en dos o tres valores
  fijos y **no cambia entre ventanas**: codifica posición en la topología, no
  comportamiento. Es el caso de libro de «identificador disfrazado de feature
  estructural».

> **Preliminar, y hay que decirlo.** Es una franja acotada (40 ventanas por
> dataset, `--max-windows`) sobre lo que había cargado entonces, sin checkpoint
> multipilar servible (hoy lo hay: `t37s-s11`). **T-23 no repitió la medición**, así
> que sigue siendo preliminar; cuando se rehaga, sobre ventanas disjuntas y con el
> filtro de dataset ya cerrado (abajo).
>
> **Y arrastraba un desajuste que NO era de este reporte (cerrado en T-23,
> §5.quater.1):** `fetch_activity_ch` filtraba por `dataset` y `fetch_node_features`
> **no** (no recibía el argumento). Con LANL, cuyas tres fuentes comparten
> identidades y origen temporal, una corrida `--datasets lanl-auth` recibía igual
> las features de `lanl-proc` y `lanl-flows` — verificado: en una ventana de 1.884
> nodos, 72 celdas traían `seen_host` y 96 `seen_network`. Era lo que explicaba que
> `mask_network` y `mask_host` tuvieran varianza en una ventana que la actividad
> declaraba como sólo de identidad, y tocaba de lleno al *leave-one-pillar-out* de
> T-23, que por eso lo cerró primero.

## 5.ter `conv="gcn"` contra `conv="gin"` (T-15, ADR-13)

**Veredicto: se queda `gcn`.** `gin` no cumple ninguna de las dos condiciones del
criterio de adopción: no pasa los gates bloqueantes y **no** mejora el margen del gate
de red chica — lo empeora 5,6× (+2,28 contra +12,80 de media). El código de `gin` queda
en el repo, medido y con sus tests: el ADR-13 pedía *probar* la agregación inyectiva y
adoptarla **sólo si el número la respalda**, y el número no la respalda.

### Qué se comparó y por qué así

Dos brazos idénticos salvo `--conv`, **tres semillas cada uno**. Las tres semillas no
son prolijidad: el criterio es el margen de un gate sobre **una** ventana sintética, y
antes de atribuirle una diferencia a la arquitectura hay que saber cuánto se mueve ese
margen entre corridas que no cambian nada.

> **`--seed` no sembraba la inicialización del modelo**, sólo el generador de las
> augmentaciones. Los pesos salían del RNG global sin sembrar, así que dos corridas con
> los mismos argumentos daban checkpoints distintos. Corregido en T-15
> (`train.py`: `torch.manual_seed(args.seed)` antes de construir el modelo). Sin eso
> «gin mejora el margen» no se puede distinguir de «esta corrida tuvo suerte» — y como
> se ve abajo, la suerte vale más que la arquitectura.

```bash
python -m entrenamiento.train --train-datasets <corpus> \
    --window 5m --stride 5m --epochs 30 --patience 6 --seed {7,8,9} \
    --pillar-dropout 0.2 --conv {gcn,gin} --no-promote
```

Ventanas **disjuntas** (`--stride` = `--window`): con el paso de 1 m dos ventanas
consecutivas comparten el 80 % de sus eventos, la trampa que §5.bis midió.

**Dos corpus, y el segundo no estaba en el plan.** El primero (**A**: LANL + CSIC) es el
multipilar puro, y resultó no servir para medir: el split temporal deja **CSIC entero en
validación** —sus 3 ventanas son un día posterior a las 201 de LANL— y el entrenamiento
se queda con **18 positivos en 180.287 nodos**, `pos_weight = 10.015`. Con ese peso la
pérdida empuja los logits de los positivos a las centenas, y el margen del gate deja de
medir ranking para medir **escala**. El segundo (**B**: los siete datasets, con NF-\*
aportando prevalencia real) baja `pos_weight` a **104** con 1.774 positivos. **La
decisión se toma sobre B.**

Por eso se reporta también `margen/sd`: el margen dividido por el desvío de los logits de
esa misma ventana. Es la misma pregunta —¿cuánto se despega el atacante?— medida con la
vara de la corrida, y es lo único comparable entre modelos de escalas distintas.

### Corpus B — los siete datasets (la corrida que decide)

`unsw,cse-cic,ton-iot,lanl-auth,lanl-proc,lanl-flows,csic` · 323 ventanas (258 train /
65 val) · 1.774 positivos · `pos_weight` 104,17

| semilla | conv | margen red chica | margen/sd | puesto | margen pilar | signos | val F1 | PR-AUC |
|---|---|---|---|---|---|---|---|---|
| 7 | `gcn` | **+15,83** | 2,38 | 1/14 | +13,67 | 3 de 4 | 0,005 | 0,080 |
| 8 | `gcn` | **+6,63** | 0,44 | 1/14 | +3,37 | 3 de 4 | 0,067 | 0,630 |
| 9 | `gcn` | **+15,95** | 1,29 | 1/14 | +8,08 | 3 de 4 | 0,943 | 0,392 |
| 7 | `gin` | **+3,37** | 1,96 | 1/14 | +3,75 | 2 de 4 | 0,951 | 0,883 |
| 8 | `gin` | **+2,90** | 2,18 | 1/14 | +3,90 | 1 de 4 | 0,846 | 0,675 |
| 9 | `gin` | **+0,57** | 1,10 | 1/14 | +3,25 | 2 de 4 | 0,952 | 0,834 |
| | **`gcn`** | **+12,80** [6,6 · 16,0] | 1,37 [0,44 · 2,38] | 1/14 siempre | +8,37 | — | — | — |
| | **`gin`** | **+2,28** [0,6 · 3,4] | 1,75 [1,10 · 2,18] | 1/14 siempre | +3,63 | — | — | — |

### Corpus A — LANL + CSIC (el que el plan pedía; no sirve para decidir)

204 ventanas (163 / 41) · **18 positivos** · `pos_weight` 10.014,94

| | margen red chica | margen/sd | margen pilar | val F1 |
|---|---|---|---|---|
| `gcn` | **+193,22** [23,3 · 522,6] | 2,24 [1,04 · 3,51] | +356,19 | 0,041 – 0,122 |
| `gin` | **+1,98** [1,2 · 3,4] | 1,96 [1,22 · 2,63] | +3,19 | 0,524 – 0,780 |

**Dos corridas `gcn` que sólo difieren en la semilla dan +23,3 y +522,6.** Un factor 22
dentro de la misma arquitectura. Es la medida de cuánto vale el margen crudo como
criterio cuando la clase positiva casi no existe: no describe al modelo, describe a la
inicialización multiplicada por `pos_weight`.

### Cómo se aplica el criterio, sin negociar

El ADR-13 pide dos cosas y `gin` no cumple ninguna:

1. **Pasar los gates bloqueantes.** No los pasa: `gate_feature_sign` falla en las tres
   semillas (2 o 3 de 4 features). Peor que fallar por poco — con `gin`,
   `p2_novel_binaries` sale **invertida** (Δ logit −0,057 en la semilla 7): el ADR-2
   aplicado al pilar 2 al revés, que es exactamente el modo de fallo que los gates
   existen para cazar.
2. **Mejorar el margen de red chica.** Lo empeora: +2,28 contra +12,80. En `margen/sd`
   da vuelta el orden (1,75 contra 1,37), pero los rangos se solapan casi por completo
   ([1,10 · 2,18] contra [0,44 · 2,38]) con n=3: no alcanza para llamarlo mejora, y el
   criterio dice que **en empate se queda `gcn`**.

**Lo que hay que anotar igual, porque es información y no ruido:** `gin` gana en todo lo
que no es el criterio. Val F1 0,85–0,95 contra 0,005–0,94, PR-AUC 0,67–0,88 contra
0,08–0,63, y una estabilidad entre semillas mucho mayor (margen de pilar +3,25…+3,90
contra +3,37…+13,67). Si la comparación se rehace en T-23 sobre un corpus sano, **vale
la pena volver a medirla** — pero se decide con el número que el ADR nombra, no con el
que conviene.

### El hallazgo que invalida a los dos brazos, y que no es de T-15

**`p1_failed_logins` es idénticamente 0 en todo el corpus cargado.** `gate_feature_sign`
lo dice sin ambigüedad en las 12 corridas: *«el modelo es INSENSIBLE a la feature
(Δ logit medio +0.00000)»*. La causa, verificada en ClickHouse:

```sql
SELECT countIf(outcome='failure'), countIf(outcome='unknown')
FROM siem.events WHERE pillar='identity';
--  0  ·  169.869
```

Las 169.869 filas de `lanl-auth` tienen `outcome='unknown'`, y
`fetch_node_features` calcula la feature como
`countIf(pillar='identity' AND outcome='failure')`. El loader **sí** traduce el
`Success/Fail` de LANL (`lanl.py:304`) y el sink **sí** escribe la columna
(`sinks.py:113`): lo que pasó es que la carga es anterior a la migración 04, y las filas
previas quedan en `'unknown'` — que es lo que `entrenamiento/training.md` §2.bis ya advertía, con
la advertencia cumplida.

**Consecuencia para T-23: sin ese `outcome`, el bloque del pilar 1 entra al entrenamiento
sin señal y ningún checkpoint puede pasar el gate de signo** — ni con `gcn` ni con `gin`.
No se arregló en T-15 porque es del loader (T-10) y de la secuencia de carga, no de la
arquitectura.

**Reparado el 22-sep-2026, sin recargar.** `raw_message` conserva el valor original de LANL
(`lanl auth type=… orientation=LogOn outcome=Success`), que es la misma cadena de la que el
loader deriva las dos columnas, así que una mutación las reconstruye con el mismo mapeo
(`_resultado` para `outcome`, `_norm(orientation).lower()` para `action`) sin volver a pasar
170k eventos por el pipeline y sin tocar `event_id`, etiquetas ni grafo:

```bash
docker compose exec -T clickhouse clickhouse-client --multiquery \
    < db/clickhouse/repairs/2026-09-22_lanl_auth_outcome.sql
```

Tarda menos de un segundo, es idempotente (sólo toca filas que siguen en `'unknown'`; la
segunda pasada no cambia nada) y vive en `repairs/` porque el entrypoint de ClickHouse
ignora los subdirectorios de `initdb.d`: no es una migración y no corre sola en un volumen
nuevo. Medido antes y después, con el mismo `fetch_node_features` que usa `build_samples`:

| | antes | después |
|---|---|---|
| `outcome='failure'` en `lanl-auth` | 0 | **849** (= `raw_message LIKE '%outcome=Fail%'`) |
| `outcome='success'` · `'unknown'` · filas inconsistentes con el raw | 0 · 169.869 · — | 169.020 · 0 · **0** |
| `Σ p1_failed_logins`, ventana 04:35–04:40 (la de más fallos) | 0 | **23** en 18 celdas |
| `Σ p1_failed_logins`, franja entera en 67 ventanas disjuntas de 5 min | 0 | **849** en 778 celdas |

`lanl-proc` y `lanl-flows` no se tocaron: su `outcome` es `'unknown'` también en el loader.
Un dato que T-23 va a querer: **los 10 positivos de red team de la franja no tienen ningún
fallo** (`label=1 AND outcome='failure'` = 0). En este episodio la señal del pilar 1 es la
arista nueva, no el login fallido, y `p1_failed_logins` aporta ruido de fondo (511 de los
849 fallos son `tgt`, 209 `logon`, 129 `tgs`), no separación de clase.

## 5.quater T-23 (1ª pasada) — el primer entrenamiento multipilar

> **Superado por §5.quinquies (misma fecha):** el diagnóstico de por qué los dos
> promovibles rompían la demo, la corrección y el checkpoint que finalmente se promovió
> (`t23b-s9`). Esta sección queda como registro de la medición original.

**Veredicto: ninguno de los once checkpoints se promovió, y el motivo es el resultado de la
tarea.** Dos de ellos pasan los **seis gates bloqueantes** —incluido el de signo **4 de 4 por
primera vez en la historia del proyecto**— y **los dos rompen la demo**. La inferencia sigue
con el baseline determinista de cold-start.

No es un empate técnico ni un problema de semilla. Sobre la ventana viva de la demo —43 nodos,
104 aristas, 24 novedosas, los cuatro pilares prendidos, tres ataques adentro— **el baseline
gana a los dos checkpoints entrenados, en ranking y en umbral**:

| motor | nodos sobre el umbral 0,80 | los tres nodos atacados | top-1 |
|---|---|---|---|
| **baseline de cold-start** | **19 / 43** | los tres en **1,0000**, primeros | 1,0000 · `10.20.1.12` |
| `t23-p-s7` | **0 / 43** | ninguno cruza | **0,3299** · `url:demo:/admin/config` |
| `t23-p-s8` | 10 / 43 | sólo `10.20.1.12` | 1,0000 · `10.20.1.12`, con seis `url:` en 0,9982 |

El checkpoint que gana **todos** los criterios de ranking del repo (margen del gate de red
chica +16,760, margen/sd 2,55, ROC-AUC 0,982, PR-AUC 0,546) es el que puntúa **0,33 a una
ventana con tres ataques**, y su nodo más alto es un objeto `url:`, no un atacante. Es el
ADR-16 medido sobre la escena de la defensa, y es lo que T-24 tiene que resolver.

Esta pasada es **diagnóstica** y cumplió su función. Lo que entrega es el instrumento de
medición (`--train-pillars` / `--val-pillars` y el *leave-one-pillar-out*), la medición, y la
razón por la que todavía no hay nada que promover.

### 5.quater.1 El cambio de código

Tres decisiones que el encargo no explicitaba:

- **El pilar filtra dentro de la ventana; el dataset la parte.** La regla de siempre («una
  ventana = una red») no se toca: cada dataset se cargó con su propio rebase temporal, así
  que un rango fusionado mezclaría testbeds. Dentro de LANL, en cambio, una ventana mezcla
  `auth`/`proc`/`flows` legítimamente — comparten identidades, que es la razón de haberlo
  elegido. Con `--train-pillars` y sin `--train-datasets`, los datasets se resuelven desde
  ClickHouse (`dataset.datasets_for_pillars`) y se vuelve al bucle por dataset.

  > **Corrección (oct-2026, ADR-23).** «Dentro de LANL una ventana mezcla auth/proc/flows»
  > describe la intención, no lo que hacía el código: con
  > `--train-datasets ...,lanl-auth,lanl-proc,lanl-flows,...` el bucle de `_muestras` arma
  > **una ventana por dataset**, así que los tres pilares de LANL nunca se vieron juntos en una
  > ventana de entrenamiento y cada nodo de LANL tuvo una sola máscara prendida. Medido, y con
  > sus consecuencias sobre la causa 5, en el ADR-23 (`entrenamiento.mask_leak`).

- **El filtro tiene que llegar a `fetch_node_features`, y no llegaba.** Esa función no
  filtraba por nada: el *leave-one-pillar-out* habría armado las aristas de un pilar y las
  features de los cuatro — un modelo «sin» el pilar que lo sigue leyendo entero, que sale bien
  por la razón equivocada. Se cerró junto con la misma fuga en la dimensión del dataset: con
  `--train-datasets lanl-auth`, las features del nodo contaban además los eventos de
  `lanl-proc` y `lanl-flows`, que comparten identidad y franja. **Los números de §5.ter (T-15)
  se midieron con esa fuga abierta.**
- **El `dataset` vacío queda fuera de la expansión.** Son el tráfico vivo y el de la demo.
  Entrenar sobre ellos haría que `demo/demo_defensa.py --escena ciclo` —el criterio de cierre de
  toda tarea— se apruebe por memorización. El que lo quiera lo nombra a mano.

Un typo en `--train-pillars` **levanta**: filtrar por un valor que la columna nunca tiene
produce cero ventanas, y «no se generaron muestras» se lee como «faltan datos».

### 5.quater.2 Corpus y configuración

Los mismos siete datasets de T-15 corpus B, con `pos_weight` 104,17 sobre 1.774 positivos —
idéntico a T-15, así que los dos son comparables.

| dataset | pilar | ventanas | con novedad estructural |
|---|---|---|---|
| `unsw` | network | 99 | 97 (98,0 %) |
| `cse-cic` | network | 18 | 18 (100 %) |
| `ton-iot` | network | 2 | 2 (100 %) |
| `lanl-auth` | identity | 67 | 67 (100 %) |
| `lanl-proc` | host | 67 | 65 (97,0 %) |
| `lanl-flows` | network | 67 | 67 (100 %) |
| `csic` | appdb | 3 | 2 (66,7 %) |
| **total** | | **323** | **318 (98,5 %)** |

```bash
python -m entrenamiento.train --window 5m --stride 5m --epochs 30 --patience 6 \
    --pillar-dropout 0.2 --conv gcn --no-promote --seed 7 \
    --train-datasets unsw,cse-cic,ton-iot,lanl-auth,lanl-proc,lanl-flows,csic   # brazo promovible

python -m entrenamiento.train ... --train-pillars network                              # intra-pilar
python -m entrenamiento.train ... --train-pillars identity,host,appdb --val-pillars network   # LOPO
```

Ventanas **disjuntas** (`--stride` = `--window`), por lo que §5.bis midió: con paso de 1 m dos
ventanas consecutivas comparten el 80 % de sus eventos. Once corridas, ~1 h en CPU.

### 5.quater.3 Brazo promovible — tres semillas, los cuatro pilares

323 ventanas (258 train / 65 val) · 1.774 positivos · `pos_weight` 104,17

| semilla | margen red chica | margen/sd | margen pilar | signos | val F1 | ROC-AUC | PR-AUC | gates | demo |
|---|---|---|---|---|---|---|---|---|---|
| 7 | **+16,760** | **2,55** | +15,356 | **4 de 4** | 0,005 | **0,982** | 0,546 | pasa | **4 de 18 ✕** |
| 8 | +8,384 | 1,36 | +11,834 | **4 de 4** | 0,290 | 0,959 | 0,211 | pasa | **3 de 20 ✕** |
| 9 | +8,332 | 0,53 | +2,749 | 3 de 4 | **0,839** | 0,986 | **0,620** | **BLOQUEADO** | — |

**El gate de signo pasa 4 de 4 por primera vez**, y es el efecto directo de la reparación de
`outcome` (§5.ter): `p1_failed_logins` da Δ logit **+1,8454** donde en las 12 corridas de T-15
daba +0,00000 («el modelo es INSENSIBLE a la feature»). El margen de red chica **+16,760** es
el mejor registrado para esta arquitectura — T-15 midió +12,80 de media y +15,83 en su mejor
corrida.

**El mejor F1 es el que los gates rechazan.** La semilla 9 aprende `p2_novel_binaries`
**invertida** (Δ logit −8,97: «este host nunca había ejecutado este binario» *baja* el riesgo)
y llega a val F1 0,839 igual. Es el ADR-2 aplicado al pilar 2 al revés, y es la tercera vez que
pasa en este proyecto: antes con F1 0,968 y con F1 1,000. La selección lexicográfica no se
negocia.

### 5.quater.4 Y la demo rechaza a las dos que los gates aceptan

`demo/demo_defensa.py --escena ciclo`, con cada checkpoint promovido y la inferencia reiniciada:

| | semilla 7 | semilla 8 |
|---|---|---|
| red: `fp` · `tp` · `replay` | **todos ✓** | **todos ✓** |
| P1 identidad (`usuario:demo:u.soporte`) | ✕ no alerta | ✕ no alerta |
| P2 host (`10.20.1.17`) | ✕ no alerta | ✕ no alerta |
| P4 app/DB (`10.20.1.12`) | ✕ no alerta | ✓ |
| `replay-p` | ✕ | ✕ |
| veredicto | **4 de 18 sin cumplir** | **3 de 20 sin cumplir** |

*(El total varía porque los criterios dependientes —evidencia, XAI, firma del veredicto— se
saltan cuando la alerta no sale. Con el baseline el ensayo cierra en 27/27.)*

**Los tres actos de pilares tienen la evidencia servida en bandeja** y ninguno de los dos
modelos la usa: el diagnóstico de la propia demo informa «novedad estructural: 8 de 8 pares»
en los tres, y la ventana que vio la inferencia es
`nodos=43 aristas=104 novedosas=24 pilares=identity,host,network,appdb`. Sobre esa misma
ventana, los scores están en la tabla del encabezado.

**Dos conclusiones, y la segunda no estaba prevista:**

1. **El problema es de escala absoluta, no de orden** — el ADR-16 tal cual. Los seis gates del
   repo miden **ranking** («¿el atacante queda primero?», «¿perturbar la feature mueve el logit
   en el sentido correcto?»); el umbral de alerta es **absoluto** (0,80) y nada en el pipeline
   concilia las dos cosas. Entre dos checkpoints que pasan todos los gates, el que ordena mejor
   es el que no puede alertar.
2. **Los dos gates de ranking corren sobre una ventana sintética del pilar de RED.**
   `gate_small_graph_ranking` y `gate_pillar_dropout` usan `lateral_movement_window()`, que
   monta un barrido lateral por `CONECTO`. Ninguno de los dos ejerce un ataque de identidad, de
   host ni de aplicación. Por eso un checkpoint puede pasarlos con margen +16,76 y quedar por
   debajo del baseline justo en el escenario multipilar, que es del que trata la tesis. **Es un
   hueco de la batería de gates, no de estos checkpoints.**

### 5.quater.5 Intra-pilar — y por qué tres de los cuatro no son medibles

| pilar | dataset(s) | ventanas (train/val) | nodos-ventana de train | positivos | `pos_weight` | val F1 | ROC-AUC | PR-AUC |
|---|---|---|---|---|---|---|---|---|
| P1 identity | `lanl-auth` | 67 (53/14) | 88.844 | 18 (0,020 %) | 4.934,78 | 0,000 | **n/d** | **n/d** |
| P2 host | `lanl-proc` | 67 (53/14) | 36.821 | **0** | 36.821,00 | 0,000 | **n/d** | **n/d** |
| P3 network | 4 datasets | 186 (148/38) | 59.190 | 1.756 (2,97 %) | 32,71 | 0,000 | **n/d** | **n/d** |
| P4 appdb | `csic` | 3 (2/1) | 656 | 578 (**88,1 %**) | 0,13 | 0,000 | 0,994 | **1,000** |

**Los `n/d` son del corpus, no del modelo, y cada uno por un motivo distinto:**

- **P2 no tiene un solo positivo.** Las etiquetas de LANL viven únicamente en `auth`
  (`redteam.txt`); `proc` y `flows` entran con `label=0`. No hay F1 que medir y no lo va a
  haber sin Mordor (T-20).
- **P1 tiene 18 positivos por nodo-ventana y los 18 caen en el tramo de entrenamiento.** El
  episodio de red team está al principio de la franja cargada, y el split temporal manda el
  último 20 % a validación: la validación queda sin una sola clase positiva.
- **P3 sí tiene 1.756 positivos, y también se queda sin ninguno en validación.** Los cuatro
  datasets de red se cargaron con rebases distintos: ordenadas por tiempo, las últimas 38
  ventanas son todas de `lanl-flows`, que tiene 0 positivos. **Es la misma trampa que T-15
  encontró en el corpus A** («el split temporal deja CSIC entero en validación»), ahora sobre
  el pilar de red. `temporal_split` y la concatenación por dataset no se llevan bien, y la 2ª
  pasada tiene que resolverlo — por ejemplo partiendo *dentro* de cada dataset.
- **P4 es el caso opuesto y el más instructivo:** PR-AUC **0,9998** con F1 **0,000**. El
  modelo ordena CSIC perfecto y **ningún nodo cruza el umbral de 0,80**. Ranking impecable,
  calibración nula: el mismo diagnóstico de §5.quater.4, ahora sin la demo de por medio.

**Y el checkpoint intra-appdb no sirve para nada más:** queda **14/14** en el gate de red chica
con margen **−0,008**, y falla los cuatro signos. Un modelo entrenado sobre un solo pilar de
aplicación rankea su dataset perfecto y **no sabe nada de movimiento lateral**. Es el argumento
del plan multipilar convertido en número.

### 5.quater.6 *Leave-one-pillar-out* — la medición que importa

Entrenar sin el pilar, medir en el pilar. La pregunta es «¿aprendió anomalía o aprendió un
pilar?».

| pilar dejado afuera | train (ventanas) | val (ventanas) | `pos_weight` train | val F1 | ROC-AUC | PR-AUC | margen red chica | signos |
|---|---|---|---|---|---|---|---|---|
| P1 identity | 256 | 67 | 43,71 | 0,003 | 0,741 | 0,011 | +12,477 | 2 de 4 |
| P2 host | 256 | 67 | 64,25 | 0,000 | **n/d** | **n/d** | +8,652 | 3 de 4 |
| P3 network | 137 | 186 | 111,17 | 0,125 | 0,782 | 0,052 | +16,153 | 3 de 4 |
| P4 appdb | 320 | 3 | 140,82 | **0,982** | 0,993 | **0,999** | +13,200 | 3 de 4 |

**El 0,982 de P4 es el número trivial, no un hallazgo.** La validación son 3 ventanas de CSIC
donde **578 de 656 nodos-ventana son positivos (88 %)**; un clasificador que responda «todo es
ataque» saca F1 0,94 ahí. El modelo entrenado con `pos_weight` 140 sobre un corpus con 0,7 %
de positivos hace exactamente eso: P = 1,000 y R = 0,965. Sumale que el loader de CSIC
**sintetiza** la identidad del cliente y que sólo 2 de los 16 atacan, de modo que la identidad
correlaciona con la etiqueta (ya declarado en T-11). El aviso escrito de antemano —«si el F1
sube, sospechar de una fuga antes de festejar»— se cumplió en la primera medición.

**Las cifras que sí informan son las otras dos:** sacar identidad deja **ROC-AUC 0,741** y
sacar red, **0,782**. Muy por encima del azar y muy por debajo de lo intra-pilar: el modelo
transfiere *algo* entre pilares —que es la afirmación central del ADR-11— pero no lo
suficiente para sostener un pilar que nunca vio.

### 5.quater.7 `p2_novel_binaries` es la feature frágil del esquema

`gate_feature_sign` la rechaza en **8 de las 11 corridas**: las cuatro del LOPO, tres de las
cuatro intra-pilar y la semilla 9 del brazo promovible. Sólo las dos corridas que ven los
cuatro pilares a la vez la sostienen, y en la semilla 7 lo hace con el Δ logit más chico de
las cuatro features (+0,130 contra +3,500 de `novel_edges`).

El motivo es el mismo `n/d` de §5.quater.5: **`lanl-proc` no tiene un solo positivo**, así que
ninguna corrida ve un ejemplo etiquetado en el que un binario nuevo importe. El sentido de la
feature lo sostiene la penalización de monotonicidad y la redundancia con `novel_edges`, no la
evidencia. Es el argumento cuantitativo para Mordor (T-20), y hay que decirlo así en la
defensa.

### 5.quater.8 Estado en que queda el repo, y qué hereda T-24

- **`model_registry`:** `v3-tri-sw` vuelve a estar `promoted`, como antes de esta tarea. La
  inferencia lo rechaza por esquema (ADR-12) y sirve el baseline de cold-start; `/settings`
  lo dice, con el motivo (T-26). `t23-p-s7` y `t23-p-s8` quedan **registrados sin promover**:
  el registro es la traza de qué se entrenó.
- **Los once `.pt` quedan en `models/checkpoints/`.** T-24 no necesita promover nada para
  medir: `STGCN_CHECKPOINT=models/checkpoints/stgcn-t23-p-s7.pt` le gana al registro en
  `scoring.load_model_status`, así que su Paso 1 se corre con el modelo servido y la demo
  queda intacta.
- **Línea de base para la condición de promoción de T-24:** margen del gate de red chica
  **+16,760** (`t23-p-s7`, misma fixture). Y **una segunda condición que la medición de acá
  agrega**: sobre la ventana multipilar de la demo, el checkpoint tiene que poner a los tres
  nodos atacados por encima de los objetos `url:`/`proceso:` **y** sobre 0,80 — que es lo que
  el baseline hace hoy y ningún entrenado hace.
- **Lo que esta pasada NO mide:** la atribución media de `novel_edges` sobre alertas reales
  (Bloque 7, T-16…T-18 — y sigue sin modelo servido por defecto, así que hay que usar
  `STGCN_CHECKPOINT`), alertas/día cada 1000 activos (T-25) y la tabla de
  resultados por pilar, que es de la 2ª pasada.

## 5.quinquies T-23 (1ª pasada, bis) — por qué el STGCN entrenado perdía contra el baseline, y la corrección

**El diagnóstico se hizo con dos experimentos de sólo lectura** sobre la ventana viva de la
última escena de pilares (`[05:31:30, 05:36:30) UTC` del 23-sep, 43 nodos, los cuatro
pilares, tres ataques): el volcado de features nodo a nodo y una perturbación por pilar de
los tres atacantes. Ninguna de las causas de abajo es hipótesis.

### 5.quinquies.1 Causa 1 — la novedad se aprendió **por columna de pilar**, y sólo donde hubo etiquetas

La feature cross-pilar `novel_edges` **no** lleva al nodo; lo lleva la columna de novedad de
su pilar, y esa columna sólo tiene peso donde el corpus tuvo positivos.

Perturbación sobre `t23-p-s7` (logits, ventana viva):

| nodo | features | logit → score · puesto |
|---|---|---|
| `10.20.1.17` (P2: 8 binarios nuevos, `validated_frac` 0,47) | tal cual | **−13,3 → 0,0000 · 18/43** |
| ídem | `+4 p2_novel_binaries`, `+4 novel_edges` | −13,5 (no se mueve) |
| ídem | **la misma novedad movida a P3** (`p2→0`, `p3_novel_peers=8`) | **+3,55 → 0,972 · 2/43** |
| `usuario:demo:u.soporte` (P1) | reconstruida pre-veredicto (`novel 8`, `p1_novel_auth 8`, `validated 0`) | **−18,1 → 0,0000 · 30/43** |
| ídem | la misma novedad movida a P3 | **+3,06 → 0,955 · 2/43** |
| `10.20.1.12` (P4: 8 endpoints nuevos) | tal cual | **+4,9 → 0,993 · 1/43** |
| ídem | la misma novedad movida a P2 | +0,22 → 0,55 |

Mismo nodo, misma cantidad de aristas novedosas, distinta columna: de 0,0000 a 0,97. El
mapa coincide uno a uno con las etiquetas del corpus y con la demo:

| pilar | positivos en el corpus | además lo enseñaba | demo (1ª pasada) |
|---|---|---|---|
| P3 red | 114.816 eventos (NF-\*) | `inject_lateral_movement` (`p3_novel_peers`, `mask_network`, canal `CONECTO`) | ✓ fp/tp/replay |
| P4 app | 11.000 eventos (CSIC) | — | ✓ (s8) · borderline (s7) |
| P1 identidad | **10 eventos → 18 nodos-ventana** en 88.844 | — | ✗ |
| P2 host | **0** | — | ✗ |

Lo único que sostenía el signo de P1/P2 era el gate: `p2_novel_binaries` pasaba en s7 con
Δ **+0,130** —el más chico de las cuatro features— y sobre la ventana real ese peso vale
cero. `monotonicity_penalty` ponía un piso de 0,05 sólo a `novel_edges` y `validated_frac`:
un piso en la cross-pilar no es una palanca, y por eso `+4 novel_edges` deja al host en
−13,5.

**No es la relativización del ADR-16.** P3 usa el mismo z-score por ventana y funciona: el
modelo sí sabe decir «acá pasa algo» en el pilar que aprendió (`10.20.1.12` → 0,993; la
escena `tp` pasa). T-24 conserva su pregunta, pero la falla de la 1ª pasada no es evidencia
a su favor.

### 5.quinquies.2 Causa 2 — los objetos entraban como positivos

`dataset.fetch_attack_nodes` marcaba **los dos extremos** de todo evento `label=1`. En CSIC
los 11.000 eventos anómalos son `src=ip` (cliente) → `dst=url` (objeto): los 1.643 endpoints
eran positivos en el entrenamiento. Resultado: s8 daba **0,998** a seis `url:demo:/…` y s7
los ponía top-1. No producen alertas —`select_alerts` los omite por `graph.is_subject`—,
pero el modelo gastaba su capacidad de P4 en «el objeto pedido es el ataque», y el F1 de
validación (que era CSIC, causa 3) lo premiaba.

### 5.quinquies.3 Causa 3 — la selección de época medía CSIC

`temporal_split` ordenaba las 323 ventanas por `window_start` y mandaba el último 20 % a
validación: **3 ventanas de CSIC + 62 de LANL tardías con 0 positivos**. Registro de s7:
`tp 4 · fp 341 · fn 1398 · tn 64786` → el F1 de validación era el F1 sobre CSIC. Con la
clave `(elegible, f1)` y F1 ≈ 0 en todas las épocas, la «mejor» de s7 fue **la época 1**
(F1 0,005 contra 0,000): el checkpoint menos entrenado que pasó el gate de red chica. s9,
que maximizó ese F1 (0,839), lo hizo aprendiendo el receptor de CSIC y `p2_novel_binaries`
invertida.

### 5.quinquies.4 Causa 4 — los gates de ranking sólo ejercían el pilar de red

`lateral_movement_window` escribía la novedad del atacante en `p3_novel_peers` y colgaba la
estrella del canal `CONECTO`; `gate_small_graph_ranking` y `gate_pillar_dropout` corren
sobre eso. Ningún gate preguntaba «¿un usuario que se autentica en 8 hosts nuevos queda
primero?». Por eso s7 pasó con margen +16,76 y la ventana multipilar dijo lo contrario.
Hueco de la batería, no de los checkpoints.

**Residuos, anotados y descartados como causa:** la combinación de máscaras `(1,1,1,1)` de un
puesto de la demo no existe en el corpus (mover la novedad a P3 alcanza, así que no
bloquea); s7 le dio 0,33 a `10.20.1.12` en la ventana viva de la demo 1 y 0,99 en la
reconstruida (sensibilidad a la alineación de la ventana: va al protocolo de T-24).

### 5.quinquies.5 La corrección — una por causa

Ninguna toca el esquema de features, la arquitectura ni el umbral.

- **A · `inject_pillar_novelty`** (`entrenamiento/train.py`): la inyección de red aplicada a
  identidad, host y app/DB. Por ventana, con `--inject-pillar-novelty` (default 0,5),
  sortea un pilar y un sujeto benigno, le agrega `m ∈ [3, 9]` aristas nuevas de esa clase
  —en la columna de novedad, conteo, «distintos» y máscara del pilar, y por el canal de
  `AUTENTICO_EN` / `EJECUTO` / `PIDIO`— y **sólo el origen** pasa a positivo. Va **después**
  del `pillar dropout`, a propósito: antes, una de cada cinco veces el dropout apagaría el
  pilar recién inyectado y dejaría un positivo sin evidencia. Es un **prior sintético**
  hasta que Mordor (T-20) y CERT (T-21) traigan etiquetas.
- **A' · `monotonicity_penalty` por columna**: el piso de sensibilidad va ahora en cada
  columna cuyo signo fija el diseño —`novel_edges`, las cuatro novedades por pilar y
  `p1_failed_logins` (↑), `validated_frac` (↓)—, el mismo conjunto que exige
  `gate_feature_sign` más las novedades de P1/P3/P4 por simetría.
- **B · etiquetas sólo sobre sujetos** (`dataset.fetch_attack_nodes` → `graph.is_subject`).
  Para CSIC la etiqueta queda donde el ADR-2 la pone: en el cliente. Los receptores de red
  son hosts y no cambian.
- **C · split temporal dentro de cada dataset** (`train._split_por_grupo`) y clave de
  selección **`(elegible, PR-AUC, F1)`** (`train._clave_de_seleccion`): PR-AUC no depende
  del umbral 0,80; un PR-AUC indefinido cuenta como −1.
- **D · `gate_pillar_ranking`** (`models/gates.py`): `lateral_movement_window(pillar=…)`
  escribe la **misma** estrella en la columna del pilar elegido —el caso `network` es byte a
  byte el de siempre, verificado contra `HEAD`— y el gate exige puesto 1 con margen
  estricto en `identity`, `host` y `appdb`. **Bloqueante en `default`**: s7 y s8 habrían
  quedado bloqueados antes de tocar la demo.

23 tests nuevos (`tests/test_novedad_multipilar.py` y ampliaciones en `test_training.py`,
`test_gates_multipilar.py`, `test_lopo_pilares.py`).

### 5.quinquies.6 Reentrenamiento — tres semillas con las cuatro correcciones

Misma config de la 1ª pasada más los defaults nuevos (`--inject-pillar-novelty 0.5`, split
por dataset, clave `(elegible, PR-AUC, F1)`, etiquetas de sujetos). Con el split por dataset
el corpus queda **255 train / 68 val** y los positivos de entrenamiento bajan de 1.774 a
**1.285** (`pos_weight` 155,48): los ~490 que se fueron eran objetos `url:` de CSIC.

| semilla | val F1 | ROC-AUC | PR-AUC | red chica | `ranking:identity` | `ranking:host` | `ranking:appdb` | signos | gates |
|---|---|---|---|---|---|---|---|---|---|
| 7 | 0,237 | 0,951 | 0,329 | +1,704 | +2,563 | +3,415 | +3,460 | 4 de 4 | **9/9** |
| 8 | 0,299 | 0,828 | 0,240 | +1,390 | +1,352 | +0,676 | +0,957 | 4 de 4 | **9/9** |
| 9 | 0,122 | 0,912 | 0,375 | +0,934 | +0,048 | +0,217 | +0,166 | 4 de 4 | **9/9** |

Dos cosas cambiaron respecto de la 1ª pasada, y las dos eran el objetivo: **la validación
ya mide algo** (ROC-AUC 0,83–0,95 y PR-AUC 0,24–0,37 en vez de `n/d` o el F1 de CSIC) y
**los tres gates nuevos pasan** — el signo de `p2_novel_binaries` sube de Δ +0,13 (1ª pasada)
a **+9,73** en la semilla 7. Y una cosa no cambió: la semilla sigue mandando (margen de red
chica de +0,93 a +1,70; `ranking:identity` de +0,05 a +2,56).

### 5.quinquies.7 Sobre la ventana viva — mejor, y todavía no alcanza

La misma perturbación de §5.quinquies.1, con los tres atacantes **tal cual**
(`u.soporte` reconstruida pre-veredicto):

| checkpoint | `10.20.1.17` (P2) | `10.20.1.12` (P4) | `u.soporte` (P1) | top-1 |
|---|---|---|---|---|
| baseline de cold-start | 1,000 · #2 | 1,000 · #1 | 1,000 · #1 (pre-veredicto) | atacantes |
| `t23-p-s7` (1ª pasada) | 0,0000 · #18 | 0,993 · #1 | 0,0000 · #30 | `10.20.1.12` |
| **`t23b-s7`** | 0,0000 · #17 | 0,0000 · #18 | 0,0000 · #22 | `url:` 0,86 |
| **`t23b-s8`** | 0,772 · #17 | 0,657 · #18 | **0,880 · #1** | `u.soporte` |
| **`t23b-s9`** | **0,9994 · #2** | **0,9996 · #1** | 0,717 · #19 | `10.20.1.12` |

De cero a dos de tres. `t23b-s9` pone a los atacantes de host y app primeros y sobre el
umbral —los dos que la 1ª pasada tenía en 0,0000— y deja al de identidad en **0,717**, a
0,08 del umbral; `t23b-s8` hace lo inverso. Ninguna semilla cruza los tres a la vez.

### 5.quinquies.8 Causa 5, la que las fixtures no ven — la máscara identifica el corpus

`t23b-s7` es el caso extremo y por eso el más informativo: pasa los 9 gates con las cuatro
firmas en verde y en la ventana viva da logit **−19 / −42 / −62** a los tres atacantes. La
atribución gradiente × entrada sobre esa ventana separa lo que aporta el nodo de lo que
aportan sus vecinos (agregación del GCN):

| nodo | logit | **propio** | **vecinos** | qué aportan los vecinos |
|---|---|---|---|---|
| `u.soporte` (P1, pre-veredicto) | −62,3 | **+93,4** (`novel_edges` +45, `p1_novel_auth` +28) | **−173,3** | `mask_host` −21, `degree` −19, `out_bytes_log` −17 |
| `10.20.1.17` (P2) | −31,8 | −4,9 (`novel_edges` +43, `p2_novel_binaries` +21, `mask_identity` −16) | **−49,6** | `mask_host` −31, `p4_novel_objects` −16 |
| `10.20.1.14` (puesto benigno) | −161,8 | −40,3 | **−135,5** | `mask_host` −15, `degree` −14, `mask_identity` −11 |

**Las features propias ya hacen lo que el diseño pide** —la corrección A funcionó: la
novedad del pilar empuja +21…+45— y **los vecinos lo anulan**, con las máscaras de
disponibilidad a la cabeza. La ablación sobre la misma ventana lo aísla:

| variante (mismo modelo `t23b-s7`, misma ventana) | sujetos sobre el umbral | `10.20.1.17` | `10.20.1.12` |
|---|---|---|---|
| tal cual | 0 / 24 | 0,000 · #18 | 0,000 · #17 |
| **sólo las máscaras de P1/P2/P4 a 0, en todos los nodos** (bloques intactos) | **2 / 24** | **0,999 · #1** | **0,975 · #2** |
| máscaras a 0 sólo en los vecinos | 0 / 24 | 0,326 · #17 | 0,000 · #18 |

El mecanismo: `mask_identity` / `mask_host` / `mask_appdb` son columnas **`bounded`** —no se
z-scorean— y en el corpus son **constantes por ventana**: valen 1 en las 201 ventanas de
LANL (que tienen 18 positivos en 88.844 nodos-ventana, y cero en `proc`) y 0 en las 119 de
NF-\* (5–39 % de ataques). La máscara es un identificador del corpus y el corpus es la tasa
base; el modelo aprende «sensores de host e identidad prendidos ⇒ acá no hay ataques», y la
agregación del GCN lo aplica al nodo desde cada vecino. En la demo, las escenas de red
pasan porque su ventana es sólo NetFlow (régimen NF-\*); la de pilares falla porque el
tráfico de base de los tres pilares prende las máscaras en toda la red (régimen LANL).
**Es la trampa de la fuga de identidad del ADR-13, en su versión de dataset**: no «qué
activo es», sino «de qué corpus viene».

Ningún gate lo ve porque las cuatro fixtures tienen **un solo régimen** (todas las
máscaras en 1). Y `pillar_dropout` no lo corrige porque sólo apaga máscaras: nunca las
prende en NF-\*, así que la correlación máscara ↔ corpus queda intacta.

**Lo que esto no es:** no es el ADR-16 (la escala relativa funciona: P3 y P4 alertan), y no
invalida A–D (sin ellas, las features propias no empujaban). Es una **quinta causa**, y su
corrección es una decisión de diseño sobre el contrato de entrada —qué significa una
máscara constante en toda la ventana— que pertenece al ADR-12 y se decide con un ADR, no en
una sesión de reentrenamiento. Dos candidatos, con su costo dicho: **(a)** centrar las
máscaras dentro de la ventana (un `FEATURE_SCALING` nuevo → `input_norm` nuevo, invalida
todo `.pt`; pierde el nivel absoluto, que el ADR-12 quería), o **(b)** romper la
correlación por augmentación (prender máscaras sin evidencia en NF-\*: entrena sobre una
entrada que el loader nunca produce). La tercera, cargar un corpus con positivos **y**
máscaras prendidas (Mordor, CERT), es la que no tiene costo de diseño y es la que el plan
ya prevé.

### 5.quinquies.9 Estado en que queda el repo

- **La demo con `t23b-s9` promovida:** **ENSAYO OK — 27 de 27 criterios, exit 0.** El primer checkpoint multipilar que cierra la
  demo. Con una salvedad que hay que decir: sobre la ventana reconstruida `u.soporte` da
  0,717, y en la escena real alertó porque en alguna de las pasadas del runner (ventana
  deslizante cada 60 s) cruzó 0,80. El acto de identidad pasa **por poco**, y la
  sensibilidad a la alineación de la ventana (§5.quinquies.4, residuos) es parte del porqué.
- **`model_registry`:** `t23b-s9` **promovido** (id 10, los 9 gates en la promoción); `/settings` devuelve
  `served: true` y `matches_promoted: true`. `v3-tri-sw`, `t23-p-s7`, `t23-p-s8`, `t23b-s7` y
  `t23b-s8` quedan registrados sin promover: el registro es la traza de qué se entrenó.
- Las cuatro correcciones quedan en el código con sus 23 tests: son necesarias (la
  atribución lo muestra) aunque no suficientes. Los seis `.pt` de T-23 (`t23-p-s*`,
  `t23b-s*`) quedan en `models/checkpoints/` para T-24 vía `STGCN_CHECKPOINT`.
- **Línea de base para T-24:** el margen de red chica ya no es el número que importa; la
  condición de promoción de la feature absoluta tiene que medirse **sobre la ventana
  multipilar** (§5.quinquies.7), que es donde los gates no alcanzan.
- **T-24 quedó diferida por decisión** (oct-2026). Lo
  anotado arriba —los `.pt` vía `STGCN_CHECKPOINT`, la condición sobre la ventana
  multipilar— es la línea de base si se retoma, no una tarea en curso.

### 5.quinquies.10 Reproducción en un entorno limpio (2-oct-2026)

Los `.pt` están gitignoreados y el entorno de trabajo arrancó sin corpus, sin migraciones
0010–0013 ni 04, y con `v3-tri-sw` como único checkpoint. Se reconstruyó el estado de
§5.quinquies.9 con el runbook de §3 y estas diferencias, que conviene conocer antes de
repetirlo:

- **Carga desde el contenedor `workers`** (`docker compose run --rm --no-deps -T -v
  ./entrenamiento:/app/entrenamiento -v ./herramientas_dev:/app/herramientas_dev workers …`): corre en UTC, así que la carga **no** sufre el corrimiento de +3 h de
  `write_events` (CLAUDE.md, «Dos hallazgos de la carga»). Desde Git Bash hace falta
  `MSYS_NO_PATHCONV=1`. Entrenamiento y demo, desde el host.
- **Seeds NF con `--limit 2000000` y CSE-CIC con `--limit 840000`** (nota en §3). Con la
  migración 04 aplicada antes de cargar, `lanl-auth` entra con `outcome` escrito
  (169.020 `success` · 849 `failure`, idéntico a §5.ter sin la reparación).
- **Corpus:** LANL 169.869 / 58.592 / 85.551 eventos y 263.311 / 527.270 / 89.063 pares, CSIC
  9.000 eventos y 448 pares, UNSW 300.000, CSE-CIC 301.872, ToN-IoT 477.851; 939.990
  `VALIDADO` en el grafo. `report`: LANL 67/67 ventanas con novedad (3.141 nodos, 18
  nodos-ventana positivos), CSIC 4/4. **340 ventanas** (268 train / 72 val; unsw 127,
  cse-cic 9, ton-iot 2, lanl 67 × 3, csic 1), 1.547 positivos, `pos_weight` 122,06 — contra
  323 / 1.285 / 155,48 de §5.quinquies.6: el rebase corre las fronteras de ventana.
- **Las tres semillas pasan 9/9**, con la misma configuración de §5.quinquies.6:

| semilla | val F1 | ROC-AUC | PR-AUC | red chica | `ranking:identity` | `ranking:host` | `ranking:appdb` | signos | estado |
|---|---|---|---|---|---|---|---|---|---|
| 7 | 0,262 | 0,862 | 0,135 | +0,393 | +0,414 | +0,452 | +0,514 | 4 de 4 | registrado sin promover |
| 8 | 0,344 | 0,941 | 0,195 | **+19,191** (score 0,26) | +19,209 | +16,288 | +21,159 | 4 de 4 | registrado sin promover |
| **9** | 0,298 | 0,920 | 0,242 | +0,509 (score 0,87) | +0,261 | +0,277 | +0,707 | 4 de 4 | **promovido** |

  La semilla 8 vuelve a mostrar la tensión de §5.quater.4: el mejor margen de ranking de la
  historia del proyecto (+19) con el atacante sintético en score **0,26**, por debajo del
  umbral; la 9 ordena con margen chico y cruza el umbral. Se promovió la 9 porque es la
  configuración documentada y porque la demo la valida; nadie midió a la 8 sobre la ventana
  viva (queda para `STGCN_CHECKPOINT`).
- **`demo/demo_defensa.py --escena ciclo`: ENSAYO OK, 27 de 27, exit 0**, con el acto de
  identidad cumplido en la primera pasada (`u.soporte` alertó y después quedó suprimido).
  `inference_engine_status`: `served = true`, esquema `multipilar_v2` 29/29.

## 5.septies T-37 — otra ronda de modelo: el criterio, escrito antes de entrenar (3-oct-2026)

Esta sección se escribió **antes** de la primera corrida de T-37 y no se edita después: los
resultados van en §5.septies.3. Las decisiones del 3-oct-2026 fueron cuatro: D1, test-2 nuevo
(§2.quater); D2, M1 + M2 con brazo de control; D3, train sin cambios; D4, las tres semillas
tienen que superar al baseline.

### 5.septies.1 Qué se entrena

Dos cambios, por lo que mostró la Fase 0 (ADR-24):

- **M1 — la época se elige por la ROC-AUC de val sobre sujetos** (`--seleccion roc_sujetos`)
  y no por la PR-AUC sobre «todos». La PR-AUC, a la prevalencia de LANL val, oscila entre
  0,002 y 0,007 de una época a otra.
- **M2 — el STGCN como corrección sobre el baseline** (`--prior heuristico`, ADR-24).

Los demás argumentos son los de `t32c-s9`, el checkpoint servido antes de T-37: los de `t23b`,
semilla 9, con el manifiesto `split-v1` (`92e2366d18ee`) y la época elegida por PR-AUC. T-37
usa el manifiesto `split-v2` (train y val idénticos a `split-v1`). Son **dos brazos por
semilla**, semillas 7, 9 y 11:

```bash
# brazo r: M1 + M2
python -m entrenamiento.train --window 5m --stride 5m --epochs 30 --patience 6 --pillar-dropout 0.2 \
    --conv gcn --no-promote --seleccion roc_sujetos --prior heuristico \
    --seed N --version t37r-sN --out models/checkpoints/stgcn-t37r-sN.pt
# brazo s (control): sólo M1
python -m entrenamiento.train … --seleccion roc_sujetos --prior ninguno \
    --seed N --version t37s-sN --out models/checkpoints/stgcn-t37s-sN.pt
```

### 5.septies.2 El criterio

Todo sobre el **val** de `split-v2`. test-2 no entra al criterio.

| | qué | cómo se mide | umbral |
|---|---|---|---|
| (a) | gates bloqueantes | `python -m models.gates --checkpoint …` | **9/9** |
| (b) | le gana al baseline en val, **sin depender de la semilla** | `python -m entrenamiento.evaluate --partition val`, ROC-AUC global sobre sujetos | **las tres semillas del brazo** por encima del baseline en el mismo val: **0,827** |
| (c) | no pierde estructura | LOPO sin red (`--train-pillars identity,host,appdb --val-pillars network`) y sin identidad (`--train-pillars network,host,appdb --val-pillars identity`), ROC-AUC de val | no cae más de **0,02** respecto de la referencia: **0,890 / 0,834** |
| (d) | la demo | `STGCN_CHECKPOINT=… python -m demo.demo_defensa --escena ciclo` | **27/27**, exit 0 |
| (e) | las máscaras no identifican el corpus | `python -m entrenamiento.mask_ablation` después de su demo | el criterio del ADR-23 **no dispara** |

**Referencia de (c).** Los argumentos de `t32c-s9`, semilla 9, entrenados bajo `split-v1` en las
dos configuraciones LOPO: **0,890** sin red y **0,834** sin identidad. Son las métricas de la
época elegida, población «todos», como en §5.quater.6.

**Orden y elección:**

1. Un brazo es **elegible** si sus tres semillas cumplen (b).
2. Entre las corridas de brazos elegibles que cumplen (a), va a (d) y (e) la de mayor ROC-AUC
   global de val; si no las cumple, la siguiente.
3. A la que las cumple se le corre (c).
4. Si los dos brazos son elegibles, decide la ROC-AUC, sin preferencia: si gana el de control,
   el residuo no aportó y se escribe así.
5. **Si ninguna cumple, no se promueve**, `t32c-s9` sigue servido y **test-2 no se lee**: queda
   sin mirar para la ronda siguiente.

**Después del veredicto**, y una sola vez: test-2 con la adoptada, el baseline y `t32c-s9`
(`python -m entrenamiento.evaluate --partition test`).

**Además, sin ser criterio:** las alertas por día cada 1000 activos de val (ADR-17,
`alertas_dia_1000_activos` en el informe), y la Fase 0 repetida sobre la adoptada, para ver
cuántos de los 43 positivos que `t32c-s9` perdía recupera.

### 5.septies.3 Resultados y veredicto (4-oct-2026)

**Se adopta `t37s-s11`, del brazo de control (M1 sin M2).** Es la única corrida que cumple el
criterio completo. Las del brazo con residuo ganan en ROC-AUC de val, pero las dos que llegaron
a (c) fallan el LOPO sin red. `stgcn-t37s-s11` queda promovida (`model_registry` id 6) y la
demo con el registro da 27/27.

Las seis corridas, con los argumentos de §5.septies.1 y el manifiesto `split-v2@e1b95b9ddc6c`.
Val de `split-v2` (idéntico al de `split-v1`), población sujetos, IC 95 % por *bootstrap* de
200 remuestreos de ventanas, umbral 0,8. Informe: `entrenamiento/reportes/t37-val-todas.json`.

| corrida | (a) gates | época elegida | ROC-AUC global | LANL | CSE-CIC | ToN-IoT | red | PR-AUC global | al/d·1k |
|---|---|---|---|---|---|---|---|---|---|
| `t37r-s7` | 9/9 | 1 de 7 | 0,886 [0,864–0,903] | 0,894 | 0,762 | 0,802 | 0,772 | 0,004 | 2.713 |
| `t37r-s9` | 9/9 | 15 de 21 | **0,917** [0,898–0,934] | **0,924** | 0,756 | 0,611 | 0,640 | 0,007 | 1.900 |
| `t37r-s11` | **8/9** ¹ | 1 de 7 | 0,891 [0,873–0,907] | 0,896 | 0,808 | 0,947 | 0,827 | 0,004 | 1.535 |
| `t37s-s7` | 9/9 | 1 de 7 | 0,872 [0,853–0,888] | 0,875 | 0,817 | 0,965 | 0,873 | 0,005 | 2.310 |
| `t37s-s9` ² | 9/9 | 6 de 12 | 0,838 [0,809–0,866] | 0,834 | 0,716 | 0,727 | 0,697 | 0,007 | 1.893 |
| **`t37s-s11`** (adoptada) | **9/9** | 1 de 7 | 0,872 [0,846–0,896] | 0,880 | 0,743 | 0,700 | 0,670 | **0,050** | **561** |
| `t32c-s9` (servido hasta T-37) | 9/9 | — | 0,838 [0,809–0,866] | 0,834 | 0,716 | 0,727 | 0,697 | 0,007 | 1.893 |
| baseline de cold-start | — | — | 0,827 [0,805–0,847] | 0,821 | **0,957** | 0,619 | 0,666 | 0,003 | 10.153 |

¹ Falla `signo:p2_novel_binaries` (Δ logit −0,03 sobre una ventana): el prior no tiene un
término de P2 y la corrección lo invirtió. ² **Idéntica bit a bit a `t32c-s9`:** mismos
argumentos y semilla, y la época 6 es la mejor elegible tanto por PR-AUC como por ROC-AUC
sobre sujetos. El entrenamiento es determinista. CSIC da 1,000 en todas las filas y no se
lista. «red» es el pilar (CSE-CIC + ToN-IoT); «al/d·1k» son las alertas por día cada 1000
activos en global (ADR-17).

**(b), elegibilidad.** Las tres semillas de los dos brazos superan al baseline (0,827): el brazo
r con 0,886 / 0,917 / 0,891 y el s con 0,872 / 0,838 / 0,872. Los dos son elegibles.

**Orden y (c).** Por la regla 2, las corridas de los dos brazos que cumplen (a) se recorren por
ROC-AUC global de val. Una que falla cualquier criterio cede el lugar a la siguiente: así se
lee «si no las cumple, la siguiente» junto con «si ninguna cumple» de la regla 5. Las cuatro
primeras pasan (d) y (e); (c) decide:

| corrida | (d) demo | (e) ADR-23 (`u.soporte` tal cual / máscaras 0 / vecinos) | (c) LOPO sin red | (c) LOPO sin identidad | resultado |
|---|---|---|---|---|---|
| `t37r-s9` | 27/27 | no dispara (0,969 / 0,934 / 0,977) | 0,847 | 0,865 | **falla (c)**: −0,043 |
| `t37r-s7` | 27/27 | no dispara (0,984 / 0,982 / 0,983) | 0,819 | 0,845 | **falla (c)**: −0,071 |
| `t37s-s7` | 27/27 | no dispara (0,942 / 0,912 / 0,906) | 0,787 | 0,870 | **falla (c)**: −0,103 |
| **`t37s-s11`** | **27/27** | **no dispara** (0,961 / 0,968 / 0,961) | **0,921** | **0,874** | **cumple** |
| referencia (§5.septies.2) | — | — | 0,890 | 0,834 | piso: 0,870 / 0,814 |

Cada LOPO entrena con los argumentos de su corrida (prior, selección y semilla incluidos).
`10.20.1.17` y `10.20.1.12` quedan sobre 0,98 en todas. Informes:
`entrenamiento/reportes/mask-ablation-t37{r-s9,r-s7,s-s7,s-s11}.json`.

**Hallazgos:**

1. **El residuo (M2) sube LANL y no transfiere a red.**
   - Las tres semillas del brazo r le ganan en LANL a las tres del control (0,894 / 0,924 /
     0,896 contra 0,875 / 0,834 / 0,880).
   - La Fase 0 repetida sobre `t37r-s9` recupera **40 de los 43** positivos que `t32c-s9`
     perdía contra el baseline, sin perder ninguno nuevo. Los 3 que quedan son hubs extremos
     (grado medio 1.439). Informe: `entrenamiento/reportes/t37-fase0-t37r-s9-lanl-val.json`.
   - Pero en el pilar de red `t37r-s9` es el peor de la tabla (0,640). Las dos corridas r que
     llegaron a (c) caen en el LOPO sin red: 0,847 y 0,819.
   - Por la regla 4, el residuo **no aportó un modelo que cumpla el criterio** en este corpus,
     y así se escribe en el ADR-24.
2. **El prior garantiza los signos que tiene, y sólo esos.** El gate de red chica pasa en 34
   de 35 épocas del brazo r y en 12 de 26 del control. Sin prior, la mejor época de
   `t37s-s9` (0,912, la quinta) no era elegible por eso. A cambio, `t37r-s11` invirtió el
   signo de P2, que el prior no cubre.
3. **M1 elige temprano.** Cuatro de seis corridas se quedan con la época 1 y cortan en la 7
   por la paciencia. El log de entrenamiento oscila ±0,05 de ROC-AUC entre épocas vecinas
   (`t37s-s9`: 0,912 → 0,838 → 0,857).
4. **El LOPO sin red de referencia es un pico.** El 0,890 es la época 2 de una corrida cuyas
   vecinas dan 0,668 y 0,710 (`train_ref-lopo-sin-red`). Medido así, (c) es casi un sorteo
   por semilla:
   - tres de las cuatro candidatas quedan entre 0,79 y 0,85;
   - la adoptada pasa con su propio pico, 0,921 en la época 6, con vecinas 0,855 y 0,889.
   - La selección por ROC-AUC (M1) le da a la candidata el máximo de la trayectoria, y la
     referencia se eligió por PR-AUC, así que la comparación favorece a la candidata. Aun así
     fallaron tres de cuatro.
   - El criterio no se toca después de leerlo; queda escrito para la próxima ronda: **(c)
     necesita más de una semilla de referencia**.
5. **La adoptada tira menos alertas.** Al umbral de operación, `t37s-s11` da **561 alertas
   por día cada 1000 activos** en val, contra 1.893 de `t32c-s9` y 10.153 del baseline. Tiene
   la PR-AUC más alta de la tabla (0,050 contra ≤ 0,007). Sigue siendo un número alto en
   términos de SOC: 0,56 alertas por activo y por día sobre ventanas disjuntas, sin la
   deduplicación del servicio.
6. **Fase 0 repetida sobre la adoptada:** recupera **34 de los 43** (percentil medio de esos
   43: 0,41 → 0,67, el baseline los tiene en 0,81). Pierde 15 contra el baseline, 6 de ellos
   nuevos, y siguen siendo hubs (grado medio 537). Informe:
   `entrenamiento/reportes/t37-fase0-t37s-s11-lanl-val.json`.
7. **El pilar de red sigue sin modelo que le gane al baseline en CSE-CIC** (0,743 contra
   0,957). Es la familia donde la novedad absoluta ordena mejor que la relativa a la ventana
   (Fase 0b).

**Después del veredicto:** test-2, una sola vez, con `t37s-s11`, `t32c-s9` y el baseline
(§8.5).

- **Por pilar** la adoptada le gana a los dos: identidad 0,717 contra 0,653 del baseline, y
  red 0,718 contra 0,564, con intervalos separados.
- **En global no:** 0,782 contra 0,816. La ROC-AUC global de test-2 mide sobre todo atacantes
  de NF-\* contra benignos de LANL, y §8.5 lo descompone.

## 6. Cómo leer los resultados

Tres cosas que conviene reportar juntas, porque por separado engañan:

1. **F1 sobre el mismo régimen** (split temporal dentro de un dataset). Es la
   cifra alta y la menos informativa.
2. **F1 cruzado** (`--val-datasets` distinto): mide si el modelo aprendió
   «anomalía» o la familia de ataque de un testbed. **Va a ser bastante más
   bajo**, y eso es el dato interesante, no un fracaso que haya que esconder.
3. **Los gates de signo**: dicen si el modelo respeta el diseño. Un F1 alto con el
   signo invertido es un modelo que acierta por la razón equivocada — y no
   transfiere, como quedó demostrado.

Para la defensa: «el modelo alcanza F1 X en el dataset de referencia pero Y al
cambiar de red, y lo demostramos midiendo la contribución de cada feature» es un
resultado más fuerte que una métrica sola. Es, además, el argumento a favor del
resto del sistema: el modelo se equivoca, y por eso hay XAI (para que el analista
*vea* en qué se apoya) y un bucle de feedback (para que pueda corregirlo).

## 6.bis Atribución sobre alertas servidas (T-17, oct-2026)

Lo de §6 mide al modelo sobre ventanas; esto mide a la **explicación** sobre las alertas que
el sistema efectivamente sirvió. Son dos preguntas: si las barras de IG dicen lo mismo que el
modelo hace cuando se lo perturba (cruce con los gates), y si lo que la explicación señala
alcanza para sostener el score (fidelidad).

```bash
python -m services.xai_nlg.audit --last 50            # checkpoint servido
python -m services.xai_nlg.audit --checkpoint models/checkpoints/<x>.pt
```

Sale con **1** si alguna feature queda en desacuerdo y con **2** si no hay modelo servido o no
hay explicaciones con IG. El signo esperado es *lado de la baseline × dirección del gate*: la
baseline es «sin novedad y todo validado», así que una feature de novedad aporta con el signo
de su gate y `validated_frac` (baseline = 1, la ventana real tiene menos) aporta con el signo
**contrario** al de su gate. Una feature que la baseline no toca (`p1_failed_logins`) recibe
atribución 0 por construcción: queda como «no medible», no como acuerdo.

**Corrida del 16-oct-2026 (M-04)** — checkpoint `stgcn-t37s-s11`, el servido, después de
`python -m demo.demo_defensa --escena ciclo` en 27/27 con el backbone de LANL en el grafo.
**Las 8 alertas son las del escenario de la demo** (D3: se mantiene), no del corpus: miden la
explicación, no la detección. Reemplaza a la corrida del 3-oct, que medía `t23b-s9`, un
checkpoint que ya no se sirve.

| feature | atribución media | Δ logit del gate | esperado | veredicto |
|---|---|---|---|---|
| `novel_edges` | +6,1478 | +2,7396 | + | acuerdo |
| `validated_frac` | +0,7144 | −0,5781 | + | acuerdo |
| `p1_failed_logins` | 0 | +3,2332 | · | no medible con esta baseline |
| `p1_novel_auth` | +0,4411 | +2,3634 | + | acuerdo |
| `p2_novel_binaries` | +0,5008 | +2,3087 | + | acuerdo |
| `p3_novel_peers` | +0,7768 | +1,4721 | + | acuerdo |
| `p4_novel_objects` | +0,8095 | +1,9896 | + | acuerdo |

`gate_feature_sign` sobre el mismo checkpoint: OK en las cuatro features del diseño. La
auditoría sale con 0.

Fidelidad media sobre las mismas 8 (`fid+` = score completo − score sin lo explicado;
`fid−` = score completo − score con sólo lo explicado; en probabilidad y en logit):

| bloque | conjunto explicado | fid+ | fid− | fid+ logit | fid− logit | sparsity |
|---|---|---|---|---|---|---|
| aristas (GNNExplainer) | hasta 5 aristas con máscara > 0,05 | 0,0201 | 0,0029 | 0,982 | 0,327 | 0,915 |
| features (IG) | columnas que suman el 90 % de la masa | 0,9443 | 0,0068 | 8,636 | 0,434 | 0,922 |

Cómo leerlo:

- **Ningún desacuerdo.** Las seis features medibles atribuyen con el signo que el modelo
  muestra cuando se las perturba. `validated_frac`, la feature del feedback, sigue siendo la
  que menos mueve al modelo (−0,58 de logit, contra +1,47 a +2,74 de las de novedad), pero ya
  no es marginal: en `t23b-s9` movía −0,0135.
- **Las features cargan la decisión.** Sin las columnas que señala IG el score cae 8,6
  logits, y con sólo ellas queda a 0,43 del completo: son necesarias y suficientes.
- **Las aristas importan, pero mucho menos.** Sacar las cinco aristas de GNNExplainer baja el
  score casi un logit (0,98). Dejando sólo ésas, con las features de los nodos intactas, queda
  a 0,33 del completo: el resto de la vecindad aporta poco. En `t23b-s9` eran 0,59 y 0,40.
- **La fidelidad se lee en logit.** Las 8 alertas tienen scores entre 0,964 y 0,999. Con el
  score saturado, sacar las aristas mueve casi un logit pero sólo 0,020 en probabilidad.
- **El alcance es chico.** Son 8 alertas de un mismo escenario. Otro checkpoint necesita su
  propia corrida.

---

## 7. Notas para la tesis

- **Etiquetado a nivel de nodo** desde eventos etiquetados (NF-\* por flujo, LANL por
  arista): el activo se marca anómalo si es **sujeto** (ADR-10) y participa en tráfico
  de ataque en la ventana; los objetos (`url:`, `proceso:`…) no se etiquetan
  (§5.quinquies.2).
- El **baseline de cold-start** (sin modelo entrenado) puntúa por novedad
  estructural: es la línea base honesta contra la que comparar el STGCN.
- El **período de baseline** del backbone no es un truco de laboratorio: es cómo
  funciona un SOC real («la topología autorizada hasta la fecha X»). Sembrar con
  tráfico posterior a los ataques es mirar el futuro.
- **El feedback del analista no entra al entrenamiento, por diseño:**
  `entrenamiento/dataset.py` etiqueta `y` desde `siem.events.label` (la verdad de terreno de
  los datasets) y `alert_resolutions` sólo alimenta las reglas deterministas, el Dashboard y
  la auditoría. No hay fine-tuning ni reentrenamiento a partir de los veredictos (ver
  [`demo/demo.md`](../demo/demo.md)).

---

## 8. Evaluación con el protocolo `split-v1` (oct-2026, ADR-22)

### 8.1 Lo que quedó cargado (medido en ClickHouse)

Nodos-ventana positivos = sujetos extremos de un evento de ataque, ventanas disjuntas de 5 min.

| tramo | dataset | eventos | eventos de ataque | ventanas | nodos-ventana + |
|---|---|---|---|---|---|
| train | `unsw` | 300.000 | 27.368 | 127 | 1.627 |
| train | `cse-cic` | 301.872 | 165.859 | 9 | 18 |
| train | `ton-iot` | 477.851 | 88.907 | 2 | 461 |
| train | `lanl-auth` / `-proc` / `-flows` | 169.869 / 58.592 / 85.551 | 10 / 0 / 0 | 67 c/u | 18 / 0 / 0 |
| train | `lanl-auth-t2` / `-proc-t2` / `-flows-t2` | 705.821 / 280.010 / 281.912 | 261 / 0 / 0 | 200 c/u | 401 / 0 / 0 |
| train | `csic` · `csic-t2` | 9.000 · 11.000 | 7.000 · 6.000 | 1 · 6 | 2 · 12 |
| val | `cse-cic-val` | 289.569 | 121.620 | 12 | 14 |
| val | `ton-iot-val` | 484.434 | 1.079 | 2 | 18 |
| val | `lanl-auth-val` / `-proc-val` / `-flows-val` | 578.758 / 286.450 / 231.506 | 201 / 0 / 0 | 134 c/u | 269 / 0 / 0 |
| val | `csic-val` | 10.500 | 6.000 | 6 | 12 |
| test | `cse-cic-test` | 178.339 | 2.701 | 8 | 122 |
| test | `ton-iot-test` | 15.892 | 6.168 | 12 | 45 |
| test | `lanl-auth-test` / `-proc-test` / `-flows-test` | 1.249.915 / 860.124 / 419.196 | 94 / 0 / 0 | 334 c/u | 150 / 0 / 0 |
| test | `csic-test` | 10.565 | 6.065 | 6 | 12 |

`lanl-proc-*` y `lanl-flows-*` no traen etiquetas propias (sólo `auth` las trae): en val y
test entran como negativos y miden falsas alarmas.

### 8.2 Validación: `t23b-s9` contra el baseline de cold-start (unidad por dataset)

> **Histórico desde el 3-oct-2026.** Esta tabla se midió con **una ventana por dataset**
> (manifiesto `abbf4f79e94c`), antes de que el ADR-23 juntara las tres fuentes de LANL. La
> vigente es la de §8.2.bis; ésta queda porque la diferencia entre las dos es un resultado.

`python -m entrenamiento.evaluate --partition val --checkpoint models/checkpoints/stgcn-t23b-s9.pt
--checkpoint baseline` (informe: `entrenamiento/reportes/val-split-v1-t23b-s9-baseline.json`).
Población **sujetos**, IC 95 % por *bootstrap* de 200 remuestreos de ventanas:

| alcance | nodos-ventana (+) | `t23b-s9` ROC-AUC | baseline ROC-AUC | `t23b-s9` PR-AUC | baseline PR-AUC |
|---|---|---|---|---|---|
| **GLOBAL** | 728.741 (313) | **0,731** [0,702–0,755] | **0,828** [0,806–0,851] | 0,002 | 0,002 |
| identidad (`lanl-auth-val`) | 387.419 (269) | 0,813 [0,793–0,834] | 0,819 [0,792–0,841] | **0,037** | 0,003 |
| red (`cse-cic-val` + `ton-iot-val` + `lanl-flows-val`¹) | 173.726 (32) | **0,497** [0,421–0,560] | **0,865** [0,800–0,989] | 0,000 | 0,003 |
| · `cse-cic-val` | 18.285 (14) | 0,369 [0,271–0,586] | 0,957 [0,944–0,966] | 0,001 | 0,011 |
| · `ton-iot-val` | 137 (18) | 0,548 [0,441–0,625] | 0,619 [0,528–0,803] | 0,420 | 0,358 |
| app/DB (`csic-val`) | 96 (12) | 1,000 | 1,000 | 1,000 | 1,000 |

¹ *Corregido el 3-oct-2026.* El rótulo original decía sólo `cse-cic-val` + `ton-iot-val`, pero
el informe agrupa por el pilar de cada dataset y `lanl-flows-val` es de red: aporta 155.304
nodos-ventana, todos negativos (18.285 + 137 + 155.304 = 173.726). Los números de la fila
están bien; el rótulo no.

**Lectura, sin maquillaje:**

1. **Fuera de su distribución de entrenamiento, el modelo servido pierde contra el baseline
   heurístico** (0,731 contra 0,828, con intervalos que no se solapan). Con el protocolo
   anterior el mismo checkpoint reportaba ROC-AUC 0,920: era la cola de la misma
   distribución, y además el número que había elegido la época.
2. **En red queda en el azar** (0,497), y en `cse-cic-val` —la misma familia de ataque que su
   train, una hora después— **por debajo** (0,369). El baseline, que sólo mira novedad y
   validación, llega a 0,957 ahí.
3. **En identidad empatan en ROC-AUC, y el modelo es mejor en PR-AUC** (0,037 contra 0,003): a
   prevalencia 0,07 % ordena mejor el tope de la lista, que es lo que el analista ve.
4. **CSIC no discrimina**: los dos son perfectos en un tramo con dos atacantes llenos de
   novedad.
5. **Los PR-AUC globales (0,002) son los de una prevalencia de 0,04 %.** Es el argumento del
   ADR-17: a esa tasa base la métrica que importa es alertas por día, no F1.

### 8.2.bis Validación con ventanas conjuntas de LANL (ADR-23 (c), vigente)

Mismo comando, manifiesto `d3361043200c` (informe:
`entrenamiento/reportes/val-split-v1-adr23-t23b-s9-baseline.json`). Lo único que cambia es la unidad:
`lanl-auth-val`, `lanl-proc-val` y `lanl-flows-val` se arman en la misma ventana (`lanl-val`)
y se reportan con el pilar de sus etiquetas (identidad), así que «red» pasa a ser sólo NF-\*.

| alcance | nodos-ventana (+) | `t23b-s9` ROC-AUC | baseline ROC-AUC | `t23b-s9` PR-AUC | baseline PR-AUC |
|---|---|---|---|---|---|
| **GLOBAL** | 685.792 (313) | **0,791** [0,768–0,815] | **0,827** [0,805–0,847] | 0,002 | 0,003 |
| identidad (`lanl-val`, tres fuentes) | 667.274 (269) | 0,792 [0,767–0,816] | 0,821 [0,797–0,842] | 0,002 | 0,002 |
| red (`cse-cic-val` + `ton-iot-val`) | 18.422 (32) | **0,463** [0,327–0,570] | **0,666** [0,526–0,959] | 0,010 | 0,008 |
| · `cse-cic-val` | 18.285 (14) | 0,369 [0,271–0,586] | 0,957 [0,944–0,966] | 0,001 | 0,011 |
| · `ton-iot-val` | 137 (18) | 0,548 [0,441–0,625] | 0,619 [0,528–0,803] | 0,420 | 0,358 |
| app/DB (`csic-val`) | 96 (12) | 1,000 | 1,000 | 1,000 | 1,000 |

1. **El modelo sigue por debajo del baseline**, pero la distancia global se achica (0,791
   contra 0,827; antes 0,731 contra 0,828) y los intervalos ahora se tocan. El cambio sale de
   LANL —NF-\\* y CSIC no cambiaron de unidad y dan lo mismo—: los 322.804 nodos-ventana de
   `proc` y `flows`, que antes se puntuaban en ventanas de una sola fuente, ahora se puntúan
   dentro de la ventana conjunta. Sobre la población conjunta de LANL el modelo queda en 0,792
   contra 0,821. Qué parte de eso es la máscara y qué parte es el contexto de los vecinos no
   está separado en esta medición.
2. **La ventaja en PR-AUC de identidad desaparece** (0,037 → 0,002). Con una ventana por
   dataset, los sujetos de `lanl-auth-val` competían sólo entre usuarios y hosts de
   autenticación; con la ventana conjunta compiten además con los hosts de `proc` y `flows`
   (667.274 nodos-ventana contra 387.419), y el tope de la lista se llena de ellos. Era un
   número de la unidad de evaluación, no del modelo.
3. **Red, ahora sin los negativos de LANL**, sigue en el azar para el modelo (0,463) y en 0,666
   para el baseline.
4. Igual que en §8.2: CSIC no discrimina y los PR-AUC globales son los de una prevalencia de
   0,05 %.

**Es el número contra el que se eligen los checkpoints siguientes**, sobre este mismo tramo y
con esta unidad (§5.septies.2).

**Referencia del criterio de contingencia del ADR-23** (`python -m entrenamiento.mask_ablation
--checkpoint models/checkpoints/stgcn-t23b-s9.pt`, informe
`entrenamiento/reportes/mask-ablation-t23b-s9.json`; escena de pilares de la demo del 3-oct-2026,
previa al veredicto, separada del replay por `ingest_time`; máximo sobre cinco pasadas):

| atacante | tal cual | máscaras P1/P2/P4 en 0, todos | ídem, sólo vecinos |
|---|---|---|---|
| `usuario:demo:u.soporte` | 0,830 (#3/24) | 0,884 (#3/24) | 0,854 (#3/24) |
| `10.20.1.17` | 0,941 (#2/24) | 0,971 (#2/24) | 0,955 (#2/24) |
| `10.20.1.12` | 0,979 (#1/24) | 0,988 (#1/24) | 0,984 (#1/24) |

Con `t23b-s9` las máscaras todavía restan (apagarlas sube los tres scores entre 0,01 y 0,05),
pero ningún atacante queda bajo el umbral por ellas: **el criterio no dispara**. A `t23b-s7`,
en §5.quinquies.8, lo llevaban de 0,000 a 0,999. `u.soporte` cruza por 0,03: es el margen que
el checkpoint que lo reemplace no puede perder.

### 8.3 Prueba (test): la lectura única (3-oct-2026)

> **Primer intento, detenido.** La lectura se arrancó antes de decidir el ADR-23 y **se detuvo
> antes de producir ninguna métrica** (no quedó informe ni línea en
> `entrenamiento/splits/test-usage.jsonl`), porque la medición de D4 abrió una decisión que cambiaba
> la unidad de evaluación de LANL. Se hizo una vez decidido el ADR, con su unidad.

`python -m entrenamiento.evaluate --partition test --checkpoint models/checkpoints/stgcn-t23b-s9.pt
--checkpoint baseline` con el manifiesto `d3361043200c` (ventanas conjuntas de LANL). Informe:
`entrenamiento/reportes/test-split-v1-adr23-t23b-s9-baseline.json`; la lectura es la **única** línea de
`entrenamiento/splits/test-usage.jsonl` (2026-10-03T14:59Z, sha256 de `t23b-s9` `28aab0d0ee0a…`).
Población **sujetos**, IC 95 % por *bootstrap* de 200 remuestreos de ventanas:

| alcance | nodos-ventana (+) | `t23b-s9` ROC-AUC | baseline ROC-AUC | `t23b-s9` PR-AUC | baseline PR-AUC |
|---|---|---|---|---|---|
| **GLOBAL** | 1.473.569 (329) | **0,831** [0,804–0,854] | **0,848** [0,825–0,870] | 0,002 | 0,004 |
| identidad (`lanl-test`, tres fuentes) | 1.454.381 (150) | 0,786 [0,735–0,826] | 0,785 [0,748–0,828] | 0,001 | 0,001 |
| red (`cse-cic-test` + `ton-iot-test`) | 19.092 (167) | 0,672 [0,629–0,728] | 0,634 [0,595–0,686] | 0,027 | 0,024 |
| · `cse-cic-test` (Infilteration) | 18.626 (122) | 0,618 [0,573–0,660] | 0,574 [0,546–0,599] | 0,020 | 0,020 |
| · `ton-iot-test` (Backdoor) | 466 (45) | 0,670 [0,572–0,764] | **0,918** [0,898–0,941] | 0,206 | 0,482 |
| app/DB (`csic-test`) | 96 (12) | 1,000 | 1,000 | 1,000 | 1,000 |

**Lectura.** No se usa para ninguna decisión: test no vuelve a entrar al criterio de nada.

1. **El modelo servido no le gana al baseline de cold-start en el tramo que nunca vio.** En
   global los intervalos se solapan (0,831 contra 0,848, con el baseline arriba), en identidad
   empatan (0,786 contra 0,785) y en CSIC los dos son perfectos. Es la confirmación de lo que
   val ya decía: `t23b-s9` es un checkpoint **diagnóstico**, y el número a batir por el que lo
   reemplace es el del baseline, no el de `t23b-s9`.
2. **En red se reparten**: el modelo es mejor en Infilteration de CSE-CIC (0,618 contra
   0,574) y bastante peor en Backdoor de ToN-IoT (0,670 contra 0,918). Las dos familias
   fueron elegidas *a priori* por afinidad con el ADR-2; el baseline, que sólo mira novedad
   y validación, ordena mejor justo la que más se parece a «un par nuevo».
3. **A la prevalencia de LANL test (0,010 %) ningún PR-AUC pasa de 0,001.** Al umbral de
   operación el modelo marca el 29 % de los 150 positivos con precisión 0,000: es el
   argumento del ADR-17 (alertas por día cada 1000 activos), no un detalle.
4. **Val y test cuentan lo mismo** (val: 0,791 contra 0,827; test: 0,831 contra 0,848): el
   modelo por debajo del baseline, con intervalos que se tocan. `t23b-s9` no se eligió con
   este val (es anterior al protocolo), así que la coincidencia no dice nada de sobreajuste a
   val: eso se va a poder mirar recién con el primer checkpoint elegido con él (§8.4).

### 8.4 Prueba (test) del checkpoint servido antes de T-37: `t32c-s9` (3-oct-2026)

Es la fila de test del checkpoint que reemplazó a `t23b-s9`, leída **una vez y después de
promoverlo**. Son los argumentos de `t23b`, semilla 9, entrenados con el manifiesto `split-v1`
y la época elegida con su val (§5.septies.1). Comando: `python -m entrenamiento.evaluate --partition test
--checkpoint models/checkpoints/stgcn-t32c-s9.pt --checkpoint baseline`, con el manifiesto
`92e2366d18ee`. Informe: `entrenamiento/reportes/test-split-v1-t32c-s9-baseline.json`. Es la segunda
línea de `entrenamiento/splits/test-usage.jsonl` (2026-10-03T21:23Z, sha256 de `t32c-s9`
`14891185cb61…`); la primera es la de `t23b-s9` (§8.3). Población **sujetos**, IC 95 % por
*bootstrap* de 200 remuestreos de ventanas:

| alcance | nodos-ventana (+) | `t32c-s9` ROC-AUC | baseline ROC-AUC | `t23b-s9` ROC-AUC (§8.3) | `t32c-s9` PR-AUC | baseline PR-AUC |
|---|---|---|---|---|---|---|
| **GLOBAL** | 1.473.569 (329) | **0,827** [0,785–0,863] | **0,848** [0,825–0,870] | 0,831 | 0,004 | 0,004 |
| identidad (`lanl-test`) | 1.454.381 (150) | **0,736** [0,659–0,802] | 0,785 [0,748–0,828] | 0,786 | 0,001 | 0,001 |
| red | 19.092 (167) | 0,682 [0,646–0,736] | 0,634 [0,595–0,686] | 0,672 | 0,026 | 0,024 |
| · `cse-cic-test` (Infilteration) | 18.626 (122) | 0,630 [0,593–0,669] | 0,574 [0,546–0,599] | 0,618 | 0,016 | 0,020 |
| · `ton-iot-test` (Backdoor) | 466 (45) | 0,859 [0,810–0,922] | 0,918 [0,898–0,941] | 0,670 | 0,401 | 0,482 |
| app/DB (`csic-test`) | 96 (12) | 1,000 | 1,000 | 1,000 | 1,000 | 1,000 |

**Lectura.** Igual que en §8.3, no decide nada.

1. **El modelo servido no le gana al baseline en el tramo que nunca vio.**
   - En global los intervalos se solapan, con el baseline arriba (0,827 contra 0,848).
   - Contra `t23b-s9` queda igual (0,831).
   - En red mejora a los dos.
   - En Backdoor de ToN-IoT mejora mucho respecto de `t23b-s9` (0,859 contra 0,670), sin
     alcanzar al baseline.
2. **En identidad es el peor de los tres**: 0,736, contra 0,785 y 0,786.
3. **Primera medición de sobreajuste a val, que §8.3 dejaba pendiente.** `t32c-s9` es el
   primer checkpoint cuya época se eligió con este val. En LANL baja de **0,834 en val a 0,736
   en test** (−0,098). El baseline, que no elige nada, también baja entre esos tramos, pero
   menos (0,821 → 0,785, −0,036). `t23b-s9`, que no se eligió con este val, casi no se movió
   (0,792 → 0,786).
   - El exceso, unos 0,06, es la parte atribuible a elegir la época con val.
   - Con la prevalencia de LANL test (0,010 %, la cuarta parte de la de val) ese número es
     ruidoso: 150 positivos, IC de ±0,07.
   - No cambia la promoción, que se decidió con val. Sí deja escrito que el val de
     `split-v1` tiene que leerse con el criterio de selección en la cabeza.
4. **PR-AUC**: a la prevalencia de test ningún evaluador pasa de 0,004 en global. El
   argumento del ADR-17 (alertas por día cada 1000 activos) sigue en pie.

### 8.5 Prueba (test-2, `split-v2`) del checkpoint adoptado en T-37: `t37s-s11` (4-oct-2026)

Es la lectura que §5.septies pide **una vez y después del veredicto**, con la adoptada, el
baseline y `t32c-s9`.

- Comando: `python -m entrenamiento.evaluate --partition test --checkpoint
  models/checkpoints/stgcn-t37s-s11.pt --checkpoint models/checkpoints/stgcn-t32c-s9.pt
  --checkpoint baseline`, con el manifiesto `split-v2@e1b95b9ddc6c`.
- Informe: `entrenamiento/reportes/test-split-v2-t37s-s11.json`.
- Es la tercera línea de `entrenamiento/splits/test-usage.jsonl` (2026-10-04T05:21Z), y la primera
  bajo `split-v2`. La guarda `assert_test_not_reused` pasó: ningún dataset de test-2 se había
  leído antes.

Población **sujetos**, IC 95 % por *bootstrap* de 200 remuestreos de ventanas, umbral 0,8:

| alcance | nodos-ventana (+) | `t37s-s11` ROC-AUC | `t32c-s9` ROC-AUC | baseline ROC-AUC | al/d·1k (`t37s-s11` / `t32c-s9` / baseline) |
|---|---|---|---|---|---|
| **GLOBAL** | 3.184.941 (280) | 0,782 [0,748–0,812] | **0,836** [0,777–0,871] | 0,816 [0,774–0,846] | **186** / 773 / 5.427 |
| identidad (`lanl-test2`) | 3.167.176 (83) | **0,717** [0,630–0,798] | 0,649 [0,543–0,754] | 0,653 [0,580–0,717] | **177** / 758 / 5.316 |
| red | 17.765 (197) | **0,718** [0,699–0,747] | 0,627 [0,594–0,676] | 0,564 [0,518–0,618] | 5.996 / 10.546 / 74.686 |
| · `cse-cic-test2` (Infilteration) | 17.475 (162) | **0,698** [0,679–0,715] | 0,587 [0,555–0,615] | 0,520 [0,473–0,558] | — |
| · `ton-iot-test2` (Backdoor) | 290 (35) | 0,840 [0,803–0,886] | 0,845 [0,792–0,910] | **0,920** [0,896–0,945] | — |

La PR-AUC global no pasa de 0,002 para ningún evaluador; a la prevalencia de LANL test-2
(0,003 %) no informa.

**Lectura.** Como en §8.3 y §8.4, no decide nada: el veredicto es de val y ya estaba dado.

1. **Por pilar, la adoptada es la mejor de las tres.**
   - **Red:** 0,718 contra 0,564 del baseline, **con los intervalos separados**. Es la primera
     vez que un checkpoint le gana al baseline en un pilar de un tramo que nadie miró.
   - **Identidad:** 0,717 contra 0,653 y 0,649, con intervalos que se solapan (83 positivos).
   - Sólo en Backdoor de ToN-IoT el baseline queda arriba: 0,920 contra 0,840.
2. **En global, en cambio, es la peor de las tres:** 0,782, contra 0,816 del baseline y 0,836
   de `t32c-s9`. **No es una contradicción, es la agregación.** La ROC-AUC global junta en un
   solo orden dos redes que nunca coexisten:
   - en test-2, 197 de los 280 positivos son de red;
   - el 99,45 % de los negativos son de LANL.
   - Como la ROC-AUC se descompone por positivos,
     `AUC_global = (83/280)·AUC(P_LANL vs N) + (197/280)·AUC(P_red vs N)`.
   - Con `AUC(P_LANL vs N) ≈ AUC_identidad` (±0,006), el segundo término sale de la tabla:
     **0,810** para `t37s-s11`, 0,914 para `t32c-s9` y 0,885 para el baseline.
   - Eso mide si un atacante de CSE-CIC puntúa más alto que un usuario benigno de LANL, una
     comparación que ningún SOC hace: cada uno ve su propia red.
   - En val no pesaba, porque 269 de los 313 positivos eran de LANL.
   - **El criterio (b) de §5.septies se escribió en global**, con val en mente. Queda escrito
     para la próxima ronda: **el criterio tiene que ser por unidad o por pilar**, que es como
     se despliega.
3. **El tramo de LANL de test-2 es más difícil para los tres evaluadores.** De val a test-2:
   - `t37s-s11` baja 0,880 → 0,717 (−0,163);
   - el baseline, 0,821 → 0,653 (−0,168);
   - `t32c-s9`, 0,834 → 0,649 (−0,185).
   - El exceso por haber elegido con val que §8.4 medía (unos 0,06) **acá no aparece**: la
     adoptada baja igual que el baseline, que no elige nada.
   - El tramo tiene 83 positivos a 0,003 % de prevalencia, y `flows.txt` casi vacío
     (§2.quater).
4. **ADR-17:** la adoptada tira **186 alertas por día cada 1000 activos** en global, contra
   773 y 5.427. En LANL, 177 contra 758 y 5.316. Son cuatro y treinta veces menos con mejor
   ranking en el pilar. En red el número absoluto sigue siendo inviable (5.996), porque los
   NF-\* tienen prevalencias de 1 % a 12 % y ventanas chicas.
5. **`t32c-s9` contra sí mismo en dos tests.** Global 0,827 en test-1 y 0,836 en test-2;
   identidad 0,736 y 0,649; red 0,682 y 0,627. Los dos tests no son intercambiables: la
   variación entre tramos es del orden de los intervalos.
