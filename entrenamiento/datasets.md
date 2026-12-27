# Datasets de entrenamiento

Catálogo, presupuesto de disco y reglas para incorporar otro. Los datasets **no se
commitean**: van en `entrenamiento/datos/raw/` (ver `.gitignore`).

> **Estado (oct-2026).** Cargados y medidos: los NF-\*-v3 del **pilar 3**, **LANL**
> (`auth`/`proc`/`flows`: P1, P2 y P3, T-10) y **CSIC 2010** (P4, T-11); el checkpoint
> servido, `stgcn-t37s-s11`, se entrenó con los siete bajo el protocolo `split-v2` (train y
> val idénticos a `split-v1`; `entrenamiento/training.md` §2.quater y §5.septies.3). El
> manifiesto por defecto, `split-v3`, saca CSIC y suma **AIT-LDS v2** en los cuatro pilares; lo
> entrenado con ese corpus no se adoptó. **CERT r4.2**
> está descargado y su loader (T-21) quedó **diferido por decisión**; **Mordor y Loghub**
> (T-20), diferidos; **OpTC**, descartado (T-22).
>
> **Alcance: los cuatro pilares, construidos y medidos** — cada uno tiene que llegar a la
> tabla de resultados por pilar. Un pilar cargado pero no medido no cuenta. Con el
> corpus de hoy, tres de los cuatro F1 intra-pilar no son medibles (`entrenamiento/training.md`
> §5.quater); la tabla se llena con el próximo reentrenamiento.

---

## Presupuesto: 30 GB, y por qué alcanza

**El presupuesto es un conjunto de trabajo, no una suma.** El pipeline es
`archivo crudo → ClickHouse + Neo4j`. Una vez cargado, el crudo es descartable si queda
registrado qué se cargó. **Cargar uno, borrarlo, cargar el siguiente**: el techo deja de ser
la suma de los datasets y pasa a ser el más grande de todos.

**Nunca descomprimir.** El loader lee el `.gz` en streaming o directamente de stdin, y
filtra al vuelo:

```bash
python -m entrenamiento.datos.loaders.lanl --source auth --path entrenamiento/datos/raw/auth.txt.gz …
zcat auth.txt.gz | python -m entrenamiento.datos.loaders.lanl --source auth --path - …
```

LANL descomprimido son **89 GB**; comprimido y en streaming entra sin problema. Los loaders
tienen que aceptar stdin además de `--path`. Runbook completo en
[`entrenamiento/training.md`](training.md) §3.

**Costos escondidos que también salen de los 30 GB** — contarlos antes de repartir:

| Qué | Aprox. |
|---|---|
| Imágenes Docker con torch (`inference`, `xai-nlg`) | varios GB |
| Volúmenes de ClickHouse y Neo4j | crece con lo cargado (ClickHouse comprime bien, LZ4/ZSTD) |
| Checkpoints `.pt` | MB |

---

## Los cuatro pilares

Encuadre de Bollinger, Enright & Valites, *Crafting the InfoSec Playbook* (O'Reilly, 2015),
cap. 7 «Tools of the Trade» y cap. 4 (enfoque data-centric).

| Pilar | Qué detecta | Nodos | Aristas | Cubierto por |
|---|---|---|---|---|
| **P1 — Identidad y comportamiento** | fraude de identidad, viaje imposible, fuerza bruta, insider | `usuario`, `cuenta`, `host` | `AUTENTICO_EN` | LANL `auth` (cargado) · CERT r4.2 (diferido) |
| **P2 — Endpoints** | malware, inyección de procesos, *living off the land*, ransomware | `host`, `binario`, `archivo` | `EJECUTO` | LANL `proc` (cargado) · Mordor (diferido) |
| **P3 — Red** | botnets, DDoS, escaneo, exfiltración | `ip`, `host` | `CONECTO` | NF-\*-v3 · LANL `flows` (cargados) |
| **P4 — Aplicaciones y BD** | SQLi, XSS, anomalías web | `url`, `objeto_db`, `ip` | `PIDIO`, `CONSULTO` | CSIC 2010 (cargado) |

**Los cuatro no son cuatro modelos: son cuatro clases de arista sobre el mismo grafo**
(ADR-11). La novedad estructural del ADR-2 se generaliza sin cambiar una coma. Las cinco
aristas de la tabla son las de `services/common/graph.py::ACTIVITY_RELS` (T-09);
`USO_DISPOSITIVO`, `ENVIO_MAIL`, `CREO_PROCESO` y `ESCRIBIO`, que el plan preveía para CERT y
Mordor, no existen en el vocabulario: entran, si entran, con sus loaders (T-21, T-20).

**La instancia de proceso no es nodo** (ADR-11): el binario sí; la instancia va agregada como
feature del host y su detalle a ClickHouse. Si cada `svchost.exe` fuera nodo, el grafo
explota en la primera hora.

---

## Prioridad 1 — LANL · tres pilares con las mismas identidades — cargado (T-10)

**Kent, A. D. (2015), *Comprehensive, Multi-Source Cyber-Security Events*, Los Alamos
National Laboratory.** DOI 10.17021/1179829 · <https://csr.lanl.gov/data/cyber1/>

- **58 días** de una red corporativa **real**, 1.648.275.307 eventos, 12.425 usuarios,
  17.684 computadoras, 62.974 procesos.
- **~12 GB comprimidos el release completo** (cinco elementos). Descomprimido: **89 GB** —
  por eso se procesa en streaming y **nunca** se descomprime a disco.
  > **Corrección (ago-2026):** una versión anterior de este documento decía «~12 GB
  > comprimido para `auth.txt`». Los 12 GB son **el release entero**, no ese archivo.
- Archivos: `auth.txt.gz` (P1), `proc.txt.gz` (P2), `flows.txt.gz` (P3), `dns.txt.gz`,
  **`redteam.txt.gz` (4,8 KB)**.

**Por qué es la compra más importante del plan, y no por su tamaño:**

1. **Ground truth de movimiento lateral, real y a nivel de arista.** `redteam.txt` marca 749
   eventos de un ejercicio de red team por (tiempo, usuario, host origen, host destino). Es
   exactamente lo que consume el ADR-2. El patrón que en NF-\* hubo que **inyectar
   sintéticamente** acá está etiquetado.
2. **Identidades unificadas entre pilares.** Usuarios, computadoras, procesos y puertos están
   de-identificados como un conjunto único a través de todos los elementos: `U1` es el mismo
   `U1` en todos los archivos. **Es el único dataset público donde el grafo multipilar es
   real y no un pegoteo de testbeds sin relación entre sí.** Un usuario que se autentica en
   un host, arranca un proceso ahí y genera flujos hacia otro: eso en NF-\* + CERT + Mordor
   no existe, porque las entidades de cada uno son universos disjuntos.
3. **Tasa base realista** — sólo el **0,0000713 %** de las ocurrencias está marcado como
   maliciosa. Es incómodo para entrenar y es *el* número que hace creíble cualquier
   afirmación sobre despliegue (ver §«Tasa base» abajo).

**Lo que cuesta.** El desbalance es brutal: 749 positivos sobre mil millones de eventos.
Estrategia: quedarse con las ventanas que contienen actividad de red team más un muestreo de
las benignas, y **declarar el ratio de muestreo en la salida del loader y en el paper** — no
esconderlo en el código. Los identificadores son pseudónimos (`C17693`, `U748@DOM1`): con el
ADR-10 son ids de nodo perfectamente válidos.

**Loader:** `entrenamiento/datos/loaders/lanl.py` (`--source auth|proc|flows`; modos `seed` /
`load` / `report` / `reset`; lee el `.gz` en streaming o stdin). Las etiquetas están **sólo
en `auth`** (`redteam.txt`); `proc` y `flows` entran con `label = 0` y cada carga lo dice. El
pilar sale de `--source`. Lo cargado y sus números (pares del backbone, eventos, positivos,
ventanas con novedad) están en el runbook de [`entrenamiento/training.md`](training.md) §3.

---

## Prioridad 2 — CSIC 2010 HTTP (P4) · el pilar más barato — cargado (T-11)

**Torrano Giménez, Pérez Villegas & Álvarez Marañón (2010), CSIC.**

- ~36 k peticiones normales + ~25 k anómalas (SQLi, XSS, command injection, path traversal),
  etiquetadas, sobre una tienda web.
- La plantilla de Drain3 sobre URLs distingue estructura de parámetros.
- Grafo `ip -> url`, chico y limpio. **Es el dataset ideal para probar el pipeline multipilar
  de punta a punta.**
- No tiene línea temporal real: usar `--seed-rows` / `--offset`.

**Loader:** `entrenamiento/datos/loaders/csic.py` (`seed` / `load` / `report` / `reset`).
Runbook en [`entrenamiento/training.md`](training.md) seccion 3.

### El archivo que está en disco no es el del release

`entrenamiento/datos/raw/csic_database.csv` (28,2 MB) es la variante **tabulada** —una fila por
petición, con las cabeceras ya partidas en columnas—, **no** los tres `.txt` crudos
(`normalTrafficTraining`, `normalTrafficTest`, `anomalousTrafficTest`). Diecisiete columnas,
la primera **sin nombre**:

```
'', Method, User-Agent, Pragma, Cache-Control, Accept, Accept-encoding, Accept-charset,
language, host, cookie, content-type, connection, lenght, content, classification, URL
```

| Medición | Valor |
|---|---|
| Filas | **61.065** |
| `classification` 0 / 1 | 36.000 normales · **25.065 anómalas (41,0 %)** |
| Orden del archivo | **por clase**: filas 0–35.999 normales, 36.000–61.064 anómalas |
| Métodos | GET 43.088 · POST 17.580 · PUT 397 |
| URLs distintas **con** query | 13.498 |
| Endpoints distintos (`path`) | **1.643** |
| `JSESSIONID` distintos | **61.065 — uno por fila** |

La etiqueta viene **duplicada**: la columna sin nombre (`Normal`/`Anomalous`) y
`classification` (`0`/`1`). El loader exige que coincidan.

### Tres trampas de parseo que rompen calladas

1. La columna `URL` trae el protocolo pegado: `http://localhost:8080/tienda1/index.jsp
   HTTP/1.1`. Hay que cortar en el primer espacio antes de parsear.
2. El percent-encoding es **latin-1**, no UTF-8 (`%F1`=ñ, `%E9`=é, `%F3`=ó). Decodificar con
   el default deja mojibake **en `raw_message` y en las plantillas de Drain3**.
3. `connection` y `lenght` (sic, con el typo en la cabecera) traen el **header entero**
   (`Content-Length: 68`), no el valor, y en los GET vienen vacías: el esquema no es el
   mismo entre GET y POST.

### La decisión que el dataset obliga a tomar: no hay IP de cliente

`host` es el **servidor** (`localhost:8080`) y la cookie es un `JSESSIONID` distinto en cada
fila — un nonce por petición, no una identidad. O sea que CSIC **viola la regla 1** de
«Reglas para incorporar otro dataset»: no trae ningún identificador de cliente estable. Y
sin extremo origen no hay arista `ip -> url` ni alerta, porque una alerta se emite sobre un
**sujeto** y la URL es objeto (adenda del ADR-11).

El loader **construye** la población: `--clients N` (default 16) direcciones `10.90.0.*`, de
las cuales `--attacker-clients K` (default 2) son las únicas que emiten las peticiones
anómalas; las normales se reparten entre todas, atacantes incluidos. El reparto es por CRC32
del `JSESSIONID`, determinista con `--seed`.

**Repara una omisión del dataset, no inventa estructura** —en un despliegue real el access
log trae la IP del cliente, y el origen de una petición HTTP es el cliente, que es a quien el
ADR-2 etiqueta—, pero el costo se declara: **la identidad correlaciona con la etiqueta**, que
es el patrón que produjo el F1 1.000 de NF-UNSW. Por eso **el F1 de CSIC no es comparable con
el de LANL**, y por eso los atacantes también emiten
tráfico normal: uno que sólo atacara tendría el backbone vacío y cada arista suya sería
novedad por ser él, no por lo que pidió.

### Y la que decide qué puede medirse: dos familias de anomalía

Medido (`--dry-run` lo imprime para la franja que se va a cargar):

| Familia | Peticiones | Qué la delata |
|---|---|---|
| Sobre los **28 endpoints legítimos** | **19.557 (78 %)** | Sólo el **payload** (SQLi/XSS en query o cuerpo). El par ya está en el backbone: **no hay novedad estructural** |
| Sobre **1.613 endpoints que sólo aparecen en ataques** | **5.508 (22 %)** | «Este cliente nunca había pedido este endpoint» — el ADR-2 literal (`.bak`, `.old`, `.INC`, `_cti_pvt/access.cnf`, traversal) |

De los 1.121 endpoints con tres apariciones o menos, **el 100 % son anómalos**. Es la
diferencia entre «el sistema detecta el pilar 4» y «el sistema detecta CSIC», y hay que
decirla antes de que la pregunten.

### El nodo es el path, no la URL

13.498 URLs con query contra 1.643 endpoints. El corolario del ADR-11 —un tipo de entidad
entra como nodo sólo si su conjunto es acotado— manda quedarse con el path; el query y el
cuerpo son evidencia y viven en ClickHouse y en el `raw_message`. Si el query entrara en la
identidad, **cada inyección SQL fabricaría un nodo nuevo** y el grafo explotaría en la
primera carga (restricción #3).

---

## AIT-LDS v2 · los cuatro pilares en una misma red — con loader

**Landauer et al. (2022), *AIT Log Data Set V2.0*, AIT Austrian Institute of Technology.** Logs:
Zenodo 5789064 (CC BY-NC-SA 4.0). Netflows etiquetados: Zenodo 13168643 (CC BY 4.0).

Cada *testbed* es una organización simulada de ~22 equipos durante cuatro días, con una cadena de
ataque de varios pasos etiquetada por línea de log y por flujo.
Se usan tres, uno por tramo de `split-v3`: `russellmitchell` (train), `santos` (val) y `fox`
(test: el loader lo rechaza sin `--abrir-test`).

**Loader:** `entrenamiento/datos/loaders/ait.py`. Lee `<testbed>.zip` y
`<testbed>_netflows.zip` en streaming, con seis fuentes: `auth` y `vpn` (P1), `audit` (P2),
`flows` (P3), `http` y `dns` (P4). Las seis de un testbed llevan el mismo `--rebase-end`, porque
forman ventanas conjuntas. Las decisiones del mapeo y el uso están en el docstring del módulo.

**El checkpoint servido no se entrenó con este corpus**: los modelos que sí, no cumplieron el
criterio de adopción (`docs/design-decisions.md`, «Alternativas evaluadas y no incorporadas»).

---

## Prioridad 3 — Mordor / OTRF *Security Datasets* (P2) — diferido (T-20)

<https://github.com/OTRF/Security-Datasets> · cientos de MB seleccionando técnicas.

JSON de Sysmon y Windows Event Log **mapeados a MITRE ATT&CK**, por técnica. Un uso barato:
escenarios deterministas de test con una técnica ATT&CK por archivo. Etiqueta implícita
(todo el archivo es la técnica X): sirve para positivos, no para medir precisión.

---

## Prioridad 4 — CERT Insider Threat **r4.2** (P1) — descargado, loader diferido (T-21)

**Glasser & Lindauer (2013), CMU-SEI.**

> **Usar r4.2, NO r6.2.** Es más chico y tiene **catorce veces más positivos**:
>
> | Versión | Tamaño | Usuarios | Insiders | Carácter |
> |---|---|---|---|---|
> | **r4.2** | la más chica de las tres | 1.000 | **70** (7.316 actividades anómalas) | «aguja densa» |
> | r5.2 | 10,37 GB | 2.000 | 99 (10.306 anómalas) | intermedio |
> | r6.2 | 22,18 GB | 4.000 | **5** | «aguja dispersa» |
>
> Una versión anterior de este documento recomendaba r6.2. Era la peor de las dos: el doble
> de disco para catorce veces menos señal.

- Aporta lo que ningún NetFlow tiene: **horario laboral, rol, jefe, unidad** — el «contexto
  empresarial» del título del PFI. El **volcado LDAP mensual** es, literalmente, el inventario
  de activos y organigrama que `architecture.md` pide para sembrar el backbone sin cold start.
- **Descartar `file.csv`** al descargar: trae contenidos de archivo que este proyecto no usa y
  es lo que infla el tarball.
- **Costo real:** las etiquetas **no vienen en columna**, están en `answers/` como listas de
  eventos por escenario. Presupuestar un día entero sólo para el traductor.
- Es **sintético**. Por eso se usa junto a LANL, que es real.
- **Estado:** `r4.2.tar.bz2` está en `entrenamiento/datos/raw/`. El loader y el traductor de
  `answers/` (T-21) quedaron **diferidos por decisión**: no se empiezan sin una decisión
  nueva.

---

## Transversal — Loghub / LogPAI (para el parser) — diferido (T-20)

**He, Zhu, He & Lyu (2020)**, arXiv:2008.06448. Elegir 2-3 logs chicos (Apache, Linux,
Zookeeper): ~2 GB.

**Es para el *parser*, no para el detector.** Mide la estabilidad de Drain3 (plantillas nuevas
por millón de líneas) con texto de aplicación real. Salvo HDFS
y BGL casi no trae etiquetas de ataque, y las que trae son de **fallas de sistema**, no de
intrusión. Usarlo para entrenar el STGCN sería un error de encuadre.

---

## NF-\*-v3 (P3) — qué se conserva y qué se suelta

| Dataset | Tamaño | Decisión |
|---|---|---|
| **NF-UNSW-NB15-v3** | ~0,6 GB | **Se conserva** — base de comparación contra el histórico |
| NF-CSE-CIC-IDS2018-v3 | ~4,2 GB | **Se suelta.** Su aporte era la señal **saliente** (Infiltration, Bot); `redteam.txt` de LANL la da real y etiquetada por arista |
| NF-ToN-IoT-v3 | ~5,3 GB | **Se suelta.** Tercer régimen de red que LANL `flows` cubre mejor y con identidades compartidas |
| NF-BoT-IoT-v3 | — | Descartado: 99,7 % ataques |

«Se suelta» es el **crudo**, no lo cargado: los tres siguen en ClickHouse y forman parte del
corpus con el que se entrenó el checkpoint servido (`stgcn-t37s-s11`, siete datasets:
`entrenamiento/training.md` §5.septies.3). Soltar el crudo libera 9,5 GB para LANL, que aporta más por
gigabyte, y **no invalida** ningún checkpoint: el `.pt` y lo cargado siguen; lo que se pierde
es la posibilidad de re-cargar sin volver a bajarlos.

### Nota que sigue valiendo: por qué hacía falta más de uno

El primer entrenamiento usó **sólo NF-UNSW-NB15-v2** y alcanzó val F1 0.968. Servido sobre
otra topología dio `sigmoid ≈ 0` en todos los nodos y con el **orden invertido**. La ablación
mostró qué había aprendido:

| Feature anulada | Δ logit | Lectura |
|---|---|---|
| `in_bytes_log` | **−19.2** | *la* señal aprendida: ataque = host que **recibe** |
| `out_flows` | +16.5 | conexiones **salientes** → las lee como benignas |
| `novel_edges` | **+11.9** | **signo invertido**, contra ADR-2 |

En UNSW-NB15 los ataques son DoS, exploits y fuzzers: la víctima es un servidor que
**recibe**. Un movimiento lateral hace lo contrario: **envía**.

---

## Descartado: DARPA OpTC

**~1 TB de telemetría eCAR.** No entra en 30 GB ni con filtrado agresivo, y el filtrado en sí
requiere leer el TB entero. **Fuera del plan.** El pilar 2 lo cubren LANL `proc` (real, con
identidades compartidas) y Mordor (barato, por técnica ATT&CK).

Si en el futuro hay disco: Anjum, Iqbal & Hamelin (2021), arXiv:2103.03080, y filtrado en el
borde con `--event-types PROCESS,FLOW,FILE` y `--days`.

---

## Alternativas baratas, si algo no llega

| Dataset | Tamaño | Aporta | Reserva |
|---|---|---|---|
| **CIDDS-001** | ~1 GB | Red PyME emulada con **tráfico interno**, que es justo lo que a NF-\* le falta. Etiquetas Benign/Attacker/Victim | Flujos unidireccionales y esquema propio: hay que extender el mapeo |
| **EVTX-ATTACK-SAMPLES** | ~100 MB | Logs de Windows mapeados a ATT&CK; mismo rol que Mordor | Etiqueta implícita |
| **CTU-13** | ~2 GB (netflow bidireccional) | Botnet real con C2 saliente y movimiento lateral SMB | Esquema Argus propio |
| **ADFA-LD / ADFA-WD** | MB | Muy barato | **Trazas de syscalls sin estructura de grafo**: aporta poco a un modelo de grafo |

---

## La tasa base — el número que hay que reportar

NF-\* tiene entre 5 % y 39 % de ataques; LANL, que es tráfico corporativo real, tiene
**0,0000713 %**: cinco o seis órdenes de magnitud. Un F1 medido con 39 % de prevalencia no
dice nada sobre la precisión al 1e-6. La métrica que corresponde —**alertas por día cada
1000 activos** al umbral de operación— y por qué, están en el **ADR-17**
(`design-decisions.md`; su medición, T-25, quedó diferida a la tesis) y en la última fila de
la tabla de resultados por pilar.

---

## Reglas para incorporar otro dataset

1. **Identificadores consistentes de entidad**, no direcciones IP. El nodo es
   `(tipo, namespace, id)` (ADR-10). Un pseudónimo estable como `C17693` sirve; un id que
   **cambia entre filas**, no. Para los NF-\*, `require_ip_columns` sigue exigiendo las
   columnas de IP **para ese pilar**.
2. **Etiqueta**, en cualquier granularidad, más su traductor a **etiqueta por nodo-ventana**.
3. **Marca temporal**, idealmente. Sin ella, cortar el baseline por filas (`--seed-rows`).
4. **Mapeo de columnas** explícito y con test: en los NF-\* vía `_NF_FIELD_ALIASES`
   (`services/common/schemas.py`); LANL y CSIC traen el suyo en su loader.
5. **Namespace propio** (`--namespace`): los testbeds usan rangos RFC1918 solapados.
6. **Pilar declarado** + columna `pillar` en `siem.events`. No es un flag suelto: en LANL
   sale de `--source` (no se puede pedir `proc` con pilar de red), en CSIC es una constante
   del loader (`PILLAR = "appdb"`) y en los NF-\* lo fija `nf_row_to_event`; el test de
   mapeo lo afirma por archivo. `Event.pillar` defaultea a `network`, así que un olvido
   entraría como red **en silencio**.
7. **Período de baseline, sin excepción.** La fuga temporal de la Fase 10 no era un problema
   de NetFlow: era sembrar el backbone con las filas que se entrenan. **En LANL es peor**: un
   par usuario→host se repite miles de veces y basta **una** en el baseline para que deje de
   ser novedad para siempre.
8. **Streaming obligatorio** para todo lo que pese más de 2 GB comprimido. El loader acepta
   stdin.
9. **Test de mapeo** en el mismo commit: fila cruda → `Event` esperado.
10. **Borrar el crudo después de cargar**, dejando registro de qué se cargó.

### Candidatos evaluados y no incorporados

| Dataset | Por qué era interesante | Por qué no |
|---|---|---|
| **DARPA OpTC** | Endpoints a escala real, red team vs blue team | ~1 TB: no entra en el presupuesto |
| **NF-BoT-IoT-v3** | Completaba la familia NF-\* | 99,7 % ataques: no enseña a discriminar |
| **LANL Unified Host & Network** (2018) | 90 días, host + red | Redundante con el release de 2015, que ya cubre P1+P2+P3 |

> **Corrección (ago-2026).** «LANL — IPs anonimizadas → no hay topología que construir»
> estaba en esta tabla y **el descarte era erróneo**: era consecuencia del modelo nodo=IP, no
> una propiedad del dataset. Los identificadores de LANL son pseudónimos **consistentes entre
> archivos**, que es más de lo que ofrece cualquier otro candidato. Con el ADR-10, LANL pasó
> a ser **prioridad 1**. Se deja escrito el cambio en vez de borrar la fila: por qué se
> descartó algo y por qué volvió es material de tesis.

---

## Citación

- **LANL** — Kent, A. D. (2015). *Comprehensive, Multi-Source Cyber-Security Events*. Los
  Alamos National Laboratory. DOI 10.17021/1179829.
- **CERT** — Glasser, J., & Lindauer, B. (2013). *Bridging the Gap: A Pragmatic Approach to
  Generating Insider Threat Data*. IEEE Security and Privacy Workshops.
- **CSIC 2010** — Torrano Giménez, C., Pérez Villegas, A., & Álvarez Marañón, G. (2010). CSIC.
- **Loghub** — Zhu, J., He, S., He, P., Liu, J., & Lyu, M. R. (2020). arXiv:2008.06448.
- **NF-\* v3** — Luay, M., Layeghy, S., Hosseininoorbin, S., Sarhan, M., Moustafa, N., &
  Portmann, M. (2025). *Temporal Analysis of NetFlow Datasets for NIDS*. arXiv:2503.04404.
- **NF-\* feature set** — Sarhan, M., Layeghy, S., & Portmann, M. (2022). *Towards a Standard
  Feature Set for NIDS Datasets*. Mobile Networks and Applications.

La bibliografía completa está en [`docs/references.md`](../docs/references.md).
