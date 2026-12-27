# CLAUDE.md — METRIAGE, SIEM cognitivo on-premise

> Este archivo lo lee Claude Code automáticamente al iniciar cada sesión.
> Es el punto de entrada de contexto del proyecto. El detalle vive en `docs/`.

## Qué es el proyecto

Plataforma de **triaje inteligente de alertas de ciberseguridad con IA explicable**,
on-premise: los datos, los modelos y el veredicto se quedan en la red de la organización.
Procesa telemetría de cuatro pilares (identidad, host, red, aplicaciones y bases de datos) más
equipos de red por SNMPv3, la modela como un grafo, detecta anomalías con un STGCN y explica
cada alerta al analista del SOC.

Contexto académico: Proyecto Final de Ingeniería (UADE) — Martín & Fraga, "Sistema de
Triaje Inteligente con IA Explicable y Enriquecimiento de Contexto Empresarial".

**Objetivo central:** reducir la fatiga de alertas resolviendo falsos positivos de forma
autónoma (sólo bajo la regla determinista de supresión) y reduciendo falsos negativos
mediante el feedback del analista —que se traduce en cambios del grafo y en reglas
deterministas, no en reentrenamiento del modelo— y el contexto empresarial de los activos.

## Restricciones innegociables (leer antes de proponer cualquier cosa)

1. **Cero LLM generativo**, local o remoto, en la detección, la explicación o la
   redacción. El NLG es por plantillas deterministas. **Esta no se relaja nunca** — es la
   mitad del argumento de la tesis. **Tampoco entra como dependencia**: ni clientes de
   API de LLM, ni runtimes locales de modelos generativos, ni orquestadores.
2. **Eficiencia de memoria (anti-graph-explosion).** El grafo nunca duplica aristas para
   eventos repetitivos: muta contadores (`ON MATCH SET count = count + 1`) y aplica TTL
   agresivo sobre la capa de actividad.
   Corolario: un tipo de entidad entra como **nodo** sólo si su conjunto es acotado y la
   relación es estable (usuario, host, binario, endpoint); si no, entra **agregado como
   feature** y su detalle queda en ClickHouse. Por eso la instancia de proceso no es nodo
   (ADR-11).
3. **Ningún secreto que funcione vive en el repositorio.** Los literales de
   `services/common/config.py` son *defaults* (pydantic-settings resuelve
   entorno > `.env` > default), y los dos que protegen algo vienen vacíos a propósito:
   `SOC_JWT_SECRET` e `INGEST_API_KEY`. **Los servicios se niegan a arrancar sin ellos** —
   un default plausible es un secreto publicado, y con él cualquiera que lea el código
   firma un token de `admin` o inyecta telemetría. Al agregar un setting sensible:
   default vacío, validación bloqueante en el `lifespan`, y `.env.example` sin valor.

**Sin red externa.** Todo servicio funciona sin salir de la red: ningún servicio cloud ni
consulta externa, ni siquiera opcional. Un despliegue aislado funciona igual.

**Dependencias de terceros: permitidas (ADR-21).** Las restricciones no prohíben librerías:
limitan qué sale de la red, qué genera texto, cómo crece el grafo y dónde viven los secretos.
Una librería entra si cumple los cinco criterios del ADR-21:
- corre dentro de la red y no consulta servicios externos;
- no es ni envuelve un LLM generativo;
- no manda datos de la organización por su cuenta;
- viene del índice oficial y está mantenida;
- se declara en el `requirements.txt` del servicio que la usa.

## Stack tecnológico

| Capa | Elemento | Rol |
|------|----------|-----|
| Recolección | Vector / Fluent Bit | Agentes en endpoints → JSON esquema común (tipo ECS); referencia en `deploy/vector/vector.toml` |
| Recolección | Colector SNMPv3 (`snmp-collector`, perfil `snmp`) | Equipos de red: TRAP/INFORM y polling authPriv → `Event` → gateway con clave de agente propia (ADR-30, `docs/colector-snmp.md`) |
| Ingesta | FastAPI (#1) async | 202 Accepted inmediato + Redis Streams; sobre con SHA-256, clave por agente |
| Normalización | Drain3 | Extrae log key estructural |
| Persistencia | ClickHouse | Disco forense columnar: logs crudos, sobres, plantillas, evidencia |
| Persistencia | Neo4j Community | Grafo topológico: backbone + actividad |
| Persistencia | Redis | Cola de ingesta y cuarentena |
| Persistencia | PostgreSQL | RBAC, ciclo de vida de alertas, resoluciones, registro de modelos, auditoría encadenada |
| Inferencia | PyTorch (STGCN propio, `models/stgcn.py`) | Bucle cada 60 s sobre una ventana de 5 min; **29 features por bloque de pilar (`multipilar_v4`) + adyacencia `Σ_r w_r·Â_r` sobre 6 clases de arista**. Se sirve **`stgcn-t37s-s11`**, que `model-init` promueve con sus gates en cada `up`. `conv="gcn"` (`gin` existe y no se adoptó) |
| XAI (estructura) | GNNExplainer | Qué parte del grafo: subgrafo culpable (2 saltos, ADR-5) |
| XAI (features) | Integrated Gradients | Qué variable y con qué signo, **derivado del modelo** (ADR-15). **No reemplaza a GNNExplainer: es el otro eje.** Cumple completitud contra la referencia «sin novedad y todo validado»; `method`/`params`/`model_version` persistidos; `python -m services.xai_nlg.audit` cruza atribución y gates |
| NLG | Python (plantillas deterministas) | Traduce XAI + aristas de la ventana + fichas → justificación |
| SOC | FastAPI (#2) | API de alertas, subgrafos K-hop, feedback; RBAC, privacidad por rol, terceros, custodia |
| Mantenimiento | `graph-maintenance` | Poda (ADR-8), SLA, período de observación y directorio LDAP (ADR-29) |
| Custodia | `evidence-sealer` (perfil `custodia`) | Sellos de época Ed25519, WORM (ADR-26, `docs/custodia.md`) |
| Frontend | React + Cytoscape.js (METRIAGE, `frontend/`) | Incidentes, grafo K-hop, IA Análisis, búsqueda de logs, dashboard, reportes, configuración |

Dos superficies FastAPI **separadas** a propósito: ingesta (alta tasa de eventos) vs SOC
(pocos analistas, RBAC estricto). No fusionarlas.

## Modelo de grafo (la decisión de diseño más importante)

El grafo es **semi-estático**: un backbone permanente + una capa de actividad efímera.

- **Backbone (permanente, sin TTL):** relaciones validadas: `[:VALIDADO]` (sembrado al aprobar
  un período de observación, ADR-29) y `[:MANTIENE_AUTORIZADO]` (graduado por el veredicto
  «falso positivo»). Una vez agregada, la arista se queda estática. El backbone NO se poda.
- **Actividad (efímera, con TTL + contadores):** `[:CONECTO]`, `[:AUTENTICO_EN]`, `[:EJECUTO]`,
  `[:PIDIO]`, `[:CONSULTO]`, todas `{count, bytes, last_seen}`.
- **`[:CONFIRMADO_MALICIOSO]`:** veredicto de amenaza; no es backbone, no atenúa la novedad.

**Poda de NODOS = política del SOC, no TTL de la base (ADR-8).** La decide
`services/maintenance/retention.py` con los plazos de `soc_settings`; precedencia conservado →
nunca · backbone → nunca · malicioso → ventana corta · resto → ventana común, desde
`n.last_seen`. Conservar es una **propiedad** del nodo (nunca una arista) y exige una razón.

**Regla crítica:** el grafo que consume la GNN por ventana = `backbone ∪ actividad de la
ventana`, **incluyendo pares que no están en el backbone**. Una conexión novedosa es la
**señal de anomalía** (máscara de novedad estructural, ADR-2). Esto es lo que permite detectar
movimiento lateral. No filtrar esas aristas.

**Identidad del nodo (ADR-10).** La clave es `f"{tipo}:{namespace}:{id}"` con
`tipo ∈ {ip, host, usuario, proceso, archivo, url, objeto_db, cuenta}` (`schemas.node_key`).
Un usuario llamado `admin` no es el mismo nodo que un host llamado `admin`. La telemetría viva
usa namespace vacío y el worker normaliza sus usuarios y hosts (`services/common/identidad.py`).
Las entidades con columna legacy (`src_ip`/`dst_ip`) entran al grafo con esa cadena
(`graph.graph_node_id`).

**Los cuatro pilares son cuatro clases de arista sobre el mismo grafo (ADR-11).** «Este usuario
nunca se había autenticado en este host» (P1), «este host nunca había ejecutado este binario»
(P2), «estas dos máquinas nunca habían hablado» (P3), «este cliente nunca había pedido este
endpoint» (P4). Son la misma pregunta. Las alertas se emiten sólo sobre **sujetos** (`ip`,
`host`, `usuario`, `cuenta`); los objetos son evidencia.

**El tipo de arista (validada vs no-validada) es una feature que la GNN consume**
(`novel_edges`, `validated_frac`, la clase de relación en la adyacencia), no sólo metadato en
Neo4j. Es el corazón de la reducción de falsos positivos (ADR-4).

**Backbone de un despliegue nuevo (ADR-29).** Período de observación abierto por un admin; las
alertas del alcance se retienen; al vencer, propuesta filtrada; nada se siembra sin la
aprobación de un admin; lo sembrado se revierte por lote o por par.

## Cómo encaja el STGCN

STGCN asume conjunto de nodos fijo **y adyacencia fija dentro de la ventana**. Diseño elegido =
**Opción A** (ADR-3): adyacencia fija dentro de la ventana + la actividad entra como señal
temporal sobre nodos y aristas. Alternativa futura si las aristas estructurales necesitaran
aparecer/desaparecer entre snapshots: EvolveGCN.

Los pesos de un GCN son de dimensión `features × features`, independientes de N: se entrena con
un backbone y se sirve con uno más grande; sólo se recalcula la adyacencia normalizada.

Un checkpoint con otro esquema de features se **rechaza** (ADR-12) y la inferencia sirve el
detector determinista de arranque en frío. **Nunca indexar `features` por posición**: siempre
`loader.feature_index(...)`. Toda feature nueva se registra en `FEATURE_SCALING` y tiene
productor, o el loader no arranca. Un cambio de esquema invalida todo checkpoint anterior.

## Bucle de feedback (consecuencia topológica y reglas deterministas)

El analista cierra la alerta en el frontend (`/analysis`, panel de resolución) y la API SOC
traduce el veredicto en una consecuencia observable sobre las alertas siguientes. **Esas son
las únicas consecuencias reales de una resolución: el cambio topológico en el grafo y dos
reglas deterministas basadas en esa topología.**

- **falso positivo** → `[:MANTIENE_AUTORIZADO]` en Neo4j (la arista gradúa de actividad a
  backbone). En la ventana siguiente `novel_edges` cae y `validated_frac` sube, y
  `scoring.apply_feedback_policy` **suprime** la alerta (regla determinista de supresión) —
  salvo que el activo establezca una conexión estructuralmente nueva, en cuyo caso vuelve a
  dispararse.
- **amenaza confirmada** → `[:CONFIRMADO_MALICIOSO]`. Las alertas futuras sobre ese activo
  **suben un escalón de severidad**, con el motivo en `alerts.severity_reason`.

Todo veredicto se registra en `alert_resolutions` + `audit_log` y se puede revertir.

**Honestidad técnica:** no hay aprendizaje. La supresión y la escalada son reglas
deterministas basadas en topología, aplicadas sobre el score. **Los pesos del STGCN no cambian
a partir del feedback: no hay fine-tuning ni reentrenamiento desde `alert_resolutions`** (por
diseño: el entrenamiento etiqueta desde `siem.events.label`, la verdad de terreno de los
datasets). Decirlo así en la defensa.

## Convenciones

- Idioma del proyecto y de la documentación: español.
- Python 3.11+, tipado con type hints, `ruff`. FastAPI async donde aplique.
- Gestión de paquetes Python: `uv` o `pip` con `requirements.txt` por servicio. Una
  dependencia nueva va en el del servicio que la usa (ADR-21).
- Todo servicio debe poder correr localmente vía `docker compose` y funcionar sin red externa.
- Al escribir el módulo NLG: plantillas puras, cero llamadas a modelos generativos.
- Al escribir Cypher: siempre `MERGE` con `ON MATCH SET` para contadores; nunca `CREATE`
  que duplique aristas de actividad.
- **Imports absolutos con nombre completo** (`from services.soc_api.deps import ...`). Todos
  los servicios son paquetes (directorios con `guion_bajo`, `__init__.py`); en el host,
  `pip install -e .` los expone; en los contenedores, `PYTHONPATH=/app`. Entrypoints:
  FastAPI vía `uvicorn services.<svc>.app:app`; batch/poll vía
  `python -m services.<svc>.<módulo>`.
- **El código de desarrollo vive aparte del sistema, en tres carpetas que se borran para
  entregar el sistema sin ellas:**
  - `entrenamiento/`: protocolo de partición, entrenamiento, evaluación, reportes, carga de
    datasets y su catálogo (`entrenamiento/datasets.md`, runbook en `entrenamiento/training.md`);
  - `demo/`: el guion de la defensa y su escenario (`demo/demo.md`, `demo/demo-defensa.md`);
  - `herramientas_dev/`: el shim de hosts que comparten las otras dos.

  Ni `services/` ni `models/` las importan (`tests/test_carpetas_de_desarrollo.py`), ningún
  Dockerfile las copia y no se listan en `pyproject.toml`. Se corren desde la raíz con
  `python -m` (`python -m entrenamiento.train`, `python -m demo.demo_defensa`), y sus tests
  viven con ellas. Del entrenamiento, el sistema sólo necesita el checkpoint en
  `models/checkpoints/`. Un módulo nuevo que sólo sirve para entrenar o para la demo va en su
  carpeta, no en `services/`.
- **Documentación del sistema:** describe lo que el sistema hace y cómo se despliega, no
  la historia de cómo se construyó. Un cambio de comportamiento se refleja en el documento que
  le toca (tabla de abajo); una decisión de diseño nueva, en un ADR nuevo de
  `docs/design-decisions.md`.

## Verificación

- Suite pura: `pytest -m "not integration and not model"`; con el stack arriba,
  `pytest -m integration`.
- Un cambio que toca detección, grafo o feedback no está terminado hasta que
  `python -m demo.demo_defensa --escena ciclo` da **86/86 y exit 0** con el backbone de LANL en
  el grafo (mientras exista `demo/`).
- Al reentrenar: el F1 no es la métrica que importa (prevalencias de 5–39 % en NF-\* contra
  0,00007 % en LANL); reportar alertas/día cada 1000 activos (ADR-17) y desconfiar de un F1 que
  sube. Un traductor de etiquetas mal hecho **no falla: entrena mal, en silencio** — cada uno
  entra con su test de mapeo.

## Documentación

| Documento | Contenido |
|---|---|
| `README.md` | Qué hace el sistema, puesta en marcha rápida, mapa del repositorio |
| `docs/despliegue.md` | Instalación, verificación, primeros días, operación, respaldo, problemas, checklist de producción |
| `docs/manual-de-uso.md` | Qué se hace en cada pantalla y con qué rol |
| `docs/architecture.md` | Capas, grafo, detección, explicación, feedback, resiliencia, escala, límites |
| `docs/api.md` | Endpoints de las dos APIs |
| `docs/design-decisions.md` | ADR vigentes y alternativas evaluadas |
| `docs/custodia.md` | Cadena de custodia: ceremonia de claves, verificación, preservación, paquete pericial |
| `docs/colector-snmp.md` | Colector SNMPv3 |
| `docs/references.md` | Bibliografía |
| `frontend/README.md` | Desarrollo del frontend |
