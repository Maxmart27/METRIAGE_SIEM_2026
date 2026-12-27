# METRIAGE — SIEM cognitivo on-premise

**Sistema de Triaje Inteligente con IA Explicable y Enriquecimiento de Contexto Empresarial.**
Proyecto Final de Ingeniería (UADE) — Martín, Máximo y Fraga, Eugenia.

METRIAGE es una plataforma de triaje de alertas de ciberseguridad que corre entera dentro de la
red de la organización. Recibe telemetría de endpoints, servidores, bases de datos y equipos de
red, la modela como un grafo, detecta comportamientos anómalos con una red neuronal
espaciotemporal sobre ese grafo (STGCN) y explica cada alerta al analista: qué conexiones la
sostienen, qué variables la empujaron y por qué, en español. Cuando el analista resuelve un
incidente, el grafo incorpora su veredicto y las alertas siguientes lo reflejan.

---

## Qué hace

- **Ingesta omnívora** de cuatro pilares de telemetría —identidad (autenticaciones), host
  (ejecución de procesos), red (conexiones) y aplicaciones y bases de datos— más equipos de red
  por SNMPv3, con un contrato de evento común y una clave por agente.
- **Detección por novedad estructural:** un backbone de relaciones validadas y una capa de
  actividad efímera. Lo que aparece en la actividad sin estar validado («este usuario nunca se
  había autenticado en este host», «estas dos máquinas nunca habían hablado») es la señal que el
  STGCN combina con el comportamiento temporal de cada activo. Es lo que permite ver un
  movimiento lateral.
- **IA explicable en dos ejes:** GNNExplainer dice qué parte del grafo sostiene la alerta;
  Integrated Gradients dice qué variable pesó y con qué signo, con barras que suman exactamente
  el score. La justificación se redacta con plantillas deterministas: **sin LLM generativo**.
- **Feedback del analista con consecuencia observable:** un falso positivo gradúa las
  conexiones al backbone y la alerta deja de repetirse mientras no aparezca algo nuevo; una
  amenaza confirmada sube la severidad de las alertas siguientes sobre ese activo. Son reglas
  deterministas sobre el grafo: el modelo no se reentrena con los veredictos.
- **Arranque en una organización nueva:** un período de observación, aprobado por un
  administrador, siembra el backbone con el tráfico habitual (y, opcionalmente, con el
  directorio LDAP/AD).
- **Operación de SOC:** bandeja de incidentes con SLA y escalación, fusión de alertas, playbooks
  por técnica MITRE, grafo investigable K-hop, búsqueda de logs, dashboard, reportes en PDF.
- **Seguridad y cumplimiento:** RBAC, MFA, privacidad por rol con seudónimos, personal de
  terceros con alcance y doble aprobación, auditoría encadenada y cadena de custodia de la
  evidencia (sellos firmados, preservación legal, paquete pericial).
- **On-premise de punta a punta:** ningún servicio consulta nada fuera de la red; funciona
  igual en un entorno aislado.

## Cómo funciona

```
agentes / SNMP ──► ingest-gateway ──► Redis Streams ──► workers (Drain3)
                                                           ├──► ClickHouse (eventos, evidencia)
                                                           └──► Neo4j (grafo: backbone + actividad)
inference (STGCN, cada 60 s) ──► alertas (PostgreSQL) ──► xai-nlg (GNNExplainer + IG + plantillas)
                                                           ──► soc-api (RBAC) ──► consola METRIAGE
veredicto del analista ──► cambio en el grafo + reglas deterministas en la ventana siguiente
```

| Capa | Tecnología |
|---|---|
| Recolección | Vector / Fluent Bit (agentes), colector SNMPv3 propio |
| Ingesta | FastAPI + Redis Streams |
| Normalización | Drain3 |
| Persistencia | ClickHouse · Neo4j Community · Redis · PostgreSQL |
| Detección | STGCN en PyTorch (`models/stgcn.py`) |
| Explicación | GNNExplainer + Integrated Gradients + NLG por plantillas |
| API del SOC | FastAPI, JWT local, RBAC |
| Consola | React + TypeScript + Cytoscape.js + Recharts, servida por nginx |

El detalle está en [`docs/architecture.md`](docs/architecture.md).

---

## Puesta en marcha rápida

Requisitos: Docker Engine 25+ con Compose v2, 16 GB de RAM (8 GB más swap como mínimo), 30 GB
de disco libre y salida a internet **sólo para construir y para el primer arranque**. La guía
completa, con la verificación y la solución de problemas, es
[`docs/despliegue.md`](docs/despliegue.md).

```bash
git clone <url-del-repositorio> metriage && cd metriage

# 1. Configuración: ANTES del primer arranque (las contraseñas quedan en los volúmenes).
#    Crea el .env desde .env.example y completa todos los secretos con valores nuevos.
python3 deploy/generar_env.py      # en Windows: python deploy/generar_env.py

# 2. Construir y levantar (la primera vez tarda 15–30 minutos)
docker compose --profile web build
docker compose --profile web up -d

# 3. Verificar: todo «healthy» o «Exited (0)» a los pocos minutos
docker compose --profile web ps -a
```

Después:

1. Abrí `http://<host>:5173`, entrá con **`admin` / `admin`** y **cambiá la contraseña** en el
   acto (menú de usuario → *Cambiar mi contraseña*).
2. Desactivá las cuentas de ejemplo y creá las reales (*Sistema → Configuración → Usuarios y
   roles*).
3. Conectá los agentes ([`deploy/vector/vector.toml`](deploy/vector/vector.toml) es la
   configuración de referencia).
4. Abrí un **período de observación** (*Configuración → Backbone*) para que el sistema aprenda
   qué es tráfico habitual antes de alertar.

Sin `SOC_JWT_SECRET` ni `INGEST_API_KEY` la API del SOC y el gateway **no arrancan**: vienen
vacíos a propósito en `.env.example`, porque un valor de ejemplo que funcione sería un secreto
publicado.

---

## Documentación

| Documento | Para qué |
|---|---|
| [`docs/despliegue.md`](docs/despliegue.md) | Instalar, verificar, poner a trabajar, operar, respaldar y resolver problemas. Checklist de producción |
| [`docs/manual-de-uso.md`](docs/manual-de-uso.md) | Qué se hace en cada pantalla de la consola y con qué rol |
| [`docs/architecture.md`](docs/architecture.md) | Cómo funciona por dentro: capas, grafo, detección, explicación, feedback, resiliencia |
| [`docs/api.md`](docs/api.md) | Referencia de las dos APIs (ingesta y SOC) |
| [`docs/design-decisions.md`](docs/design-decisions.md) | Las decisiones de diseño (ADR) y su justificación |
| [`docs/custodia.md`](docs/custodia.md) | Cadena de custodia: ceremonia de claves, verificación, preservación legal, paquete pericial |
| [`docs/colector-snmp.md`](docs/colector-snmp.md) | Colector SNMPv3 para equipos de red |
| [`docs/references.md`](docs/references.md) | Bibliografía |
| [`frontend/README.md`](frontend/README.md) | Desarrollo de la consola |

---

## Estructura del repositorio

| Carpeta | Contenido |
|---|---|
| `services/` | Los servicios del sistema: `ingest_gateway`, `workers`, `inference`, `xai_nlg`, `soc_api`, `maintenance`, `evidence_sealer`, `snmp_collector` y la librería `common` |
| `models/` | El STGCN, los gates de promoción, el registro de modelos y el checkpoint entregado (`checkpoints/stgcn-t37s-s11.pt`) |
| `db/` | Esquemas y migraciones de PostgreSQL, ClickHouse y Neo4j (se aplican solos en cada arranque) |
| `deploy/` | Configuración de referencia del agente Vector y plantilla del inventario SNMP |
| `frontend/` | La consola METRIAGE |
| `tests/` | Pruebas del sistema |
| `docker-compose.yml`, `.env.example` | El despliegue completo y su configuración |

Tres carpetas son de desarrollo y **no forman parte del sistema**: `entrenamiento/` (cómo se
entrenó y evaluó el modelo con datasets públicos), `demo/` (el escenario de la demostración) y
`herramientas_dev/`. Ningún servicio las importa ni ninguna imagen las copia; se pueden borrar
sin afectar al sistema. Cada una tiene su propio README.

## Pruebas

```bash
pip install -e . -r services/common/requirements.txt   # más el requirements.txt de cada servicio
pytest -m "not integration and not model"              # suite que no necesita las bases
pytest -m integration                                  # con el stack levantado
ruff check .
```

## Licencia

© 2026 Máximo Martín y Maria Eugenia Fraga. **Todos los derechos reservados.** El código se
publica para su consulta; para usarlo, modificarlo o distribuirlo hace falta el permiso de ambos
autores. Los componentes de terceros conservan sus licencias. Ver [`LICENSE`](LICENSE).
