# Decisiones de diseño (ADR)

Las decisiones que definen el sistema, cada una con su justificación y sus consecuencias. La
numeración se conserva porque el código las cita (`ADR-10`, `ADR-27`…); los números que faltan
corresponden a alternativas que no forman parte del sistema y están resumidas al final.
Las referencias completas, en [`references.md`](references.md).

**Índice**

| Tema | ADR |
|---|---|
| Grafo y detección | [1](#adr-1--grafo-semi-estático-backbone-permanente--actividad-efímera) · [2](#adr-2--la-novedad-estructural-es-la-señal-de-anomalía) · [3](#adr-3--stgcn-sobre-backbone-fijo-opción-a) · [4](#adr-4--el-tipo-de-arista-es-una-feature-que-la-gnn-consume) · [10](#adr-10--el-nodo-se-identifica-por-tipo-namespace-id-no-por-ip) · [11](#adr-11--los-cuatro-pilares-son-cuatro-clases-de-arista-sobre-el-mismo-grafo) · [12](#adr-12--features-por-bloque-de-pilar-con-máscara-de-disponibilidad) · [13](#adr-13--agregación-con-camino-propio-e-invariancia-a-la-identidad) · [18](#adr-18--adyacencia-almacenamiento-disperso-operador-denso) · [19](#adr-19--el-grafo-vivo-es-de-la-telemetría-viva) · [29](#adr-29--el-backbone-de-un-despliegue-nuevo-sale-de-un-período-de-observación-con-aprobación) |
| Explicación | [5](#adr-5--gnnexplainer-por-snapshot) · [15](#adr-15--integrated-gradients-junto-a-gnnexplainer-no-en-su-lugar) |
| Arquitectura y operación | [6](#adr-6--dos-superficies-fastapi-separadas) · [8](#adr-8--la-retención-de-nodos-es-política-del-soc-no-ttl-de-la-base) · [21](#adr-21--dependencias-de-terceros-permitidas-bajo-criterios) · [30](#adr-30--los-equipos-de-red-entran-por-snmpv3-con-un-colector-que-es-un-agente-más) · [32](#adr-32--tolerancia-a-fallos-de-la-ingesta-al-menos-una-vez-sin-duplicados) |
| Seguridad, privacidad y evidencia | [25](#adr-25--privacidad-por-rol-se-enmascara-en-la-presentación) · [26](#adr-26--cadena-de-custodia-evidencia-detectable-si-se-altera) · [27](#adr-27--personal-tercerizado-bajo-control-de-la-organización) |
| Entrenamiento del modelo | [17](#adr-17--la-métrica-de-operación-es-alertas-por-día) · [22](#adr-22--partición-cronológica-train--val--test-aislada-por-procedencia) · [23](#adr-23--ventanas-conjuntas-para-las-fuentes-de-una-misma-organización) |
| Evaluadas y no incorporadas | [9, 14, 16, 24, 28, 31 y GIN](#alternativas-evaluadas-y-no-incorporadas) |

---

## Grafo y detección

### ADR-1 — Grafo semi-estático: backbone permanente + actividad efímera

**Decisión.** Un **backbone** permanente de relaciones validadas (`[:VALIDADO]`,
`[:MANTIENE_AUTORIZADO]`), sin TTL ni contadores, y sobre él una **capa de actividad** efímera
(`[:CONECTO {count, bytes, last_seen}]` y las demás clases del ADR-11), con TTL y contadores.

**Por qué.** El analista necesita una vista estable de lo que «siempre tiene que estar», y el
grafo no puede crecer sin límite. Separar en dos capas resuelve las dos cosas: el backbone da
visibilidad y un prior de legitimidad y no se poda; la actividad muta contadores en vez de
duplicar aristas y vence sola.

**Cómo crece el backbone.** Por dos caminos: el veredicto «falso positivo» de un analista
gradúa las aristas de la alerta (`[:MANTIENE_AUTORIZADO]`), y la aprobación de un período de
observación siembra lo habitual (`[:VALIDADO]`, ADR-29). Una vez en el backbone, la arista es
estática.

### ADR-2 — La novedad estructural es la señal de anomalía

**Decisión.** El grafo que consume el modelo en cada ventana es `backbone ∪ actividad de la
ventana`, **incluidos los pares que no tienen arista en el backbone**. Una conexión que aparece
en la actividad y no en el backbone se marca como novedosa y es la principal feature de
anomalía.

**Por qué.** Si el modelo sólo ponderara aristas ya validadas, una conexión entre dos nodos que
nunca hablaron sería invisible, y ése es exactamente el patrón de un movimiento lateral. La
novedad no es un ruido que filtrar: es la señal.

**Referencias.** Euler (King & Huang, NDSS 2022) replantea el movimiento lateral como detección
de aristas anómalas; Jbeil (Khoury et al., IEEE S&P 2024) critica los enfoques de grafo fijo
que ignoran la evolución de las redes empresariales.

### ADR-3 — STGCN sobre backbone fijo (Opción A)

**Decisión.** El motor es un **STGCN** con adyacencia fija dentro de la ventana; la actividad de
conexión entra como señal temporal (peso o feature) que varía bucket a bucket.

**Por qué.** El STGCN asume un conjunto de nodos y una adyacencia fijos. Dentro de una ventana
de 5 minutos el conjunto de nodos es el de la ventana y la adyacencia es la unión del ADR-2, así
que el supuesto se cumple. Los pesos de una convolución de grafo son `features × features`,
independientes de N: el mismo modelo sirve redes de cualquier tamaño, sólo se recalcula la
adyacencia normalizada. Está implementado en PyTorch puro (`models/stgcn.py`), sin librerías de
grafos.

**Alternativa.** Si las aristas estructurales tuvieran que aparecer y desaparecer entre
snapshots, EvolveGCN (Pareja et al., AAAI 2020). No hizo falta.

### ADR-4 — El tipo de arista es una feature que la GNN consume

**Decisión.** La distinción entre arista validada y no validada entra al tensor del modelo
(`novel_edges`, `validated_frac` y la clase de relación en la adyacencia), no queda como
metadato en Neo4j.

**Por qué.** Es el mecanismo de reducción de falsos positivos: el modelo, entrenado con datos
etiquetados, aprende que una conexión validada por un humano tiene menor prior de anomalía. Si
el backbone sólo viviera en Neo4j, el veredicto del analista no cambiaría nada de lo que el
modelo ve.

**Consecuencia.** En servicio no hay aprendizaje a partir del feedback: el veredicto cambia el
grafo, las features de la ventana siguiente lo reflejan y los pesos no se tocan.

### ADR-10 — El nodo se identifica por `(tipo, namespace, id)`, no por IP

**Decisión.** La clave de nodo es `f"{tipo}:{namespace}:{id}"`, con `tipo ∈ {ip, host, usuario,
proceso, archivo, url, objeto_db, cuenta}` (`schemas.node_key`).

**Por qué.** Lo que un grafo de seguridad necesita son **identificadores consistentes**; la IP
es un caso particular. Un pseudónimo opaco pero estable (`U748@DOM1`) es un id válido; lo que
no sirve es uno que cambia entre filas.

**Consecuencias.** El tipo entra en la clave: un usuario y un host llamados `admin` son nodos
distintos. La telemetría viva usa namespace vacío (`usuario::jdoe`) y sus usuarios y hosts se
normalizan en el worker (ADR-29); las IPs entran como la dirección.

### ADR-11 — Los cuatro pilares son cuatro clases de arista sobre el mismo grafo

**Decisión.** Un solo grafo con nodos tipados y aristas de actividad tipadas: `[:CONECTO]` (red),
`[:AUTENTICO_EN]` (identidad), `[:EJECUTO]` (host), `[:PIDIO]` y `[:CONSULTO]` (aplicación y
bases), todas con contadores y bajo `MERGE … ON MATCH SET`. El backbone y
`[:CONFIRMADO_MALICIOSO]` relacionan pares de cualquier tipo.

**Por qué.** La novedad estructural del ADR-2 se generaliza sin cambios: «este usuario nunca se
había autenticado en este host», «este host nunca había ejecutado este binario», «estas dos
máquinas nunca habían hablado», «este cliente nunca había pedido este endpoint». Es la misma
pregunta. El sistema no aprende cuatro dominios: aprende una relación y la aplica a cuatro
clases de evidencia.

**Qué es nodo.** Sólo lo que tiene un conjunto acotado y una relación estable. El binario
(nombre + hash) sí; la instancia de proceso (PID, línea de comandos) no: si cada `svchost.exe` de
cada host fuera un nodo, el grafo explotaría en la primera hora. La instancia vive en ClickHouse
como evidencia y llega al modelo agregada en las features del host.

**Sujetos y objetos.** Una alerta se emite sobre un **sujeto** (`ip`, `host`, `usuario`,
`cuenta`): algo que actúa y que un analista puede aislar o validar. Un **objeto** (`proceso`,
`archivo`, `url`, `objeto_db`) hace novedosa la arista de quien lo tocó y aparece en la
evidencia, pero no genera alertas propias (`graph.SUBJECT_TYPES`, `scoring.select_alerts`).

### ADR-12 — Features por bloque de pilar, con máscara de disponibilidad

**Decisión.** `X = [comunes | P1 | P2 | P3 | P4 | máscara]`: once features comunes, un bloque por
pilar y cuatro columnas binarias de **máscara** («este nodo tuvo telemetría de este pilar en
esta ventana»). Esquema `multipilar_v4`, 29 columnas, compuesto en `loader.FEATURE_NAMES`. En
el entrenamiento se anulan bloques enteros de pilar al azar (*pillar dropout*).

**Por qué.** Sin la máscara, un 0 en «logins fallidos» significa a la vez *no hubo logins
fallidos* y *no hay sensor de identidad en este host*, que son cosas opuestas. El *dropout*
enseña el régimen de visibilidad parcial: es lo que hace que el modelo sirva en un despliegue
que sólo tiene parte de los pilares.

**Consecuencias.**
- Cada feature declara su política de escalado (`count`, `log`, `bounded`); una sin política o
  sin productor rompe el arranque, en vez de entrar como una columna en cero que el modelo leería
  como «no pasó».
- El checkpoint guarda el esquema (`feature_schema` con los nombres ordenados). Un `.pt` de otro
  esquema **no se sirve**: la inferencia lo rechaza con el motivo y usa el detector de arranque
  en frío. Un cambio de esquema exige reentrenar.
- La criticidad y el rol del activo no son features: las edita el analista sin historial, y el
  entrenamiento leería el valor de hoy sobre ventanas del pasado.

### ADR-13 — Agregación con camino propio e invariancia a la identidad

**Decisión.** La convolución de grafo usa normalización simétrica más un **camino propio**
(`self_weight`: `x' = W₁·x + W₂·agg`), y el modelo es invariante a la identidad del nodo: el id
nunca es entrada y ninguna feature lo correlaciona.

**Por qué.** Con la agregación por media, un atacante que barre nueve víctimas ve su propia
evidencia diluida 10:1 en el promedio: es la limitación de expresividad que Xu et al. (ICLR
2019) demuestran para los GCN frente al test de Weisfeiler-Lehman. El camino propio la corrige.
La invariancia evita que el modelo aprenda «es una de estas IPs» en lugar del comportamiento: el
modelo es equivariante a permutaciones (lo fija un test y uno de los gates), y las features
estructurales (`degree`, `local_clustering`, `k_core`) describen la posición del nodo sin
identificarlo.

**Alternativa evaluada.** Agregación inyectiva tipo GIN (`conv="gin"`): existe en el código y
viaja en el checkpoint, pero se midió con varias semillas y no pasó los gates de signo, así que
el modelo servido usa `conv="gcn"`.

### ADR-18 — Adyacencia: almacenamiento disperso, operador denso

**Decisión.** Las muestras de entrenamiento guardan la adyacencia como `edge_index` y la
densifican bajo demanda; el operador del modelo sigue siendo denso, una matriz por clase de
relación (`Σ_r w_r·Â_r`).

**Por qué.** Densa, una ventana de ~3.000 nodos ocupa 39 MB y cientos de ventanas no entran en
memoria; con `edge_index` ocupa ~100 KB. En inferencia, en cambio, el operador denso puntúa esa
ventana en ~0,1 s: no es el cuello de botella. Un canal de relación vacío aporta exactamente 0 y
se saltea.

### ADR-19 — El grafo vivo es de la telemetría viva

**Decisión.** Las cargas masivas de datasets escriben los eventos en ClickHouse y, si
corresponde, su backbone en Neo4j, pero **no escriben aristas de actividad** en el grafo vivo.

**Por qué.** El worker marca la actividad con la hora de escritura. Un dataset histórico cargado
entraría entero en la ventana viva de la inferencia y diluiría el tráfico real. El entrenamiento
no necesita esa actividad: la reconstruye desde ClickHouse. Los backbones de datasets conviven
en Neo4j sin costo para el camino vivo, porque la lectura del backbone se acota a los nodos de
la ventana.

### ADR-29 — El backbone de un despliegue nuevo sale de un período de observación, con aprobación

**Contexto.** El ADR-2 mide la novedad contra el backbone, pero en una organización nueva el
backbone está vacío: todo es novedoso y el detector alerta sobre todos los activos.

**Decisión.**
1. **Período de observación** abierto por un administrador sin alcance, global o acotado
   (rangos CIDR, lista de activos o ambos), de 7 días por defecto. Dos períodos vivos no pueden
   compartir un activo o un rango.
2. **Retención.** Durante el período, las alertas del alcance se calculan y se guardan
   **retenidas** (estado terminal `retained`): una por activo y por día, con el score máximo y
   las ocurrencias. No entran a la bandeja, al SLA, a los KPIs ni al XAI, y no admiten veredicto.
3. **Propuesta al vencer**, armada desde la telemetría viva de ClickHouse más los pares
   usuario–equipo del directorio. Quedan afuera los pares con un extremo externo (fuera de
   RFC 1918 y de los rangos propios), los que no alcanzan la repetición mínima (días distintos y
   ocurrencias), los logins fallidos, los de amenazas confirmadas y lo que ya es backbone.
4. **Aprobación de un administrador**, con exclusiones por par, por activo o por origen. Sólo
   entonces se escribe `[:VALIDADO]` (con `r.source`, `r.lote` y `r.origen`), y la inferencia
   reevalúa la última ventana de cada activo retenido: lo que sigue sobre el umbral pasa a la
   bandeja.
5. **Reversión** por lote o por par, con motivo obligatorio. La reversión sólo toca lo sembrado
   por este mecanismo, nunca un `[:MANTIENE_AUTORIZADO]` ni un backbone de otro origen.
6. **Directorio LDAP/AD opcional**, dentro de la red, con TLS obligatorio y sincronización
   periódica: completa las fichas (nombre, rol como `title (department)`, dueño como el
   `manager`) en columnas propias y propone sus pares usuario–equipo; nunca siembra solo.
7. **Normalización única** de la telemetría viva en el worker: usuario = `sAMAccountName` en
   minúsculas y sin dominio, host = nombre corto en minúsculas. El sobre sellado conserva lo que
   envió el agente.
8. **Lectura** de la sección con el permiso `backbone:read` (rol `lead`), sin alcance.

**Consecuencias.**
- **Un atacante activo durante el período puede quedar validado** si su tráfico pasa los
  filtros. Los filtros y la revisión del administrador lo acotan, no lo eliminan.
- Durante el período, la detección sobre el alcance es retrospectiva (al aprobar). Si el período
  se cancela, sus retenidas quedan como histórico.
- Dos cuentas homónimas de dominios distintos se fusionan: es el límite de una regla de
  identidad única.
- Sembrar cambia la entrada del modelo, no sus pesos.

---

## Explicación

### ADR-5 — GNNExplainer por snapshot

**Decisión.** GNNExplainer aplicado sobre la ventana de la alerta, restringido al subgrafo de 2
saltos del activo.

**Por qué.** GNNExplainer está pensado para grafos estáticos; como el conjunto de nodos y la
adyacencia son fijos dentro de la ventana (ADR-3), la explicación por snapshot es estable. Dos
saltos es el campo receptivo del STGCN (dos capas de grafo), así que restringirse a ese subgrafo
no aproxima: el logit del activo es exacto. Un tope de nodos acota los activos muy conectados y
marca la explicación como truncada.

**Alternativa.** Con un modelo de tiempo continuo harían falta T-GNNExplainer o TempME. No
aplica.

### ADR-15 — Integrated Gradients junto a GNNExplainer, no en su lugar

**Decisión.** Cada explicación trae **dos bloques**: GNNExplainer (qué parte del grafo:
subgrafo y magnitud de la máscara de features, sin signo) e **Integrated Gradients** (qué
variable y con qué signo).

**Por qué dos.** Responden preguntas distintas. GNNExplainer sostiene la narrativa («estas
conexiones nuevas») que el NLG cruza con Neo4j para nombrar activos. IG dice cuánto empujó cada
variable y hacia dónde, **derivado del modelo**: un signo declarado a mano puede mostrar en
pantalla lo contrario de lo que el modelo hace, sin que nadie lo note.

**Por qué IG.** El STGCN es diferenciable: IG cuesta del orden de 50 evaluaciones, es
determinista y cumple **completitud** —las atribuciones suman exactamente
`logit(x) − logit(referencia)`—, así que las barras del panel suman el score. La **referencia**
es explícita: el mismo activo sin novedad y con todo validado. La explicación se lee como «el
score subió de X a Y por esto».

**Consecuencias.**
- Cada explicación persiste `method`, `params` (pasos, tolerancia, referencia, logits, brecha de
  completitud) y `model_version`: misma ventana y mismo modelo, misma atribución.
- Se reporta la fidelidad de los dos bloques (`fidelity+`, `fidelity−`, `sparsity`).
- `python -m services.xai_nlg.audit` cruza la atribución media de las alertas reales con el gate
  de signo del mismo modelo: si discrepan, hay un error que de otro modo no se vería.
- Sin modelo servido, la atribución queda `unavailable` y lo dice.

**Referencias.** Sundararajan, Taly & Yan (ICML 2017); comparada con SHAP, LIME, GraphLIME,
GraphSVX y SubgraphX.

---

## Arquitectura y operación

### ADR-6 — Dos superficies FastAPI separadas

**Decisión.** El gateway de ingesta y la API del SOC son servicios distintos.

**Por qué.** Perfiles opuestos: la ingesta recibe muchos eventos por segundo de procesos
desatendidos, autenticados por clave; la del SOC sirve a pocos analistas con RBAC estricto.
Fusionarlas obliga a comprometer el endurecimiento de las dos.

### ADR-8 — La retención de nodos es política del SOC, no TTL de la base

**Decisión.** Un activo se queda en el grafo si un analista lo **conservó** (con una razón). Lo
demás se poda por inactividad, desde `n.last_seen`, con plazos que el SOC edita
(*Configuración → Retención*). Precedencia:

| Condición del nodo | Se poda |
|---|---|
| Conservado por un analista | nunca |
| En el backbone | nunca |
| Con `[:CONFIRMADO_MALICIOSO]` | ventana corta (3 días por defecto) |
| El resto | ventana común (30 días por defecto) |

La aplica `services/maintenance/retention.py`.

**Por qué.** Un job de la base no puede leer la política del SOC, y una regla «huérfano →
borrar» combinada con el TTL de la actividad olvidaría a las máquinas de la empresa a los pocos
días. El nodo malicioso dura menos a propósito: un *password spray* deja cientos de IPs externas
confirmadas de una vez, y conservarlas sería la explosión de grafo que se quiere evitar. Como se
mide desde la última actividad, un atacante que sigue apareciendo no se poda.

**Consecuencias.** Al podar un nodo malicioso se pierden sus aristas, no el veredicto: sigue en
`alert_resolutions`, de donde sale la escalada de severidad. La conservación es una propiedad del nodo, nunca una
arista (una arista contaminaría la máscara de novedad), y su fuente es PostgreSQL. Un nodo sin
marca temporal no se poda.

### ADR-21 — Dependencias de terceros: permitidas bajo criterios

**Decisión.** Se puede sumar una librería si cumple los cinco criterios:

1. corre dentro de la red y no consulta servicios externos;
2. no es ni envuelve un LLM generativo (ni clientes de API, ni runtimes locales, ni
   orquestadores);
3. no envía datos de la organización por su cuenta (bajar paquetes o pesos públicos al
   construir no cuenta);
4. viene del índice oficial, con licencia abierta y mantenimiento activo;
5. se declara en el `requirements.txt` del servicio que la usa.

**Por qué.** Lo que se protege es qué sale de la red y qué genera texto, no quién escribió el
código. Reescribir a mano lo que una librería mantenida resuelve suma código propio sin sumar
soberanía.

**Consecuencias.** Cada dependencia suma superficie de cadena de suministro; para producción,
las versiones se congelan con hash. Reemplazar una implementación propia por una librería (por
ejemplo, PyG en lugar del `GraphConv` propio) es un cambio de modelo: pasa por los gates.

### ADR-30 — Los equipos de red entran por SNMPv3, con un colector que es un agente más

**Decisión.** Un servicio aparte (`snmp-collector`, perfil `snmp`) recibe TRAP e INFORM y
consulta a los equipos del inventario, traduce cada OID a `Event` y lo entrega a
`POST /events/batch` con **su propia clave de agente**. El gateway y los workers no cambian.

- Sólo **SNMPv3 authPriv** (HMAC-SHA-2, AES-128); un usuario USM global con las frases en
  archivos montados de sólo lectura.
- Catálogo de fábrica (traps del RFC, cambios de configuración, alarmas de hardware) más una
  tabla configurable; un OID desconocido entra como `snmp_trap` genérico y un equipo fuera del
  inventario se rechaza.
- Polling de `sysUpTime`, `usmStats` e `ifOperStatus` que emite **sólo al cambiar**.
- Los eventos de estado entran al grafo: `IP de gestión -[:CONECTO]-> host::<equipo>`; las
  fallas de autenticación y los cambios de configuración con usuario, como `[:AUTENTICO_EN]`.
- Buffer en memoria de 10.000 eventos y tope de tasa por equipo.

**Consecuencias.** Una arista por equipo con contador, nunca una por trap. Sin la clave de agente,
el usuario USM o sus frases, no arranca. Un equipo que sólo ofrece SHA-1, DES o AES-256 no se
integra. El modelo entregado no vio eventos SNMP al entrenar. Detalle en
[`colector-snmp.md`](colector-snmp.md).

### ADR-32 — Tolerancia a fallos de la ingesta: al menos una vez, sin duplicados

**Decisión.**
1. **Escritura idempotente.** El worker pregunta por clave primaria qué eventos del lote ya
   están en ClickHouse y escribe sólo los que faltan; repone la raíz de Merkle de un lote que
   quedó sin ella. Todas las aristas del lote van en una transacción de Neo4j. Ante una base
   caída, reintenta el mismo lote con espera exponencial sin repetir etapas confirmadas.
   ClickHouse hace fsync de cada INSERT de evidencia.
2. **Reclamo y cuarentena.** Lo pendiente se reclama cada 30 s aunque haya tráfico. Un mensaje
   que una base rechaza se aísla procesando de a uno y al 5.º intento va a la cuarentena, con
   una copia durable en `siem.ingest_descartes`.
3. **XAI por alerta.** Una alerta que no se puede explicar no frena a las demás: a la 3.ª falla
   queda con una explicación «no disponible».
4. **Una transacción por alerta** al persistirla.
5. **Contenedores observables.** Healthcheck en los servicios de aplicación (HTTP o latido del
   bucle), vigilante en el worker, Redis con techo de memoria y `appendfsync` configurable.
6. **API del SOC.** `/health` con plazo por sonda; reconexión perezosa a ClickHouse.
7. **Gateway.** El lote de un request se encola en una sola transacción.

**Consecuencias.** Filas, raíces y topología quedan exactamente una vez; los contadores de Neo4j
pueden contar de más si un mensaje vuelve a la cola después de su commit: el proceso murió antes
de confirmarlo, o Redis rechazó la confirmación mientras se aislaba el lote (no son features del
modelo). Cuesta una consulta por lote y unos milisegundos de fsync. Con
`appendfsync everysec`, una caída del host puede perder 1–2 s de eventos ya aceptados
(`always` lo cierra). Un corte de la inferencia más largo que la ventana deja tráfico sin
puntuar.

---

## Seguridad, privacidad y evidencia

### ADR-25 — Privacidad por rol: se enmascara en la presentación

**Contexto.** Un SIEM procesa la telemetría de los empleados y tiene que poder limitar quién ve
qué (Ley 25.326; arts. 70–72 de la Ley de Contrato de Trabajo; ISO/IEC 27001 A.8.11 y A.5.34;
PCI DSS 3.4.1). El título, la descripción y la explicación también citan identidades.

**Decisión.**
1. **Se enmascara en la presentación, nunca en la evidencia**: cada salida de la API del SOC
   pasa por un enmascarador por request; las bases guardan el original.
2. **Matriz rol × categoría → nivel**, editable con `privacy:admin`. Categorías: usuario, host de
   usuario, host de infraestructura, IP interna, IP externa, URL, proceso, línea cruda, notas,
   personal del SOC. Niveles: completo, parcial, seudónimo, oculto. Con varios roles rige el más
   permisivo.
3. **Seudónimos estables** (HMAC-SHA256): el mismo activo, el mismo seudónimo en todas las
   pantallas; el servidor los resuelve cuando vuelven.
4. **Texto libre**: reemplazo determinista de las identidades conocidas de la alerta.
5. **Sin oráculo de búsqueda**: un usuario enmascarado busca por seudónimo, técnica o número.
6. **Revelar con motivo** (`pii:reveal`): una identidad de una alerta, por un tiempo, auditado.
7. **Lecturas auditadas**, deduplicadas cada 10 minutos por usuario y objeto.

**Alternativas descartadas.** Enmascarar en la ingesta (destruye evidencia), sólo en el frontend
(se saltea con un `curl`), o cifrado determinista reversible (seudónimos ilegibles).

### ADR-26 — Cadena de custodia: evidencia detectable si se altera

**Decisión.**
- **Auditoría encadenada**: cada fila de `audit_log` sella la anterior con SHA-256 en un trigger;
  `TRUNCATE` bloqueado; verificador independiente.
- **Procedencia en la ingesta**: claves por agente, topes de campos y lotes, sobre con huella
  calculado por el gateway y guardado con el evento, contrapresión en vez de recortar,
  cuarentena durable, retención de un año desde la recepción.
- **Privilegio mínimo**: rol de aplicación sin superusuario en PostgreSQL, cuentas de ClickHouse
  que no pueden mutar evidencia, contraseña de Redis.
- **Árbol de Merkle** (RFC 6962) por lote de eventos, y cada versión de una alerta, una
  explicación o una resolución asentada por trigger con su huella.
- **Sellador de épocas** (perfil `custodia`): cada minuto firma con Ed25519 una declaración
  encadenada con la cabeza de la auditoría y las raíces de los lotes; token RFC 3161 si hay una
  TSA interna; copia diaria a un volumen WORM.
- **Preservación legal** con doble aprobación, copia a una bóveda sin vencimiento con la prueba
  de inclusión de cada evento, y **paquete pericial** con un verificador autónomo.

**Por qué así.** Las autoridades de sellado públicas quedan descartadas: el sistema consultaría
un servicio externo. Una TSA interna y la firma del custodio con un certificado de un
certificador licenciado (Ley 25.506) sí son compatibles.

**Consecuencias.** La evidencia es **detectable si se altera**, no inalterable: quien controle la
base y la clave del sellador podría reescribirla, por eso la clave vive fuera de la base, su
pública queda en un acta firmada y la cabeza se copia a WORM. La validez en un proceso depende
además del procedimiento (ISO/IEC 27037, RFC 3227): [`custodia.md`](custodia.md).

### ADR-27 — Personal tercerizado bajo control de la organización

**Decisión.** El personal de un MSSP o consultora contratado **bajo un DPA**, que opera dentro de
la red de la organización, puede usar el sistema con condiciones que el sistema impone:

| Condición | Cómo |
|---|---|
| Alcance acotado | Sólo las alertas, activos y ventanas de su contrato; lo ajeno responde 404. K-hop de un salto, sin búsqueda libre |
| Datos mínimos | Permisos recortados tenga el rol que tenga; seudónimos, sin línea cruda, sin exportar, sin revelar |
| Doble aprobación | Su veredicto queda **propuesto** hasta que lo aprueba personal interno distinto de quien lo propuso |
| Autenticación reforzada | MFA obligatorio, sesión corta, revocación inmediata, vencimiento atado al DPA |
| Trazabilidad | Cada lectura auditada con el tercero y la referencia del DPA; informe de accesos para la revisión periódica |

**Por qué.** La decisión sigue siendo de la organización y ningún dato sale de su red. Ningún
**servicio** externo participa.

**Lo que el sistema no puede imponer**, y queda del lado del DPA: que el tercero opere desde la
VDI o el bastión de la organización, y la entrega en mano del secreto TOTP.

---

## Entrenamiento del modelo

El entrenamiento corre fuera del sistema; del entrenamiento, el sistema sólo necesita el
checkpoint promovido. Estas decisiones explican cómo se obtuvo el modelo entregado.

### ADR-17 — La métrica de operación es alertas por día

**Decisión.** Toda evaluación reporta, además de la ROC-AUC y el F1 por pilar, **alertas por día
cada 1000 activos** al umbral de operación.

**Por qué.** Los datasets de laboratorio tienen entre 5 % y 39 % de ataques; el tráfico
corporativo real de LANL, 0,00007 %. Un F1 medido con alta prevalencia no dice nada de la
precisión con prevalencia ínfima. La pregunta de un jefe de SOC es cuántas alertas va a recibir
por día.

**Consecuencia.** Con el umbral fijo de 0,80, el volumen de alertas del modelo entregado sobre
tráfico real está por encima de lo operable: el umbral necesita calibrarse por organización
(`ALERT_THRESHOLD`), y el período de observación y la regla de supresión lo reducen.

### ADR-22 — Partición cronológica train / val / test, aislada por procedencia

**Decisión.** Por dataset, tramos cronológicos `baseline < train < val < test` con un hueco de al
menos una ventana; cada tramo se carga con su propia etiqueta de procedencia y un manifiesto
versionado los enumera. Train da el gradiente, val toma todas las decisiones y test se lee **una
sola vez**, con el modelo congelado, y cada lectura queda registrada. El backbone de
entrenamiento se congela en el período de baseline.

**Por qué.** Es la pregunta de un SOC —aprender del pasado, juzgar el futuro— y la única que no
filtra: ventanas vecinas comparten eventos y entidades. Un número que eligió al modelo no puede
además medirlo.

### ADR-23 — Ventanas conjuntas para las fuentes de una misma organización

**Decisión.** Los datasets que comparten identidades y ancla temporal (las fuentes de
autenticación, procesos y flujos de LANL) se arman en la **misma ventana**, en train, val y test.

**Por qué.** Las máscaras de disponibilidad (ADR-12) coinciden con el corpus de origen y pueden
funcionar como un identificador de su tasa base. Con ventanas separadas por dataset, cada nodo
tenía una sola máscara prendida y el modelo nunca veía el régimen multipilar del despliegue
real. Con ventanas conjuntas se entrena sobre datos reales, sin cambiar el esquema. Una
ablación sobre el modelo entregado confirma que las máscaras no son lo que decide sus alertas.

---

## Alternativas evaluadas y no incorporadas

Decisiones que se tomaron, se evaluaron o se diseñaron y **no forman parte del sistema
entregado**. Se listan para que el porqué no se pierda.

| ADR | Qué era | Por qué no está |
|---|---|---|
| 9 | Enriquecimiento con fuentes externas de reputación | Retirado: ningún dato, ni siquiera un indicador público, sale de la red. Sí sigue vigente su otra mitad: ningún LLM externo |
| 13 (GIN) | Agregación inyectiva `conv="gin"` | Medida y no adoptada: no pasó los gates de signo. Queda en el código como opción |
| 14 | Colapsar nodos estructuralmente equivalentes (color 1-WL) en meta-nodos, para el frontend y la escala; nunca para el scoring | No implementado. Si se hace, nunca debe tocar el score: colapsar destruiría la asimetría atacante/víctima |
| 16 | Una feature de escala absoluta acotada junto a las relativas a la ventana | No implementada: su prueba falsable no llegó a correrse |
| 24 | El STGCN como corrección sobre el detector de arranque en frío (`prior` fijo + residuo aprendido) | Construido detrás de un flag (`--prior heuristico`) y evaluado: mejoró identidad pero no transfirió en red. El modelo entregado no lo usa |
| 28 | Reemplazar CSIC 2010 por AIT-LDS v2 en el corpus de entrenamiento | Los modelos entrenados con ese corpus no cumplieron el criterio de adopción; el entregado se entrenó sin él |
| 31 | Integración bidireccional con un SIEM externo (salida HEC/webhook, veredicto de vuelta) | Diseñada, no construida |
