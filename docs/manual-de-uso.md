# Manual de uso — consola METRIAGE

Qué se puede hacer en cada pantalla y quién puede hacerlo. Para instalar el sistema, ver
[`despliegue.md`](despliegue.md); para lo que pasa por detrás de cada acción,
[`architecture.md`](architecture.md); los endpoints, en [`api.md`](api.md).

---

## Roles

| Rol | Para quién | Qué ve y qué hace |
|---|---|---|
| `analyst` | Analista del SOC | Bandeja de incidentes, grafo, análisis de IA, búsqueda de logs; asigna, cambia estados, da veredictos, escala |
| `lead` | Jefe o líder de equipo | Todo lo del analista, más Dashboard, Reportes, SLA, playbooks, aprobación de propuestas de terceros y lectura del backbone |
| `viewer` | Sólo lectura | Incidentes y su detalle, con más datos personales enmascarados |
| `admin` | Administrador del sistema | Todo, más usuarios, roles, terceros, privacidad, custodia, backbone y configuración |
| `mssp_analyst`, `mssp_lead` | Personal de un MSSP o consultora (bajo DPA) | Sólo las alertas de su alcance, con datos mínimos; sus veredictos quedan propuestos. MFA obligatorio |
| `external_auditor` | Auditor externo | Auditoría y reportes, sin datos personales |

La consola arma el menú con los **permisos efectivos** del usuario, no con el nombre del rol.
Lo que no se ve en el menú tampoco se puede hacer por la API: los permisos los impone el
servidor.

Según la política de privacidad del rol, usuarios y hosts pueden aparecer como **seudónimos
estables** (el mismo activo tiene el mismo seudónimo en todas las pantallas). Quien tiene el
permiso `pii:reveal` puede revelar una identidad de una alerta concreta, con motivo, por un
rato: queda auditado.

---

## Ingreso y cuenta

- **Login** con usuario y contraseña. Si la cuenta tiene MFA, pide además el código de 6
  dígitos de la aplicación autenticadora. *Recordarme* extiende la sesión (no disponible para
  terceros).
- **Primer ingreso.** Una cuenta creada por un administrador nace con clave temporal: hasta
  cambiarla, sólo se ve la pantalla de cambio de contraseña.
- **Bloqueo.** Diez intentos fallidos seguidos bloquean la cuenta 30 minutos, también con la
  clave correcta.
- **Menú de usuario** (arriba a la derecha): cambiar la contraseña, activar el MFA propio,
  accesibilidad (tema) y cerrar sesión. Cerrar sesión revoca todas las sesiones abiertas de la
  cuenta.
- **Campana:** avisos de escalaciones y de SLA vencidos.
- **Franja de backbone vacío:** quien administra el backbone ve un aviso en toda la consola
  mientras no haya backbone ni período de observación en curso
  ([`despliegue.md`](despliegue.md) §4.2).

---

## Incidentes (`/incidents`)

La bandeja de trabajo del analista. Cada incidente muestra código, título, severidad, estado,
entorno, analista asignado, el plazo de SLA que le queda (o si venció o se escaló) y, si el
mismo activo se reobservó, cuántas veces.

- **Filtros** por estado, severidad, equipo, analista y texto; quedan en la URL, así que una
  vista se comparte pegando el enlace. Paginación con el total real.
- **Asignar** a un analista o autoasignarse; **cambiar el estado** (los estados los administra
  el SOC); **edición en lote** de todos los
  seleccionados, también los de otras páginas.
- **Fusionar:** seleccionar varios y fusionarlos en uno principal. Las absorbidas salen de la
  bandeja; el veredicto sobre la principal cubre a todo el grupo. Se puede deshacer.
- **Exportar CSV** con los mismos filtros (y el mismo enmascarado).
- **Seleccionar para investigar:** marcar uno o varios arma una cola que comparten el Grafo y
  el Análisis de IA; las flechas `←` / `→` recorren la cola en las dos pantallas.
- **Menú ⋮ de cada fila:** ver el análisis de IA, verlo en el grafo, **ver los logs
  relacionados** (abre Búsqueda con el activo y el rango horario del incidente), escalar al
  líder o bajar el informe técnico en PDF.

Las alertas cerradas por la **regla determinista de supresión** no aparecen por defecto: se ven
activando la opción de mostrar las suprimidas, y siempre quedan auditadas.

---

## Grafo (`/graph`)

Dos modos:

- **Investigación (N):** el subgrafo de los activos del incidente seleccionado, a 1–4 saltos
  (doble clic sobre un nodo amplía un salto). Las conexiones de la evidencia aparecen
  resaltadas y las no validadas, marcadas.
- **Búsqueda general:** buscar cualquier activo (IP, host, usuario, binario, endpoint) y
  recorrer su vecindario.

Lectura del lienzo (la leyenda lo explica en pantalla): redondo es un **sujeto** (IP, host,
usuario, cuenta: lo que puede alertar), cuadrado es un **objeto** (binario, URL, objeto de
base); el color del nodo es su riesgo; el trazo de la arista dice si es backbone validado,
actividad no validada o confirmada maliciosa.

**Ficha del activo** (clic en un nodo): rol, criticidad, dueño, clase (estación de trabajo,
servidor, base de datos, equipo de red; la consola sugiere una a partir del rol hasta que
alguien la elige), eventos de las últimas 24 h, **historial de alertas** con la resolución de
cada una y estado de conservación. Si el directorio LDAP está configurado, la ficha muestra lo
que dice el AD y lo que cargó el analista cuando difieren.

Desde la ficha se edita la información del activo y se lo puede **conservar** (con razón
obligatoria): un activo conservado no se poda nunca del grafo.

**Ficha de la conexión** (clic en una arista): estado (validada, graduada o confirmada),
tráfico, puertos y alertas que la citan; etiqueta y notas del analista.

---

## IA Análisis (`/analysis`)

La explicación de un incidente y el lugar donde se resuelve.

- **Confianza del modelo** frente al umbral, y el **pipeline de detección** con el estado de
  cada etapa.
- **Importancia de las variables** (Integrated Gradients): barras firmadas que **aumentan** o
  **reducen** el riesgo y que suman exactamente la diferencia entre el score del activo y el de
  la referencia («el mismo activo sin conexiones nuevas y con todo validado»).
- **Subgrafo culpable** (GNNExplainer): qué conexiones sostienen la alerta.
- **Justificación** en español, redactada por plantillas deterministas a partir de lo anterior,
  de los eventos de ClickHouse y de las fichas de los activos.
- **Playbook:** los pasos de respuesta que corresponden a la técnica MITRE del incidente
  (contención, investigación, erradicación, cierre), para marcar a medida que se hacen.
- **Escalar al líder** con un clic: suma a un `lead` como corresponsable y le avisa.
- **Informe PDF** del incidente (resumen, activos, explicación, veredicto, playbook y huellas
  de cada decisión).
- **Panel de resolución:**

  | Veredicto | Qué pasa |
  |---|---|
  | **Falso positivo** | Las conexiones nuevas de la alerta pasan al backbone validado. La alerta del mismo activo deja de dispararse mientras no aparezca otra conexión nueva |
  | **Amenaza confirmada** | Las conexiones se marcan como maliciosas. Las alertas futuras sobre ese activo suben un escalón de severidad |
  | **No concluyente** | Se registra sin tocar el grafo |

  Al resolver se pueden **conservar** activos (con razón). Un veredicto se puede **revertir**
  (su autor, un lead o un admin, con motivo): se deshace lo que escribió en el grafo y vuelven
  a la bandeja las alertas que había suprimido.

El modelo **no se reentrena** con los veredictos: lo que cambia es el grafo y, con él, lo que el
modelo ve en la ventana siguiente.

Si la severidad del incidente está entre las que el SOC marcó como autorresolubles, la
plataforma **propone** una resolución automática que un analista confirma.

Un **tercero** (MSSP, consultora) no resuelve: su veredicto queda **propuesto** hasta que lo
aprueba personal interno distinto de quien lo propuso.

---

## Búsqueda de logs (`/search`)

Búsqueda sobre los eventos guardados en ClickHouse.

- Texto libre (mensaje crudo, host, usuario, origen, destino, tipo, acción), rango horario
  relativo (15 min, 1 h, 24 h, 7 días) o absoluto —**siempre en UTC**—, activo, pilar
  (identidad, host, red, aplicación/base), resultado y origen (telemetría en vivo o corpus).
- **Histograma** del rango: clic en una barra acota a ese intervalo.
- **Detalle de cada evento:** todos sus campos, el mensaje crudo y la plantilla de Drain3. Clic
  en el origen o el destino lo suma como filtro; desde el detalle se salta al activo en el
  grafo.
- Llegando desde un incidente, muestra su contexto y marca las filas que son su evidencia.
- La búsqueda vive en la URL: se comparte pegando el enlace.

---

## Dashboard (`/dashboard`) — lead y admin

Incidentes abiertos y críticos activos, **tiempo medio hasta el veredicto del analista**
(MTTR, sin contar los cierres automáticos), porcentaje de cierres que hizo la regla de
supresión sin revisión humana, tendencia, incidentes recientes y carga por analista.

## Reportes (`/reports`) — lead y admin

KPIs y gráficos por período (7, 14 o 30 días), **rendimiento por analista** (resueltos, MTTR
individual, escalaciones), exportaciones CSV predefinidas y el **reporte ejecutivo en PDF** del
período. Cada PDF queda registrado en la auditoría con su huella SHA-256.

## Auditoría (`/audit`) — quien tiene `audit:read`

El registro de auditoría encadenado: quién hizo qué, cuándo y con qué resultado, filtrable, y la
**verificación de la cadena** (detecta filas alteradas o borradas). Leer la auditoría también
queda auditado.

---

## Configuración (`/settings`)

Se entra por *Sistema → Configuración*. Cada sección pide su permiso; las de administración, el
rol `admin`.

| Sección | Qué se hace |
|---|---|
| **Usuarios y roles** | Alta con clave temporal, roles, equipo, baja, reseteo de clave, MFA de otra cuenta (el secreto se entrega en mano), vencimiento de acceso. Matriz de permisos por rol |
| **Equipos** | Equipos del SOC y su dotación |
| **Modelo IA** | Checkpoint promovido, motor que sirve de verdad la inferencia, umbral y ventana |
| **Retención del grafo** | Plazos de poda: activos inactivos, activos con conexiones maliciosas, TTL de la actividad, frecuencia de la poda |
| **Backbone** | Período de observación (abrir, cancelar), propuesta (revisar, excluir, aprobar), lotes sembrados (revertir), alertas retenidas, estado del directorio LDAP y parámetros (plazo, repetición mínima, rangos internos propios, zona horaria) |
| **Privacidad** | Matriz rol × categoría de dato personal → completo, parcial, seudónimo u oculto; registro de identidades reveladas |
| **Terceros** | MSSP y consultoras con su DPA y vigencia; alcances (entornos, prefijos de activo, severidad mínima); informe de accesos para la revisión periódica |
| **Custodia** | Estado de los sellos de época; preservaciones legales (pedir, aprobar por otra persona, liberar) y descarga del paquete pericial |
| **Fuentes de datos** | Resumen del camino de la telemetría |
| **Notificaciones y SLA** | Plazo de atención por severidad y escalación automática al vencer |
| **Playbooks** | Guías de respuesta por técnica MITRE, con pasos por fase |
| **Auditoría** | El mismo registro que `/audit` |
| **Accesibilidad** | Tema oscuro (predeterminado) o claro. Disponible para todos los roles desde el menú de usuario; la preferencia se guarda en el navegador, por usuario |
