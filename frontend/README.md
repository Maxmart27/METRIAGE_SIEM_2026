# METRIAGE — Frontend

SPA del SOC en **React 18 + TypeScript + Vite + Tailwind + Cytoscape.js + Recharts**.

## Pantallas

| Ruta | Qué hace |
|------|----------|
| `/login` | Usuario/contraseña contra `POST /auth/login` (JWT). Ruteo post-login por **permisos efectivos**, no por el nombre del rol |
| (sin ruta) | **Primer ingreso**: una cuenta con clave temporal sólo ve la pantalla de cambio de contraseña, hasta que la rota |
| `/incidents` | Tabla con selección múltiple, 5 filtros **reflejados en la URL** (compartible), paginación con total real, export CSV y modal de **edición en lote** sobre toda la selección, también la de otras páginas. Cada fila tiene un menú **⋮** con hasta cinco acciones, según permisos: análisis IA, ver en el grafo, **ver logs relacionados** (abre `/search` con el activo y el rango horario del incidente), escalar al líder e informe PDF |
| `/graph` | Dos estados: «Búsqueda general» (cualquier activo, selector **K-hop 1–4**, doble click = K+1) e «Investigación (N)» (recorre la cola marcada en la bandeja) |
| `/analysis` | Gauge de confianza + umbral, pipeline con semáforos honestos, importancia de las variables por Integrated Gradients (`feature_attribution`: barras firmadas que suman `logit − referencia`), justificación NLG, playbook, escalación, informe PDF y panel de resolución |
| `/search` | **Búsqueda de logs** en ClickHouse (`GET /logs/search`): texto libre, rango (relativo o absoluto, **en UTC**), activo, pilar, resultado y origen (vivo / corpus), todo **en la URL**. Histograma del rango (un clic en una barra acota a ese intervalo), tabla paginada de a 100 y detalle por evento con mensaje crudo y plantilla de Drain3; clic en un origen o destino lo suma como filtro. Llegando desde un incidente (`?alert=`) muestra su contexto y marca las filas que son su evidencia (`target_edges`) |
| `/dashboard` | Sólo `dashboard:read`. KPIs, incidentes recientes, tendencia y carga por analista |
| `/reports` | Sólo `dashboard:read`. KPIs y gráficos por período, rendimiento por analista (MTTR individual, escalaciones), exportaciones CSV y reporte ejecutivo en PDF |
| `/settings` | Sub-nav de 13 secciones (la abierta viaja en `?section=`): usuarios y roles, equipos, modelo IA, retención del grafo, backbone, privacidad, terceros, custodia, fuentes de datos, notificaciones y SLA, playbooks, auditoría y **accesibilidad** (tema claro / oscuro, disponible para todos los roles) |
| `/audit` | Sólo `audit:read`. Registro de auditoría encadenado con su verificación |

### Navegación

Barra superior en lugar de barra lateral: (Dashboard, Incidentes,
Grafo, Búsqueda, IA Análisis) / (Reportes y Configuración). Debajo, la fila del
título de página con el buscador global y el menú de usuario. Todo sale de los permisos
efectivos de `GET /auth/me`: «Dashboard» y todo el menú «Sistema» exigen `dashboard:read`,
así que el analista no los ve y llega a **Accesibilidad** y a «Cambiar mi contraseña» desde
su menú de usuario (`/settings` no tiene guarda de ruta: los permisos los aplica la API).

### Sesión de investigación

Marcar 1..n incidentes en `/incidents` arma una **cola con cursor** que el Grafo
y el Análisis IA **comparten** (`src/lib/investigation.ts`, un store externo con
`useSyncExternalStore` sobre `sessionStorage`). Avanzar a 3/3 en una pantalla
deja la otra en 3/3, y las flechas `←` / `→` navegan.

## Correr en desarrollo

Requiere Node 20+. El backend debe estar corriendo (`docker compose up -d`).

```bash
cd frontend
npm install
npm run dev            # http://localhost:5173  (proxya /api → SOC API)
npm run build          # tsc -b && vite build
```

Sin Node instalado, se puede compilar en un contenedor:

```bash
docker run --rm -v "$PWD:/app" -w /app node:20-alpine sh -c "npm install && npm run build"
```

`VITE_SOC_API_URL` (opcional) apunta a otra SOC API; por defecto usa `/api`
(proxy de Vite en dev, nginx en prod).

## Docker

```bash
docker compose --profile web up -d --build frontend   # http://localhost:5173
```

nginx sirve la SPA y proxya `/api` → `soc-api:8001`. Para desarrollar conviene
`npm run dev` (hot reload y DevTools).

## Autenticación

**JWT** `POST /auth/login` valida la contraseña contra un
hash PBKDF2-HMAC-SHA256 y devuelve un token firmado localmente (HS256), que el
cliente manda como `Authorization: Bearer`. Ante un 401 el token se descarta y
la SPA navega a `/login` conservando el destino. El token se guarda en
`sessionStorage`, o en `localStorage` si se tildó «Recordarme».

Administrador inicial: **`admin` / `admin`**; hay que cambiarla en el primer ingreso
([`docs/despliegue.md`](../docs/despliegue.md) §3.5). Qué hace cada pantalla, en el
[manual de uso](../docs/manual-de-uso.md).

**El frontend no manda `X-User`.** El backend tiene ese fallback de desarrollo
para los `curl` del runbook, pero está apagado (`SOC_ALLOW_HEADER_AUTH=false`) y
la SPA no lo usa ni aunque se encienda: sin token no se manda credencial alguna,
así que entrar siempre implica iniciar sesión.

### Primer ingreso

Una cuenta creada desde Configuración nace con clave temporal. Mientras
`me.must_change_password` esté puesto, `RequireAuth` muestra **sólo** la
pantalla de cambio de contraseña. Es un reflejo, no el control: la API responde
403 en todo lo que no sea `/auth/me`, `/auth/change-password` y `/auth/logout`,
así que saltear la pantalla no habilita nada.

## Sistema de diseño

La paleta vive en **`design-tokens.js`** — fuente única, con un mapa de colores por tema
(`THEMES.dark` y `THEMES.light`). `tailwind.config.js` genera desde ahí las clases y las
variables CSS `--c-*` de cada tema (`:root` para el oscuro, `[data-theme="light"]` para el
claro), así que **no hay hexes literales en `src/`** ni variables copiadas a mano; si
necesitás un color, importalo de `@tokens`:

- `COLORS`, `GRAPH`, `CHART`: valores `rgb(var(--c-…))` que cambian solos con el tema. Sirven
  en DOM, SVG, Recharts y estilos inline.
- `graphColors(tema)`: hex ya resueltos, **sólo** para el canvas de Cytoscape, que no lee
  variables CSS. `CytoscapeGraph` reconstruye su hoja de estilos cuando cambia el tema.
- `withAlpha(token, a)`: transparencia sobre un token (no se le puede pegar un sufijo hex).
  Los modificadores de Tailwind (`border-high/40`) funcionan porque los colores se declaran
  como `rgb(var(--c-x) / <alpha-value>)`.

**Todo recto.** Ningún elemento de la interfaz lleva esquinas redondeadas: `tailwind.config.js`
reemplaza la escala de `borderRadius` (sólo queda `rounded-full`, para puntos de estado y el
spinner) y `index.css` pone `border-radius: 0` a los controles nativos y dibuja checkbox
cuadrados propios. La excepción es del grafo: el aro de un sujeto (ip, host, usuario, cuenta)
es redondo porque es un dato (ADR-10: redondo = sujeto, cuadrado = objeto). Un solo trazo de 1 px; la
jerarquía de bordes la dan los colores `border`, `border-soft`, `border-hair` y `border-dim`.

**Tema claro / oscuro.** Se elige en Configuración › Accesibilidad: la tarjeta aplica el tema
al instante y *Guardar preferencia* lo persiste **en este navegador, por usuario**
(`metriage.theme:user:<usuario>`; `metriage.theme.last` es el último tema usado, que leen
`public/theme-init.js` antes del primer pintado —sin destello— y el login). Sin preferencia
guardada el usuario arranca en oscuro. No viaja al servidor. El código está en
`src/lib/theme.ts`.

Fuentes: Inter y JetBrains Mono