"""Configuración de METRIAGE: un único objeto `settings` para todos los servicios.

pydantic-settings resuelve entorno > `.env` > default. Los secretos vienen vacíos a
propósito. La plantilla comentada es `.env.example`.
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import quote

from pydantic_settings import BaseSettings, SettingsConfigDict

# Raíz del repo, donde vive el `.env`
ROOT_DIR = Path(__file__).resolve().parents[2]
ENV_FILE = ROOT_DIR / ".env"

#: Cuentas de ClickHouse con privilegio mínimo: clase → (usuario, setting con su
#: contraseña). Los nombres los crea `db/clickhouse/aplicador/`.
CUENTAS_CLICKHOUSE: dict[str, tuple[str, str]] = {
    "ingesta": ("siem_ingesta", "clickhouse_ingest_password"),
    "lectura": ("siem_lectura", "clickhouse_reader_password"),
}

#: `SIEM_SERVICIO` (lo fija docker-compose.yml) → clase de cuenta de ClickHouse.
CLASE_CLICKHOUSE_POR_SERVICIO: dict[str, str] = {
    "workers": "ingesta",
    "soc-api": "lectura",
    "inference": "lectura",
    "xai-nlg": "lectura",
    "evidence-sealer": "lectura",
    # arma la propuesta del período de observación desde `siem.events`
    "graph-maintenance": "lectura",
}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(ENV_FILE), env_file_encoding="utf-8", extra="ignore"
    )

    # ClickHouse
    clickhouse_host: str = "clickhouse"
    clickhouse_port: int = 8123
    clickhouse_db: str = "siem"
    clickhouse_user: str = "siem"
    clickhouse_password: str = "siem_dev_pass"

    # Cuentas de privilegio mínimo, una por clase de servicio; vacía = la cuenta de
    # arriba. `ingesta` (workers) inserta y lee sólo columnas de identidad y huella;
    # `lectura` (los demás) lee e inserta en la bóveda de preservación. Ninguna puede
    # modificar ni borrar evidencia.
    clickhouse_ingest_password: str = ""
    clickhouse_reader_password: str = ""
    siem_servicio: str = ""

    # Neo4j
    neo4j_uri: str = "bolt://neo4j:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = "siem_dev_pass"

    # Redis
    redis_host: str = "redis"
    redis_port: int = 6379
    redis_db: int = 0
    # Vacía = sin autenticación: cualquiera que alcance Redis puede encolar eventos
    # salteando la clave de ingesta del gateway.
    redis_password: str = ""
    ingest_stream: str = "ingest:events"
    ingest_group: str = "workers"
    # Clave compartida (`X-Ingest-Key`), con permisos de cargador de datasets. El gateway
    # no arranca si faltan esta y las claves por agente.
    ingest_api_key: str = ""
    # Claves por agente: `agente:sha256(secreto)`, separadas por coma. Lo enviado queda
    # atribuido al agente, que no puede declarar `dataset`, `label` ni `attack`. Se generan
    # con `python -m services.common.ingest_auth --nuevo-agente <id>`.
    ingest_agent_keys: str = ""
    # Tope de eventos sin procesar en el stream; por encima, el gateway responde 503 y el
    # agente reintenta desde su buffer.
    ingest_stream_maxlen: int = 1_000_000
    # eventos por `POST /events/batch`
    ingest_max_batch: int = 1_000
    # Cuarentena: mensajes ilegibles, con la huella rota o rechazados por una base. La
    # copia durable está en `siem.ingest_descartes`.
    ingest_dlq_stream: str = "ingest:descartes"
    # Hash de Redis `stream_id → intentos fallidos`. Sólo cuenta fallas del dato, no las de
    # una base caída.
    ingest_intentos_key: str = "ingest:intentos"
    # intentos fallidos de a uno tras los que un mensaje va a la cuarentena
    ingest_max_intentos: int = 5

    # PostgreSQL: cuenta dueña (aplica las migraciones)
    postgres_host: str = "postgres"
    postgres_port: int = 5432
    postgres_db: str = "siem"
    postgres_user: str = "siem"
    postgres_password: str = "siem_dev_pass"

    # Rol de los servicios (migración 0018): sin superusuario y con `audit_log` de sólo
    # agregar. Sin contraseña, los servicios usan la cuenta dueña.
    postgres_app_user: str = "siem_app"
    postgres_app_password: str = ""

    # Estado persistente de Drain3 (plantillas aprendidas)
    drain3_state_path: str = "/opt/drain3/drain3_state.bin"

    # Inferencia
    alert_threshold: float = 0.80
    inference_window: str = "5m"
    time_bucket: str = "1m"
    # Con menos nodos que esto, una anomalía de volumen no alcanza para alertar; la novedad
    # estructural sí (`scoring.filter_small_window`). El STGCN se entrenó con subgrafos de
    # 10 nodos o más, y el z-score entre nodos es degenerado en ventanas chicas. En una red
    # de menos de 10 activos hay que bajarlo para tener detección por volumen.
    inference_min_nodes: int = 10
    # Mantenimiento del grafo. Manda `soc_settings` (Configuración → Retención); estos
    # plazos rigen sólo si esa fila todavía no existe.
    # TTL de las aristas de actividad
    activity_ttl_days: int = 3
    # días sin actividad tras los que se poda un activo no conservado (ADR-8)
    node_inactivity_days: int = 30
    # ídem para un nodo con `[:CONFIRMADO_MALICIOSO]`. Más corto: un password spray deja
    # cientos de IPs externas confirmadas de una vez.
    malicious_inactivity_days: int = 3
    # cada cuánto corre `services.maintenance.retention --loop`
    maintenance_interval_min: int = 360
    # cada cuánto busca `graph-maintenance` alertas con el SLA vencido
    sla_check_interval_sec: int = 60
    # cada cuánto se fija `graph-maintenance` si venció un período de observación o si toca
    # sincronizar el directorio; los plazos en sí están en `soc_settings`
    observacion_check_interval_sec: int = 300

    # Directorio LDAP/AD (ADR-29), opcional: sin URL queda apagado. Es un servidor de la
    # organización, dentro de la red: `ldaps://…` o `ldap://…` con StartTLS.
    ldap_url: str = ""
    ldap_bind_dn: str = ""
    # Vacía a propósito: con `LDAP_URL` definida y sin contraseña, `graph-maintenance` no
    # arranca (`directorio.validar_configuracion`).
    ldap_bind_password: str = ""
    ldap_base_dn: str = ""
    # StartTLS sobre `ldap://`; con `ldaps://` no hace falta
    ldap_starttls: bool = False
    # CA de la organización para verificar el certificado (vacío = la del sistema)
    ldap_ca_file: str = ""
    # Sólo desarrollo: permite `ldap://` sin StartTLS. El arranque lo avisa y cada
    # sincronización queda registrada con `tls = false`.
    ldap_permitir_sin_tls: bool = False
    ldap_filtro_usuarios: str = "(&(objectCategory=person)(objectClass=user))"
    ldap_filtro_equipos: str = "(objectClass=computer)"
    ldap_timeout_sec: int = 30

    # Colector SNMPv3 (`snmp-collector`, perfil `snmp`, ADR-30), opcional.
    # Clave de agente propia, vacía a propósito: sin ella no arranca. No usar
    # `INGEST_API_KEY`, que puede declarar etiquetas.
    snmp_ingest_key: str = ""
    # Usuario USM global y rutas a los archivos con sus dos frases, que nunca van en una
    # variable de entorno. Sin ellos no arranca.
    snmp_usm_user: str = ""
    snmp_usm_auth_key_file: str = ""
    snmp_usm_priv_key_file: str = ""
    # SHA-224 | SHA-256 | SHA-384 | SHA-512 (RFC 7860); ni MD5 ni SHA-1
    snmp_usm_auth_protocol: str = "SHA-256"
    # AES-128 (RFC 3826); ni DES ni las variantes no estándar de AES-192/256
    snmp_usm_priv_protocol: str = "AES-128"
    # Inventario TOML: sólo se aceptan los equipos que declara
    snmp_inventory_file: str = ""
    # puerto UDP dentro del contenedor; el del host es `SNMP_TRAP_PORT` (162 por defecto)
    snmp_trap_listen_port: int = 1162
    snmp_poll_interval_sec: int = 300
    # eventos en memoria si el gateway no responde; lleno, descarta los más viejos y avisa
    snmp_buffer_max: int = 10_000
    # tope por equipo: traps por segundo sostenidos y ráfaga; el excedente se descarta y se
    # cuenta
    snmp_traps_por_seg: float = 20.0
    snmp_rafaga: int = 100
    # eventos por `POST /events/batch` (no puede pasar de `ingest_max_batch`)
    snmp_lote_max: int = 500

    # Inferencia y justificación (XAI + NLG)
    # Tiene que ser menor que `inference_window` para que las ventanas se solapen (ver
    # `non_overlapping_inference_windows`).
    inference_interval_sec: int = 60
    # cada cuánto busca el XAI alertas sin explicación
    xai_poll_interval_sec: int = 15
    # alertas sin explicación que toma cada pasada
    xai_pending_limit: int = 50
    # fallas de una alerta tras las que su explicación queda «no disponible», con el motivo,
    # para que no frene a las demás (ADR-32)
    xai_max_intentos: int = 3
    # saltos del subgrafo que se explica: 2 es el campo receptivo del STGCN (ADR-5)
    xai_khop: int = 2
    # tope de nodos de ese subgrafo; si recorta, la explicación queda marcada como truncada
    xai_max_subgraph_nodes: int = 400
    # pasos de optimización de las máscaras de GNNExplainer
    xai_steps: int = 120
    # Integrated Gradients (ADR-15): intervalos iniciales entre la referencia y la ventana
    xai_ig_steps: int = 50
    # Brecha de completitud admitida: la grilla se refina hasta cumplirla.
    xai_ig_tolerance: float = 1e-4
    # Tope de evaluaciones (forward + backward) por explicación. Si se agota, se sirve lo
    # integrado y la brecha queda en `params`. Con un valor ≤ `xai_ig_steps + 1` no refina.
    xai_ig_max_evals: int = 2000
    # dentro de este lapso, reobservar un activo actualiza su alerta viva en vez de crear otra
    alert_dedup_window_sec: int = 900
    # Checkpoint a servir. Vacío o inexistente: el promovido en `model_registry`; si tampoco
    # hay, el detector de arranque en frío.
    stgcn_checkpoint: str = ""

    # API del SOC
    ingest_gateway_url: str = "http://ingest-gateway:8000"
    # profundidad por defecto del subgrafo K-hop
    soc_khop_default: int = 2
    # tope de nodos del subgrafo; si recorta, la respuesta lo dice (`truncated`)
    soc_graph_max_nodes: int = 300
    # usuario asumido sin cabecera `X-User` (sólo con `SOC_ALLOW_HEADER_AUTH=true`)
    soc_dev_user: str = "admin"

    # Autenticación de la API del SOC (JWT local)
    # Secreto HS256, vacío a propósito: con un default publicado, cualquiera firmaría un token
    # de administrador. La API no arranca sin él (`security.assert_jwt_secret_usable`).
    #   python -c "import secrets; print(secrets.token_urlsafe(48))"
    soc_jwt_secret: str = ""
    soc_jwt_ttl_min: int = 480  # 8 h
    soc_jwt_remember_ttl_min: int = 10_080  # 7 días, casilla «Recordarme»
    # sesión de una cuenta de un tercero (ADR-27): corta y sin «Recordarme»
    soc_jwt_external_ttl_min: int = 120
    # Identidad por cabecera `X-User`, sin verificar. Encendido, cualquiera entra sin
    # contraseña: sólo para los `curl` de docs/api.md en desarrollo.
    soc_allow_header_auth: bool = False
    # Bloqueo por intentos fallidos seguidos (PCI DSS 8.3.4). Un usuario inexistente se
    # bloquea igual, para no delatar qué cuentas existen.
    soc_login_max_failures: int = 10
    soc_login_lockout_min: int = 30
    # Sandbox de la demo remota (`POST /admin/demo/seed|reset`). Apagado, responde 404.
    # `reset` borra nodos, alertas y fichas, sólo de los namespaces de la lista.
    soc_demo_sandbox_enabled: bool = False
    soc_demo_namespaces: str = "demo"
    # Clave de los seudónimos (ADR-25). Vacía = se deriva de `SOC_JWT_SECRET`; definirla
    # separa las dos rotaciones. Rotarla cambia los seudónimos, sin perder datos.
    privacy_pseudonym_key: str = ""
    # minutos que dura una identidad revelada con motivo (`POST /privacy/reveal`)
    privacy_reveal_min: int = 30
    # origen del frontend permitido por CORS
    frontend_origin: str = "http://localhost:5173"
    # entorno por defecto de un incidente si falta en soc_settings
    default_environment: str = "corp-intranet"

    # Cadena de custodia: sellos de época (ADR-26)
    # Ruta al PEM de la clave privada Ed25519, vacía a propósito: sin ella el sellador no
    # arranca. Se genera con `python -m services.evidence_sealer.claves generar`.
    evidence_signing_key_file: str = ""
    # frase de paso del PEM (vacía = sin cifrar)
    evidence_signing_key_passphrase: str = ""
    # duración de una época y margen para que un lote recién escrito ya sea visible al sellar
    evidence_epoch_sec: int = 60
    evidence_seal_delay_sec: int = 30
    # Autoridad de sellado de tiempo RFC 3161 interna (vacía = sin sello de tiempo). Si
    # resuelve fuera de la red, el sellador no arranca.
    evidence_tsa_url: str = ""
    # Carpeta para la copia diaria de la cabeza de los sellos (vacía = sin copia). El código
    # escribe cada archivo una sola vez; la retención WORM la da el montaje.
    evidence_worm_dir: str = ""

    # Operación
    log_level: str = "INFO"
    # `/docs`, `/redoc` y `/openapi.json` de las dos APIs. Sólo para desarrollo: publican el
    # contrato sin autenticación y la UI carga JavaScript de un CDN externo.
    api_docs_enabled: bool = False
    # segundos que espera un servicio a que responda su base al arrancar
    # (`clients.wait_until_ready`)
    startup_wait_sec: int = 180
    # archivo que tocan los bucles de workers, inference y xai-nlg en cada vuelta; el
    # healthcheck del compose mira su antigüedad (`services.common.latido`)
    latido_archivo: str = "/tmp/latido"
    # segundos sin latido tras los que el worker termina para que el daemon lo relance
    # (0 = sin vigilante)
    worker_watchdog_sec: int = 300

    def _dsn_postgres(self, usuario: str, clave: str) -> str:
        # citadas: la contraseña puede traer `@`, `:` o `/`
        return (
            f"postgresql://{quote(usuario, safe='')}:{quote(clave, safe='')}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def postgres_dsn(self) -> str:
        """DSN de los servicios: el rol `siem_app` si está configurado; si no, la dueña."""
        if self.postgres_app_password:
            return self._dsn_postgres(self.postgres_app_user, self.postgres_app_password)
        return self.postgres_owner_dsn

    @property
    def postgres_owner_dsn(self) -> str:
        """DSN de la cuenta dueña, para migraciones y tests que la necesitan."""
        return self._dsn_postgres(self.postgres_user, self.postgres_password)

    def clickhouse_cuenta(self) -> tuple[str, str]:
        """`(usuario, contraseña)` de ClickHouse para este servicio.

        La cuenta de su clase si tiene contraseña definida; si no, o fuera de un
        contenedor, la dueña.
        """
        clase = CLASE_CLICKHOUSE_POR_SERVICIO.get(self.siem_servicio)
        if clase is not None:
            usuario, campo = CUENTAS_CLICKHOUSE[clase]
            clave = getattr(self, campo)
            if clave:
                return usuario, clave
        return self.clickhouse_user, self.clickhouse_password

    @property
    def redis_url(self) -> str:
        auth = f":{quote(self.redis_password, safe='')}@" if self.redis_password else ""
        return f"redis://{auth}{self.redis_host}:{self.redis_port}/{self.redis_db}"

    # Duraciones «5m», «90s», «2h» → segundos
    @staticmethod
    def _duration_to_seconds(value: str) -> int:
        value = value.strip().lower()
        units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
        if value and value[-1] in units:
            return int(float(value[:-1]) * units[value[-1]])
        return int(float(value))  # sin sufijo: segundos

    @property
    def inference_window_seconds(self) -> int:
        return self._duration_to_seconds(self.inference_window)

    @property
    def time_bucket_seconds(self) -> int:
        return self._duration_to_seconds(self.time_bucket)


settings = Settings()


# Higiene de credenciales

#: Contraseñas publicadas en el repositorio: levantan el stack local y no protegen nada.
PUBLISHED_DEV_PASSWORDS = frozenset({"siem_dev_pass", "neo4j", "changeme", ""})


def insecure_defaults(cfg: Settings | None = None) -> list[str]:
    """Contraseñas de bases que siguen en un valor publicado.

    Es un aviso, no un bloqueo: en desarrollo son legítimas. Lo que sí impide arrancar es
    la falta de `SOC_JWT_SECRET` o de una clave de ingesta.
    """
    cfg = cfg or settings
    return [
        nombre
        for nombre in ("postgres_password", "neo4j_password", "clickhouse_password")
        if getattr(cfg, nombre) in PUBLISHED_DEV_PASSWORDS
    ]


#: Settings que activan el privilegio mínimo, en el orden en que se avisan.
PRIVILEGIO_MINIMO = (
    "postgres_app_password",
    "clickhouse_ingest_password",
    "clickhouse_reader_password",
    "redis_password",
)


def privilegio_minimo_pendiente(cfg: Settings | None = None) -> list[str]:
    """Contraseñas de privilegio mínimo sin configurar. Avisa, no bloquea.

    Sin ellas los servicios usan la cuenta dueña y Redis no pide autenticación.
    """
    cfg = cfg or settings
    return [nombre for nombre in PRIVILEGIO_MINIMO if not getattr(cfg, nombre)]


# Cadencia de inferencia
def non_overlapping_inference_windows(cfg: Settings | None = None) -> tuple[int, int] | None:
    """`(intervalo, ventana)` en segundos si las ventanas no se solapan; si no, `None`.

    Con intervalo < ventana, cada tramo de tráfico se puntúa varias veces a medida que
    entra y la deduplicación absorbe las repeticiones. Con ventanas disjuntas se puntúa una
    sola vez, mezclado con la línea de base, y eso degrada la detección. Avisa y no
    bloquea: puede ser una decisión deliberada para gastar menos CPU.
    """
    cfg = cfg or settings
    intervalo, ventana = cfg.inference_interval_sec, cfg.inference_window_seconds
    return (intervalo, ventana) if intervalo >= ventana else None
