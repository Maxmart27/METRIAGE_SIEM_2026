"""Extracción de la plantilla (log key) de cada línea con Drain3 (He et al., 2017).

Drain3 agrupa líneas en plantillas y reemplaza lo variable por comodines. El SHA-1 de la
plantilla viaja con cada evento a `siem.events` e indexa el diccionario `siem.log_keys`,
que lee la Búsqueda.

Las plantillas aprendidas se guardan en `DRAIN3_STATE_PATH` para sobrevivir a un reinicio.
Si el directorio no existe, el estado queda en memoria.
"""

from __future__ import annotations

import hashlib
import os
from typing import TYPE_CHECKING

from services.common.config import settings
from services.common.logging import get_logger

if TYPE_CHECKING:  # pragma: no cover
    from drain3 import TemplateMiner

log = get_logger("workers.templating")

_miner: TemplateMiner | None = None


def log_key_hash(template: str) -> str:
    """SHA-1 en hex (40 caracteres) de una plantilla: la clave `FixedString(40)` de ClickHouse."""
    return hashlib.sha1(template.encode("utf-8")).hexdigest()


def get_template_miner() -> TemplateMiner:
    """`TemplateMiner` de Drain3, único por proceso."""
    global _miner
    if _miner is not None:
        return _miner

    from drain3 import TemplateMiner
    from drain3.masking import MaskingInstruction
    from drain3.template_miner_config import TemplateMinerConfig

    config = TemplateMinerConfig()
    config.profiling_enabled = False
    config.drain_sim_th = 0.5
    config.drain_depth = 4
    config.drain_max_children = 100
    config.drain_max_clusters = 4096
    config.mask_prefix = "<"
    config.mask_suffix = ">"
    # Enmascara IPs y enteros para que la plantilla no dependa de sus valores.
    config.masking_instructions = [
        MaskingInstruction(r"((?<=[^A-Za-z0-9])|^)(\d{1,3}\.){3}\d{1,3}((?=[^A-Za-z0-9])|$)", "IP"),
        MaskingInstruction(r"((?<=[^A-Za-z0-9])|^)[0-9]+((?=[^A-Za-z0-9])|$)", "NUM"),
    ]

    persistence = _make_persistence()
    _miner = TemplateMiner(persistence_handler=persistence, config=config)
    log.info("Drain3 TemplateMiner listo (persistencia=%s)", "disco" if persistence else "memoria")
    return _miner


def extract_template(raw_message: str) -> tuple[str, str]:
    """Devuelve `(plantilla, hash)` de una línea cruda. La línea se suma a lo aprendido."""
    miner = get_template_miner()
    result = miner.add_log_message(raw_message)
    template = result["template_mined"]
    return template, log_key_hash(template)


def _make_persistence():
    """Persistencia en archivo si el directorio destino existe; si no, `None` (memoria)."""
    path = settings.drain3_state_path
    parent = os.path.dirname(path) or "."
    if not os.path.isdir(parent):
        return None
    from drain3.file_persistence import FilePersistence

    return FilePersistence(path)
