"""El camino del emisor de la demo no arrastra dependencias del gateway.

Vive en `demo/` porque depende de ella; el resto está en `tests/test_security_hardening.py`.
Tests puros: sin bases, sin red.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from services.ingest_gateway.auth import (
    INGEST_HEADER,
)


def test_el_emisor_no_necesita_fastapi() -> None:
    """Mandar telemetría no puede exigir FastAPI en la máquina del emisor.

    Se prueba en un subproceso con `fastapi` bloqueado en `sys.modules`, porque acá está
    instalado y un import normal no distinguiría nada.
    """
    guion = (
        "import sys;"
        "sys.modules['fastapi'] = None;"  # cualquier `import fastapi` levanta ImportError
        "from services.common.ingest_auth import ingest_headers, INGEST_HEADER;"
        "from demo.demo_scenario import post_events;"
        "print(INGEST_HEADER)"
    )
    proc = subprocess.run(
        [sys.executable, "-c", guion],
        cwd=Path(__file__).resolve().parents[2],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"el camino del emisor arrastra fastapi:\n{proc.stderr}"
    assert proc.stdout.strip() == INGEST_HEADER
