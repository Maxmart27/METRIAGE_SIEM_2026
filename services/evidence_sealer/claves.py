"""Genera y carga la clave Ed25519 del sellador (ADR-26).

    python -m services.evidence_sealer.claves generar --destino secrets/sellador

Escribe `sellador_ed25519.pem` (privada, 0600) y `sellador_ed25519.pub.pem`, y muestra el
identificador. No pisa una clave existente: rotarla es una ceremonia (`docs/custodia.md`).

El identificador y la pública se anotan en el acta de la ceremonia: el verificador confía en
el acta, no en la base. La privada no sale del contenedor del sellador ni va al repositorio.
"""

from __future__ import annotations

import argparse
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from services.common.sellos import id_de_clave

ARCHIVO_PRIVADO = "sellador_ed25519.pem"
ARCHIVO_PUBLICO = "sellador_ed25519.pub.pem"


@dataclass(frozen=True)
class ClaveDelSellador:
    privada: Any  # Ed25519PrivateKey
    publica_pem: str
    key_id: str


def generar(destino: Path, frase: str = "") -> tuple[Path, Path, str]:
    """Genera el par y devuelve `(privada, pública, identificador)`. Falla si ya hay uno en `destino`."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    privada = Ed25519PrivateKey.generate()
    cifrado = (
        serialization.BestAvailableEncryption(frase.encode())
        if frase
        else serialization.NoEncryption()
    )
    pem_privado = privada.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, cifrado
    )
    pem_publico = privada.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    destino.mkdir(parents=True, exist_ok=True)
    ruta_privada, ruta_publica = destino / ARCHIVO_PRIVADO, destino / ARCHIVO_PUBLICO
    # Modo "x": falla si el archivo existe, para no reemplazar una clave. Nace en 0600: con
    # un chmod posterior habría un instante en que otro usuario puede leerla.
    with open(ruta_privada, "xb", opener=lambda ruta, modo: os.open(ruta, modo, 0o600)) as f:
        f.write(pem_privado)
    with open(ruta_publica, "xb") as f:
        f.write(pem_publico)
    return ruta_privada, ruta_publica, id_de_clave(pem_publico)


def cargar(ruta: str, frase: str = "") -> ClaveDelSellador:
    """Carga la clave privada. Falla sin ruta o si no es Ed25519."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if not ruta:
        raise RuntimeError(
            "EVIDENCE_SIGNING_KEY_FILE no está definido: el sellador no firma sin su clave. "
            "Generala con `python -m services.evidence_sealer.claves generar --destino "
            "secrets/sellador` y montala sólo en este contenedor (docs/custodia.md)."
        )
    datos = Path(ruta).read_bytes()
    privada = serialization.load_pem_private_key(datos, password=frase.encode() if frase else None)
    if not isinstance(privada, Ed25519PrivateKey):
        raise RuntimeError(f"{ruta} no es una clave Ed25519")
    publica_pem = (
        privada.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    return ClaveDelSellador(privada, publica_pem, id_de_clave(publica_pem))


def main(argv: list[str] | None = None) -> int:  # pragma: no cover - CLI
    parser = argparse.ArgumentParser(description="Clave Ed25519 del sellador (ADR-26)")
    sub = parser.add_subparsers(dest="accion", required=True)
    g = sub.add_parser("generar", help="genera el par de claves (no pisa uno existente)")
    g.add_argument("--destino", type=Path, required=True)
    g.add_argument("--frase", default=os.environ.get("EVIDENCE_SIGNING_KEY_PASSPHRASE", ""),
                   help="cifra el PEM con esta frase (o EVIDENCE_SIGNING_KEY_PASSPHRASE)")
    args = parser.parse_args(argv)
    privada, publica, key_id = generar(args.destino, args.frase)
    print(f"clave privada: {privada}  (0600; montala SÓLO en el contenedor del sellador)")
    print(f"clave pública: {publica}")
    print(f"identificador: {key_id}")
    print("\nAnotá el identificador y la clave pública en el acta de la ceremonia de claves:")
    print(publica.read_text(encoding="ascii"))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
