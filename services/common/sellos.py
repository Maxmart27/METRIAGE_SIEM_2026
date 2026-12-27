"""Sellos de época: declaraciones firmadas con Ed25519 que anclan la evidencia (ADR-26).

Cada época, el sellador (`services/evidence_sealer`) firma una declaración con:

- el rango de filas de `audit_log` encadenadas en la época, la huella de la última y la raíz
  de Merkle del rango;
- los lotes de ClickHouse escritos en la época, cada uno con su raíz;
- la huella de la declaración anterior, que encadena los sellos.

Quien controla la base puede reescribir filas, pero no volver a firmar: la clave privada
vive sólo en el contenedor del sellador. Este módulo tiene lo común a sellar y verificar.
`cryptography` se importa al usarla, para que el módulo cargue sin ella.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

VERSION = 1


def canonico(obj: Any) -> bytes:
    """JSON canónico: claves ordenadas, sin espacios, UTF-8. Es lo que se firma."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def huella(datos: bytes) -> str:
    return hashlib.sha256(datos).hexdigest()


def instante(valor: datetime) -> str:
    """Un instante en UTC con milisegundos y `Z` (la forma de la declaración)."""
    return valor.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def armar_declaracion(
    *,
    seq: int,
    desde: datetime,
    hasta: datetime,
    auditoria: Mapping[str, Any] | None,
    lotes: Iterable[tuple[str, str]],
    anterior: str | None,
    clave: str,
) -> dict[str, Any]:
    """La declaración de una época.

    `auditoria` lleva `desde` y `seq` (rango de `chain_seq`, vacío si `desde > seq`),
    `huella` (`row_hash` del eslabón `seq`), `raiz` (Merkle sobre los `row_hash` del rango) y
    `genesis` (huella de las filas previas a la migración 0017). `lotes` son pares
    `(batch_id, merkle_root)`.
    """
    return {
        "v": VERSION,
        "seq": seq,
        "desde": instante(desde),
        "hasta": instante(hasta),
        "auditoria": (
            {
                "desde": int(auditoria["desde"]),
                "seq": int(auditoria["seq"]),
                "huella": str(auditoria["huella"]),
                "raiz": str(auditoria["raiz"]),
                "genesis": str(auditoria["genesis"]),
            }
            if auditoria and auditoria.get("seq") is not None
            else None
        ),
        "lotes": sorted([list(lote) for lote in lotes]),
        "anterior": anterior,
        "clave": clave,
    }


# Claves y firmas (Ed25519)
def id_de_clave(clave_publica_pem: str | bytes) -> str:
    """Huella corta de la clave pública: los primeros 16 hex del SHA-256 del DER."""
    from cryptography.hazmat.primitives import serialization

    pem = clave_publica_pem.encode() if isinstance(clave_publica_pem, str) else clave_publica_pem
    publica = serialization.load_pem_public_key(pem)
    der = publica.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()[:16]


def firmar(clave_privada: Any, mensaje: bytes) -> str:
    return base64.b64encode(clave_privada.sign(mensaje)).decode("ascii")


def verificar_firma(clave_publica_pem: str, mensaje: bytes, firma_b64: str) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        publica = serialization.load_pem_public_key(clave_publica_pem.encode())
        if not isinstance(publica, Ed25519PublicKey):
            return False
        publica.verify(base64.b64decode(firma_b64), mensaje)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# Verificación de la cadena de sellos
def verificar_sellos(
    sellos: Sequence[Mapping[str, Any]],
    claves: Mapping[str, str],
    *,
    huella_de_eslabon: Callable[[int], str | None] | None = None,
    raiz_de_auditoria: Callable[[int, int], str | None] | None = None,
    raiz_de_lote: Callable[[str], str | None] | None = None,
    lotes_vigentes_desde: datetime | None = None,
) -> list[str]:
    """Los problemas de una cadena de sellos, en orden de `seq`.

    `claves` es `key_id → PEM` de las claves confiables: las del acta de la ceremonia, no
    las que diga la base. Los rangos de auditoría tienen que ser contiguos entre sellos.

    Las tres funciones opcionales devuelven el valor de hoy para comprobar que lo sellado no
    cambió: el `row_hash` de un eslabón, la raíz de un rango de auditoría y la raíz de un
    lote. Un eslabón que ya no existe es un problema. Un lote que ya no existe lo es si su
    sello es posterior a `lotes_vigentes_desde`; si no, pudo vencer por retención.
    """
    problemas: list[str] = []
    anterior: str | None = None
    esperado = None
    ultimo_eslabon: int | None = None
    for fila in sellos:
        seq = int(fila["seq"])
        if esperado is not None and seq != esperado:
            problemas.append(f"sello {seq}: falta el {esperado} (la cadena tiene un hueco)")
        esperado = seq + 1
        texto = str(fila["statement"]).encode("utf-8")
        if huella(texto) != fila["statement_sha256"]:
            problemas.append(f"sello {seq}: la declaración no da su huella (se editó)")
        if (fila.get("prev_sha256") or None) != anterior:
            problemas.append(f"sello {seq}: no encadena con el anterior")
        anterior = fila["statement_sha256"]
        pem = claves.get(str(fila["key_id"]))
        if pem is None:
            problemas.append(f"sello {seq}: firmado con una clave no confiable ({fila['key_id']})")
        elif not verificar_firma(pem, texto, str(fila["signature"])):
            problemas.append(f"sello {seq}: la firma no verifica")
        try:
            declaracion = json.loads(texto)
        except ValueError:
            problemas.append(f"sello {seq}: la declaración no es JSON")
            continue
        if declaracion.get("seq") != seq or (declaracion.get("anterior") or None) != (
            fila.get("prev_sha256") or None
        ):
            problemas.append(f"sello {seq}: la fila no coincide con su declaración")
        aud = declaracion.get("auditoria")
        if aud:
            if ultimo_eslabon is not None and int(aud["desde"]) != ultimo_eslabon + 1:
                problemas.append(
                    f"sello {seq}: la auditoría sellada no continúa la del sello anterior "
                    f"(empieza en {aud['desde']}, la anterior terminó en {ultimo_eslabon})"
                )
            ultimo_eslabon = int(aud["seq"])
        if aud and raiz_de_auditoria is not None and int(aud["desde"]) <= int(aud["seq"]):
            actual = raiz_de_auditoria(int(aud["desde"]), int(aud["seq"]))
            if actual != aud["raiz"]:
                problemas.append(
                    f"sello {seq}: las filas {aud['desde']}–{aud['seq']} de audit_log "
                    "no son las selladas"
                )
        if aud and huella_de_eslabon is not None and int(aud["seq"]) > 0:
            actual = huella_de_eslabon(int(aud["seq"]))
            if actual is None:
                problemas.append(f"sello {seq}: el eslabón {aud['seq']} de audit_log ya no existe")
            elif actual != aud["huella"]:
                problemas.append(
                    f"sello {seq}: el eslabón {aud['seq']} de audit_log cambió después de sellado"
                )
        if raiz_de_lote is not None:
            for batch_id, raiz in declaracion.get("lotes") or []:
                actual = raiz_de_lote(batch_id)
                if actual is None:
                    if (
                        lotes_vigentes_desde is not None
                        and _escrito_desde(declaracion) >= lotes_vigentes_desde
                    ):
                        problemas.append(
                            f"sello {seq}: el lote {batch_id} ya no existe y todavía no vencía"
                        )
                elif actual != raiz:
                    problemas.append(f"sello {seq}: la raíz del lote {batch_id} cambió después de sellado")
    return problemas


def _escrito_desde(declaracion: Mapping[str, Any]) -> datetime:
    """Desde cuándo pueden ser los lotes de un sello, según la declaración firmada.

    El primer sello cubre todo lo anterior y no da esa cota: se usa el fin de su época.
    """
    extremo = "hasta" if declaracion.get("anterior") is None else "desde"
    return datetime.fromisoformat(declaracion[extremo])


def lotes_vencidos(sellos: Iterable[Mapping[str, Any]], vigentes_desde: datetime) -> set[str]:
    """Lotes cuya época terminó antes de `vigentes_desde`: su retención se cumplió."""
    out: set[str] = set()
    for fila in sellos:
        try:
            declaracion = json.loads(str(fila["statement"]))
        except ValueError:
            continue
        if datetime.fromisoformat(declaracion["hasta"]) < vigentes_desde:
            out.update(batch_id for batch_id, _ in declaracion.get("lotes") or [])
    return out


def lotes_sellados(sellos: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """`batch_id → seq` del sello que lo cubre, según las declaraciones firmadas."""
    out: dict[str, int] = {}
    for fila in sellos:
        try:
            declaracion = json.loads(str(fila["statement"]))
        except ValueError:
            continue
        for batch_id, _ in declaracion.get("lotes") or []:
            out.setdefault(batch_id, int(fila["seq"]))
    return out
