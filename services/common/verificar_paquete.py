#!/usr/bin/env python3
"""Verificador del paquete pericial de METRIAGE (cadena de custodia, ADR-26).

    python verificar_paquete.py CARPETA_DEL_PAQUETE --clave sellador.pub.pem

Autónomo a propósito: no importa nada del sistema ni necesita sus bases. Usa la biblioteca
estándar de Python 3.9+ y, para las firmas Ed25519, el paquete `cryptography`. Sin él
comprueba todo menos las firmas: LEEME.txt explica cómo verificarlas con OpenSSL.

Qué comprueba:

1. MANIFIESTO.sha256: cada archivo del paquete da su huella.
2. Sellos: cada declaración da su huella y está firmada por una clave confiable, la de
   `--clave`, tomada del acta de la ceremonia. Las de `claves/` son sólo informativas.
3. Lotes: la raíz de cada lote figura, igual, en un sello.
4. Eventos: el sobre da su huella y la prueba de inclusión (RFC 6962) lleva a la raíz del lote.
5. Auditoría: cada fila da su eslabón y su prueba lleva a la raíz del sello que la cubre.
6. Decisiones: la forma canónica de cada alerta, explicación o resolución da la huella
   asentada en una fila de auditoría.

Sale con 0 si no hay problemas, con 1 si los hay y con 3 si no los hay pero faltó `cryptography`
para comprobar las firmas. Lo demás que no se pudo comprobar se muestra
como aviso (`!`) y no cambia el resultado: hay que leer los avisos. El token RFC 3161 de
cada sello se valida aparte (ver LEEME.txt).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

# Merkle: RFC 6962 §2.1 y RFC 9162 §2.1.3.2, igual que el sistema


def _h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def raiz(hojas: list[bytes]) -> bytes:
    n = len(hojas)
    if n == 0:
        return _h(b"")
    if n == 1:
        return _h(b"\x00" + hojas[0])
    k = 1
    while k << 1 < n:
        k <<= 1
    return _h(b"\x01" + raiz(hojas[:k]) + raiz(hojas[k:]))


def verificar_inclusion(dato: bytes, indice: int, tamano: int, camino: list[bytes], esperada: bytes) -> bool:
    if not 0 <= indice < tamano:
        return False
    fn, sn, r = indice, tamano - 1, _h(b"\x00" + dato)
    for p in camino:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = _h(b"\x01" + p + r)
            while fn and not fn & 1:
                fn >>= 1
                sn >>= 1
        else:
            r = _h(b"\x01" + r + p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == esperada


# Firmas
def firma_valida(clave_pem: str, mensaje: bytes, firma_b64: str) -> bool | None:
    """True/False, o None si no está `cryptography` para comprobarla."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return None
    try:
        publica = serialization.load_pem_public_key(clave_pem.encode())
        if not isinstance(publica, Ed25519PublicKey):
            return False
        publica.verify(base64.b64decode(firma_b64), mensaje)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def id_de_clave(clave_pem: str) -> str:
    """Los primeros 16 hex del SHA-256 del DER, que es el base64 del PEM decodificado."""
    _, inicio, resto = clave_pem.partition("-----BEGIN PUBLIC KEY-----")
    cuerpo, fin, _ = resto.partition("-----END PUBLIC KEY-----")
    if not inicio or not fin:
        raise ValueError("el archivo no es una clave pública PEM")
    return _h(base64.b64decode("".join(cuerpo.split()))).hex()[:16]


# Lectura
def _jsonl(carpeta: Path, nombre: str) -> list[dict]:
    ruta = carpeta / nombre
    if not ruta.exists():
        return []
    return [json.loads(linea) for linea in ruta.read_text(encoding="utf-8").splitlines() if linea.strip()]


class Informe:
    def __init__(self) -> None:
        self.problemas: list[str] = []
        self.avisos: list[str] = []
        self.ok: list[str] = []
        self.firmas_sin_comprobar = False

    def mal(self, texto: str) -> None:
        self.problemas.append(texto)

    def bien(self, texto: str) -> None:
        self.ok.append(texto)


def verificar(carpeta: Path, claves_confiables: dict[str, str]) -> Informe:
    inf = Informe()

    # 1) manifiesto
    manifiesto = carpeta / "MANIFIESTO.sha256"
    if not manifiesto.exists():
        inf.mal("falta MANIFIESTO.sha256")
    else:
        n = 0
        for linea in manifiesto.read_text(encoding="utf-8").splitlines():
            if not linea.strip():
                continue
            huella, nombre = linea.split(maxsplit=1)
            nombre = nombre.lstrip("*")
            archivo = carpeta / nombre
            if not archivo.exists():
                inf.mal(f"manifiesto: falta {nombre}")
            elif hashlib.sha256(archivo.read_bytes()).hexdigest() != huella:
                inf.mal(f"manifiesto: {nombre} no da su huella (se modificó)")
            n += 1
        inf.bien(f"manifiesto: {n} archivo(s)")

    # 2) sellos
    sellos = {int(s["seq"]): s for s in _jsonl(carpeta, "sellos.jsonl")}
    declaraciones: dict[int, dict] = {}
    if not claves_confiables:
        for pem in sorted((carpeta / "claves").glob("*.pem")):
            texto = pem.read_text(encoding="ascii")
            claves_confiables[id_de_clave(texto)] = texto
        inf.avisos.append(
            "no se pasó --clave: se usan las claves del paquete, que NO prueban nada por sí "
            "solas; compará su identificador con el del acta de la ceremonia de claves"
        )
    for seq, s in sorted(sellos.items()):
        texto = s["statement"].encode("utf-8")
        if hashlib.sha256(texto).hexdigest() != s["statement_sha256"]:
            inf.mal(f"sello {seq}: la declaración no da su huella")
        pem = claves_confiables.get(s["key_id"])
        if pem is None:
            inf.mal(f"sello {seq}: firmado con una clave no confiable ({s['key_id']})")
        else:
            valida = firma_valida(pem, texto, s["signature"])
            if valida is None:
                inf.firmas_sin_comprobar = True
            elif not valida:
                inf.mal(f"sello {seq}: la firma no verifica")
        declaraciones[seq] = json.loads(texto)
        anterior = sellos.get(seq - 1)
        if anterior is not None and s.get("prev_sha256") != anterior["statement_sha256"]:
            inf.mal(f"sello {seq}: no encadena con el {seq - 1}")
    if inf.firmas_sin_comprobar:
        inf.avisos.append(
            "sin el paquete `cryptography` las firmas no se comprobaron; con OpenSSL: "
            "openssl pkeyutl -verify -pubin -inkey CLAVE.pem -rawin -in DECLARACION "
            "-sigfile FIRMA (ver LEEME.txt)"
        )
    inf.bien(f"sellos: {len(sellos)}")

    # 3) lotes
    raices_selladas: dict[str, str] = {}
    for d in declaraciones.values():
        for batch_id, r in d.get("lotes") or []:
            raices_selladas[batch_id] = r
    lotes = {lo["batch_id"]: lo for lo in _jsonl(carpeta, "lotes.jsonl")}
    for batch_id, lo in lotes.items():
        sellada = raices_selladas.get(batch_id)
        if sellada is None:
            inf.mal(f"lote {batch_id}: ningún sello del paquete lo cubre")
        elif sellada != lo["merkle_root"]:
            inf.mal(f"lote {batch_id}: su raíz no es la sellada")
    inf.bien(f"lotes: {len(lotes)}")

    # 4) eventos
    pruebas = {p["event_id"]: p for p in _jsonl(carpeta, "pruebas.jsonl")}
    eventos = _jsonl(carpeta, "eventos.jsonl")
    sin_lote = sin_sobre = 0
    for ev in eventos:
        eid = ev["event_id"]
        sobre = (ev.get("envelope") or "").encode("utf-8")
        if sobre and hashlib.sha256(sobre).hexdigest() != ev.get("content_sha256"):
            inf.mal(f"evento {eid}: el sobre no da su huella")
        elif not sobre and ev.get("content_sha256"):
            inf.mal(f"evento {eid}: tiene huella y le falta el sobre (se quitó)")
        elif not sobre and ev.get("batch_id"):
            sin_sobre += 1  # entró a la cola sin sobre: la hoja vacía lo confirma abajo
        if not ev.get("batch_id"):
            sin_lote += 1
            continue
        p = pruebas.get(eid)
        lo = lotes.get(ev["batch_id"])
        if p is None or lo is None:
            inf.mal(f"evento {eid}: falta su prueba o su lote")
            continue
        ok = verificar_inclusion(
            bytes.fromhex(ev["content_sha256"]), int(p["leaf_index"]), int(p["tree_size"]),
            [bytes.fromhex(x) for x in p["path"]], bytes.fromhex(lo["merkle_root"]),
        )
        if not ok:
            inf.mal(f"evento {eid}: su prueba no lleva a la raíz del lote {ev['batch_id']}")
    if sin_lote:
        inf.avisos.append(
            f"{sin_lote} evento(s) sin lote: anteriores a la raíz por lote o cargados "
            "directamente; su integridad no está anclada a un sello"
        )
    if sin_sobre:
        inf.avisos.append(
            f"{sin_sobre} evento(s) recibidos sin sobre ni huella: la prueba de su lote no "
            "cubre su contenido"
        )
    inf.bien(f"eventos: {len(eventos)}")

    # 5) auditoría
    verificadas: dict[int, str] = {}
    filas = _jsonl(carpeta, "auditoria.jsonl")
    sin_sello = 0
    for f in filas:
        seq = f.get("chain_seq")
        if seq is None:
            continue
        calculada = hashlib.sha256((f["prev_hash"] + f["canonica"]).encode("utf-8")).hexdigest()
        if calculada != f["row_hash"]:
            inf.mal(f"auditoría {seq}: la fila no da su eslabón")
            continue
        prueba = f.get("prueba")
        if not prueba:
            sin_sello += 1
            continue
        d = declaraciones.get(int(prueba["sello"]))
        aud = (d or {}).get("auditoria") or {}
        if not aud or not int(aud["desde"]) <= int(seq) <= int(aud["seq"]):
            inf.mal(f"auditoría {seq}: el sello {prueba['sello']} no la cubre")
            continue
        ok = verificar_inclusion(
            bytes.fromhex(f["row_hash"]), int(seq) - int(aud["desde"]),
            int(aud["seq"]) - int(aud["desde"]) + 1,
            [bytes.fromhex(x) for x in prueba["camino"]], bytes.fromhex(aud["raiz"]),
        )
        if not ok:
            inf.mal(f"auditoría {seq}: su prueba no lleva a la raíz sellada")
            continue
        verificadas[int(seq)] = f["row_hash"]
    if sin_sello:
        inf.avisos.append(f"{sin_sello} fila(s) de auditoría posteriores al último sello del paquete")
    inf.bien(f"auditoría: {len(filas)} fila(s), {len(verificadas)} anclada(s) a un sello")

    # 6) decisiones
    asentadas = {int(f["chain_seq"]): f for f in filas if f.get("chain_seq") is not None}
    decisiones = _jsonl(carpeta, "decisiones.jsonl")
    for dec in decisiones:
        nombre = f"{dec['tabla']} {dec['id']}"
        if hashlib.sha256(dec["canonica"].encode("utf-8")).hexdigest() != dec["huella"]:
            inf.mal(f"{nombre}: su forma canónica no da su huella")
            continue
        asiento = asentadas.get(int(dec["asiento"])) if dec.get("asiento") is not None else None
        if asiento is None:
            inf.mal(f"{nombre}: falta la fila de auditoría que la asentó")
        elif json.loads(asiento["payload"]).get("huella") != dec["huella"]:
            inf.mal(f"{nombre}: no es la versión asentada")
        elif int(dec["asiento"]) not in verificadas:
            inf.avisos.append(f"{nombre}: asentada en una fila todavía sin sellar")
    inf.bien(f"decisiones: {len(decisiones)}")
    return inf


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verifica un paquete pericial de METRIAGE")
    parser.add_argument("carpeta", type=Path, help="carpeta con el paquete descomprimido")
    parser.add_argument("--clave", action="append", default=[], metavar="PEM",
                        help="clave pública confiable del sellador (del acta de la ceremonia)")
    args = parser.parse_args(argv)
    claves: dict[str, str] = {}
    for ruta in args.clave:
        texto = Path(ruta).read_text(encoding="ascii")
        claves[id_de_clave(texto)] = texto
    inf = verificar(args.carpeta, claves)
    for texto in inf.ok:
        print(f"  ✓ {texto}")
    for texto in inf.avisos:
        print(f"  ! {texto}")
    for texto in inf.problemas:
        print(f"  ✗ {texto}")
    if inf.problemas:
        print("EL PAQUETE NO VERIFICA")
        return 1
    if inf.firmas_sin_comprobar:
        print("VERIFICACIÓN INCOMPLETA: todo cierra, pero no se comprobaron las firmas")
        return 3
    print("EL PAQUETE VERIFICA")
    return 0


if __name__ == "__main__":
    sys.exit(main())
