"""Arma el ZIP del paquete pericial de una preservación legal (ADR-26).

A los archivos que reúne `services.soc_api.preservacion` les suma el verificador autónomo,
`LEEME.txt` y `MANIFIESTO.sha256` (formato de `sha256sum`). El responsable de la custodia
firma el manifiesto, y esa firma cubre todo el paquete.
"""

from __future__ import annotations

import hashlib
import io
import zipfile
from datetime import UTC, datetime
from pathlib import Path

VERIFICADOR = Path(__file__).with_name("verificar_paquete.py")

LEEME = """\
METRIAGE · paquete pericial de la preservación {hold_id}
Causa / expediente: {case_ref}
Generado: {generado} (UTC) por {generado_por}
=====================================================================

Qué hay
-------
retencion.json      la preservación: qué se pidió, para qué causa, quién la pidió y
                    quién la aprobó (dos personas distintas).
eventos.jsonl       los eventos preservados, cada uno con el SOBRE tal como lo
                    recibió el sistema y su huella SHA-256 (content_sha256).
pruebas.jsonl       la prueba de inclusión de cada evento en su lote (RFC 6962).
lotes.jsonl         la raíz de Merkle de cada lote.
sellos.jsonl        las declaraciones firmadas (Ed25519) que cubren esos lotes y las
                    filas de auditoría; con su token RFC 3161 si hubo TSA interna.
auditoria.jsonl     las filas del registro de auditoría de esas alertas y de esta
                    preservación, con su eslabón y su prueba de inclusión.
decisiones.jsonl    las alertas, explicaciones y resoluciones, en su forma canónica,
                    con la huella que quedó asentada en la auditoría.
claves/             las claves públicas con que se firmaron los sellos. SON SÓLO
                    INFORMATIVAS: la verificación tiene que usar la clave anotada en
                    el acta de la ceremonia de claves.
verificar_paquete.py  el verificador (Python 3.9+; para las firmas, `cryptography`).
MANIFIESTO.sha256   la huella de cada archivo.

Cómo verificarlo
----------------
1. Comprobar el manifiesto (o dejar que lo haga el verificador):
       sha256sum -c MANIFIESTO.sha256
2. Correr el verificador con la clave pública del acta:
       python verificar_paquete.py . --clave CLAVE_DEL_ACTA.pem
   Tiene que terminar en «EL PAQUETE VERIFICA».
3. Sin `cryptography` termina en «VERIFICACIÓN INCOMPLETA»: comprueba todo menos las
   firmas. Cada una se comprueba con OpenSSL 3: escribir la
   declaración (campo "statement" de sellos.jsonl) en un archivo sin salto de línea
   final, la firma (campo "signature") decodificada de base64 en otro, y
       openssl pkeyutl -verify -pubin -inkey CLAVE_DEL_ACTA.pem -rawin \\
               -in declaracion.txt -sigfile firma.bin
4. Si un sello trae token RFC 3161 (campo "tsa_token", base64 de la respuesta), se
   valida contra el certificado de la autoridad de sellado interna:
       openssl ts -verify -in token.tsr -digest <statement_sha256> \\
               -CAfile cadena_de_la_TSA.pem

Firma del responsable de la custodia
------------------------------------
Este paquete no viaja firmado por una persona. Quien custodia la evidencia firma el
MANIFIESTO con su certificado de firma digital emitido por un certificador
licenciado (Ley 25.506, arts. 7 y 8: presunción de autoría e integridad), con el
software de su certificador o, con OpenSSL:
       openssl cms -sign -binary -in MANIFIESTO.sha256 -signer certificado.pem \\
               -inkey clave.pem -outform DER -out MANIFIESTO.sha256.p7s
y lo verifica quien lo recibe con `openssl cms -verify` contra la cadena del
certificador. El procedimiento completo está en docs/custodia.md.

Qué NO prueba
-------------
Que un evento sea verdadero: prueba que es el que el sistema recibió de ese agente,
a esa hora del gateway, y que no cambió desde entonces. Las columnas normalizadas
de cada evento derivan del sobre; ante una diferencia, vale el sobre.
"""


def huella(datos: bytes) -> str:
    return hashlib.sha256(datos).hexdigest()


def armar_zip(
    carpeta: str,
    archivos: dict[str, bytes],
    *,
    hold_id: int,
    case_ref: str,
    generado_por: str,
    ahora: datetime | None = None,
) -> tuple[bytes, str]:
    """El ZIP del paquete y la huella de su manifiesto, que queda en la auditoría."""
    ahora = ahora or datetime.now(UTC)
    contenido = dict(archivos)
    contenido["LEEME.txt"] = LEEME.format(
        hold_id=hold_id,
        case_ref=case_ref,
        generado=ahora.strftime("%Y-%m-%d %H:%M:%S"),
        generado_por=generado_por,
    ).encode("utf-8")
    contenido["verificar_paquete.py"] = VERIFICADOR.read_bytes()
    manifiesto = "".join(
        f"{huella(datos)}  {nombre}\n" for nombre, datos in sorted(contenido.items())
    ).encode("utf-8")
    contenido["MANIFIESTO.sha256"] = manifiesto

    buf = io.BytesIO()
    fecha = ahora.timetuple()[:6]
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for nombre, datos in sorted(contenido.items()):
            info = zipfile.ZipInfo(f"{carpeta}/{nombre}", date_time=fecha)
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, datos)
    return buf.getvalue(), huella(manifiesto)
