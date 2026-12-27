"""Playbooks de respuesta: qué pasos fijos le tocan a cada alerta y cuáles ya se hicieron.

A una alerta le tocan los playbooks que nombran alguna de sus técnicas MITRE, por prefijo;
si ninguno coincide, el genérico. Al marcar el primer paso, la plantilla se **copia** para
esa alerta (`alert_playbooks`): editarla después no cambia lo ya registrado. Los textos
los escribe el líder y se muestran tal cual.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

#: Las fases, en el orden en que se muestran (NIST SP 800-61, simplificado).
FASES: tuple[str, ...] = ("contencion", "investigacion", "erradicacion", "cierre")

MAX_NOMBRE = 80
MAX_PASOS = 30
MAX_TEXTO = 300
MAX_TECNICAS = 20

_TECNICA = re.compile(r"^T\d{4}(\.\d{3})?$")
_CLAVE = re.compile(r"^s(\d{1,4})$")


def cubre(tecnica_playbook: str, tecnica_alerta: str) -> bool:
    """¿La técnica del playbook cubre la de la alerta? `T1021` cubre `T1021.002`."""
    return tecnica_alerta == tecnica_playbook or tecnica_alerta.startswith(tecnica_playbook + ".")


def aplicables(
    tecnicas_alerta: Iterable[str], plantillas: Sequence[Mapping[str, Any]]
) -> list[Mapping[str, Any]]:
    """Los playbooks activos que le tocan a la alerta, o el genérico activo si no hay ninguno."""
    tecnicas = [t for t in tecnicas_alerta if t]
    activos = [p for p in plantillas if p.get("active")]
    elegidos = [
        p
        for p in activos
        if not p.get("is_generic")
        and any(cubre(tp, ta) for tp in p.get("techniques") or () for ta in tecnicas)
    ]
    if elegidos:
        return elegidos
    return [p for p in activos if p.get("is_generic")][:1]


def tecnicas_de(mitre: Iterable[Mapping[str, Any]]) -> list[str]:
    """Los ids de técnica de `alerts.mitre` (`[{id, name}]`)."""
    return [str(m["id"]) for m in mitre or () if isinstance(m, Mapping) and m.get("id")]


def normalizar_tecnicas(tecnicas: Iterable[str]) -> list[str]:
    """En mayúscula, sin repetir y con formato ATT&CK; si no, `ValueError`."""
    out: list[str] = []
    for t in tecnicas:
        t = (t or "").strip().upper()
        if not t:
            continue
        if not _TECNICA.match(t):
            raise ValueError(f"técnica inválida: {t!r} (formato T1234 o T1234.001)")
        if t not in out:
            out.append(t)
    if len(out) > MAX_TECNICAS:
        raise ValueError(f"a lo sumo {MAX_TECNICAS} técnicas por playbook")
    return out


def normalizar_pasos(pasos: Sequence[Mapping[str, Any]]) -> list[dict]:
    """Valida los pasos (`ValueError`), los agrupa por fase y les asigna una clave estable.

    Un paso que ya trae clave (`s3`) la conserva; uno nuevo recibe la siguiente libre.
    """
    if not 1 <= len(pasos) <= MAX_PASOS:
        raise ValueError(f"un playbook tiene entre 1 y {MAX_PASOS} pasos")
    usadas: set[str] = set()
    for p in pasos:
        clave = p.get("key")
        if clave and _CLAVE.match(clave):
            if clave in usadas:
                raise ValueError(f"clave de paso repetida: {clave}")
            usadas.add(clave)
    siguiente = max((int(_CLAVE.match(c).group(1)) for c in usadas), default=0) + 1

    out: list[dict] = []
    for p in pasos:
        fase = p.get("phase")
        if fase not in FASES:
            raise ValueError(f"fase inválida: {fase!r}")
        texto = " ".join(str(p.get("text") or "").split())
        if not texto:
            raise ValueError("un paso no puede estar vacío")
        if len(texto) > MAX_TEXTO:
            raise ValueError(f"un paso tiene a lo sumo {MAX_TEXTO} caracteres")
        clave = p.get("key")
        if not (clave and _CLAVE.match(clave)):
            clave = f"s{siguiente}"
            siguiente += 1
        out.append({"key": clave, "phase": fase, "text": texto})
    # el orden es estable: dentro de cada fase se conserva el de llegada
    return sorted(out, key=lambda p: FASES.index(p["phase"]))


def pasos_de(valor: Any) -> list[dict]:
    """`steps` como lista, venga como JSONB en texto (asyncpg) o ya cargado."""
    if isinstance(valor, str):
        try:
            valor = json.loads(valor)
        except ValueError:
            return []
    return [dict(p) for p in valor or () if isinstance(p, Mapping)]


def armar_guia(
    tecnicas: Iterable[str],
    plantillas: Sequence[Mapping[str, Any]],
    copias: Sequence[Mapping[str, Any]],
    marcas: Sequence[Mapping[str, Any]],
) -> list[dict]:
    """La guía de una alerta: un ítem por playbook, con los pasos ya marcados.

    Primero van los que le tocan hoy; después, los que tienen copia aunque ya no le
    toquen, para no perder lo hecho. Un playbook con copia se muestra desde ella y
    `outdated` avisa que la plantilla cambió después.
    """
    vigentes = {int(p["id"]): p for p in plantillas}
    por_copia = {int(c["playbook_id"]): c for c in copias}
    por_paso = {(int(m["playbook_id"]), str(m["step_key"])): m for m in marcas}

    orden = [int(p["id"]) for p in aplicables(tecnicas, plantillas)]
    orden += [pid for pid in por_copia if pid not in orden]

    guia: list[dict] = []
    for pid in orden:
        copia = por_copia.get(pid)
        fuente = copia if copia is not None else vigentes[pid]
        plantilla = vigentes.get(pid)
        pasos = []
        for p in pasos_de(fuente["steps"]):
            marca = por_paso.get((pid, p["key"]))
            pasos.append(
                {
                    "key": p["key"],
                    "phase": p["phase"],
                    "text": p["text"],
                    "done": marca is not None,
                    "done_by": (marca.get("full_name") or marca.get("username")) if marca else None,
                    "done_by_initials": marca.get("initials") if marca else None,
                    "done_at": marca["done_at"].isoformat() if marca else None,
                }
            )
        guia.append(
            {
                "playbook_id": pid,
                "name": fuente["name"],
                "version": int(fuente["version"]),
                "frozen": copia is not None,
                "outdated": bool(
                    copia is not None
                    and plantilla is not None
                    and int(plantilla["version"]) > int(copia["version"])
                ),
                "steps": pasos,
                "done": sum(1 for p in pasos if p["done"]),
                "total": len(pasos),
            }
        )
    return guia
