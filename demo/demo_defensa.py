#!/usr/bin/env python3
"""Guion en vivo de la demo de defensa, contra el stack local.

Es la misma demostración que `demo/remota/demo_remota.py`: mismos activos, casos, escenas y
criterios. Lo que agrega sólo se puede hacer desde el host:

- siembra y resetea **abriendo las bases** (no necesita el sandbox encendido);
- antes de inyectar un caso, verifica en Neo4j que todavía sea novedad;
- si una alerta no llega, diagnostica por qué.

Inyecta por el mismo camino que un agente real (`POST /events/batch`) y mira la API del SOC.
**No dispara la inferencia ni el XAI, y no escribe alertas.** En las escenas el analista
resuelve en el frontend (`--veredictos manual`); el ensayo `ciclo` firma por la API, por el
mismo endpoint que usa el frontend.

    python -m demo.demo_defensa --escena preparar     # reset + topología + normal
    python -m demo.demo_defensa --escena p1           # identidad: FP y amenaza
    python -m demo.demo_defensa --escena p3           # red: FP y amenaza (dos ventanas)
    python -m demo.demo_defensa --escena p4-db        # consultas a la base
    python -m demo.demo_defensa --escena replay --pilar p3
    python -m demo.demo_defensa --escena supresion    # tras resolver el FP de p4-web
    python -m demo.demo_defensa --escena ciclo        # ensayo completo, tabla PASA/FALLA

Requisitos:

    pip install -e .
    pip install -r demo/requirements.txt
    docker compose up -d          # incluye inference y xai-nlg

Runbook completo: `demo/demo-defensa.md`.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import sys
from datetime import UTC, datetime

# ORDEN DE IMPORTS: NO REORDENAR. `services.common.config` construye `settings` al importarse
# y congela los hosts del .env, que desde el host no resuelven. La redirección va antes del
# primer import del proyecto, y la función aborta si alguien la mueve. Sin el `isort: off` de
# abajo, `ruff check --fix` reordenaría el bloque.

# Invocado por ruta (`python demo/demo_defensa.py`), Python pone `demo/` en sys.path y no la
# raíz del repo.
if not __package__:
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _abortar_por_dependencia(exc: ModuleNotFoundError) -> None:
    """Traduce un `ModuleNotFoundError` a instrucciones, con el intérprete que se usó."""
    # La consola de Windows arranca en cp1252, y el motor todavía no la reconfiguró.
    for _flujo in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, OSError, ValueError):
            _flujo.reconfigure(encoding="utf-8")  # type: ignore[union-attr]

    print(
        f"\n  Falta el paquete «{exc.name}» en este intérprete.\n"
        f"\n  Estás corriendo:\n    {sys.executable}\n"
        "\n  Instalalo con ESE mismo intérprete (demo/demo-defensa.md §1):\n"
        f'    "{sys.executable}" -m pip install -e .\n'
        f'    "{sys.executable}" -m pip install -r demo/requirements.txt\n'
        f'    "{sys.executable}" -m pip install -r services/common/requirements.txt\n'
        "\n  O activá el entorno del repo antes de correr el guion:\n"
        "    .venv\\Scripts\\Activate.ps1        # PowerShell\n",
        file=sys.stderr,
    )
    raise SystemExit(2)


# isort: off
try:
    from herramientas_dev.db_hosts import Endpoint, redirigir_bases_a_localhost

    BASES: dict[str, Endpoint] = redirigir_bases_a_localhost()

    from herramientas_dev.db_hosts import resumen as resumen_bases  # noqa: E402
    from demo.demo_scenario import (  # noqa: E402  (ver el bloque de arriba)
        es_del_escenario,
        nodos_del_escenario,
        reset_scenario,
        seed_topology,
    )

    # El motor de escenas, criterios y narración es el de la demo remota.
    from demo.remota import demo_remota as motor  # noqa: E402

    # `settings` para la clave de ingesta (el emisor local la lee del .env).
    from services.common.config import settings  # noqa: E402

    # Las mismas funciones con las que la inferencia lee el grafo: el chequeo mira lo mismo
    # que el modelo, incluido que `[:MANTIENE_AUTORIZADO]` cuenta como backbone.
    from services.inference.loader import (  # noqa: E402
        fetch_backbone,
        fetch_confirmed,
        undirected_pair,
    )
except ModuleNotFoundError as _falta:  # pragma: no cover
    _abortar_por_dependencia(_falta)

# httpx y neo4j registran cada pedido: en la demo sólo interesan sus errores.
import logging  # noqa: E402

# isort: on

for _ruidoso in ("httpx", "httpcore", "neo4j", "neo4j.notifications"):
    logging.getLogger(_ruidoso).setLevel(logging.ERROR)

say, detalle, negrita, ok, aviso, mal = (
    motor.say, motor.detalle, motor.negrita, motor.ok, motor.aviso, motor.mal,
)


# --- Precondición: ¿el caso todavía es "nuevo" para el sistema? ---
# Todo par de un caso que NO esté en el backbone sembrado tiene que verse como nuevo. Si no lo
# es, el caso no puede alertar y se avisa antes de inyectar.
_SEMILLA: set[tuple[str, str]] = {undirected_pair(s, d) for s, d in motor.BACKBONE}


def pares_esperados_novedosos(specs: list) -> set[tuple[str, str]]:
    """Pares que el sistema tiene que ver como nuevos, derivados del propio spec.

    En la amenaza de red, el RDP al DC y el SMB al file server ya están en el backbone.
    """
    return {undirected_pair(s.src, s.dst) for s in specs} - _SEMILLA


def leer_grafo() -> tuple[set, set] | None:
    """`(backbone, confirmados)` leídos de Neo4j, o `None` si no se puede.

    Acotado a los activos del escenario (`incident=True`: alcanza con un extremo): leer el
    grafo entero, con el backbone de LANL sembrado, tarda cerca de un minuto.
    """
    try:
        from services.common.clients import get_neo4j_driver

        driver = get_neo4j_driver()
        try:
            nodos = nodos_del_escenario()
            return (
                fetch_backbone(driver, nodos, incident=True),
                fetch_confirmed(driver, nodos, incident=True),
            )
        finally:
            driver.close()
    except Exception:  # noqa: BLE001
        return None


def verificar_precondicion(clave: str) -> tuple[bool, list[str]]:
    """¿Los casos de la escena todavía son novedad? `(se_puede_seguir, líneas)`."""
    p = motor.PILARES[clave]
    grafo = leer_grafo()
    if grafo is None:
        return True, [aviso("no se pudo leer el backbone desde el host — se inyecta sin chequeo")]
    backbone, _ = grafo
    lineas: list[str] = []
    seguir = True
    for caso in (p.fp, p.tp):
        esperados = pares_esperados_novedosos(caso.specs())
        nuevos = esperados - backbone
        nombre = motor.nombre(caso.sujeto)
        if not nuevos:
            seguir = False
            lineas.append(mal(f"{nombre}: 0 de {len(esperados)} pares son novedosos — un "
                              "veredicto anterior ya los graduó, no puede alertar"))
        elif len(nuevos) < len(esperados):
            lineas.append(aviso(f"{nombre}: {len(nuevos)} de {len(esperados)} pares novedosos"))
        else:
            lineas.append(ok(f"{nombre}: {len(esperados)} de {len(esperados)} pares novedosos"))
    if not seguir:
        lineas += ["remedio:",
                   "  python -m demo.demo_defensa --escena preparar     # borra lo graduado",
                   f"  python -m demo.demo_defensa --escena {clave} --forzar"]
    return seguir, lineas


def postcondicion_preparar(ctx: motor.Ctx) -> tuple[bool, list[str]]:
    """Tras resetear y sembrar: `(virgen, líneas)`.

    Verifica el grafo **y** las alertas: una resolución humana que sobreviva hace que la
    corrida siguiente nazca escalada o suprimida.
    """
    grafo = leer_grafo()
    if grafo is None:
        return False, [aviso("no se pudo verificar el estado del grafo desde el host")]
    backbone, confirmados = grafo
    del_escenario = {par for par in backbone if any(es_del_escenario(x) for x in par)}
    graduadas = len(del_escenario - _SEMILLA)
    confirmados = {par for par in confirmados if any(es_del_escenario(x) for x in par)}
    lineas = [f"{len(del_escenario)} relaciones del escenario en el backbone · "
              f"{graduadas} graduadas por feedback previo · {len(confirmados)} confirmadas maliciosas"]
    restos = motor.alertas_del_escenario(ctx.siem)
    if restos:
        lineas.append(aviso(f"{len(restos)} alerta(s) del escenario siguen en PostgreSQL"))
    virgen = graduadas == 0 and not confirmados and not restos
    lineas.append(ok("escenario en estado virgen: nada graduado, nada confirmado, bandeja vacía")
                  if virgen else aviso("quedó estado de una corrida anterior"))
    return virgen, lineas


# --- Ganchos del motor: reset, siembra y diagnóstico desde el host ---
def _resetear(ctx: motor.Ctx, esperar_ventana: bool, dry_run: bool) -> dict:
    """Reset directo contra las bases, sin pasar por la API."""
    say(negrita("reset") + " del escenario, abriendo las bases desde el host")
    neo = BASES.get("NEO4J_URI")
    if neo is not None and not neo.alcanzable:
        raise motor.ErrorDeEntorno(f"Neo4j no responde en {neo.despues}: docker compose up -d neo4j")
    reporte = reset_scenario()
    if not reporte.ok:
        # un reset a medias aparece después como un veredicto que nadie firmó
        raise motor.ErrorDeEntorno("el reset dejó estado sin borrar: " + "; ".join(reporte.problemas))
    restos = motor.alertas_del_escenario(ctx.siem) or []
    return {"clean": not restos, "remaining": {"alerts": len(restos)},
            "postgres": {"alerts": reporte.alertas, "asset_metadata": reporte.fichas}}


def _sembrar(ctx: motor.Ctx) -> dict:
    return seed_topology()


def _diagnosticar(ctx: motor.Ctx, caso: motor.Caso) -> list[str]:
    """Por qué no llegó la alerta de `caso`; para en la primera causa."""
    from urllib.parse import quote

    lineas: list[str] = []
    code, contexto = ctx.siem.get(f"/graph/node/{quote(caso.sujeto, safe='')}/context")
    if code == 200 and isinstance(contexto, dict):
        eventos = contexto.get("events_24h")
        grado = contexto.get("degree") or {}
        if eventos == 0:
            return [mal("la telemetría no llegó a ClickHouse"),
                    "docker compose logs --tail 40 workers"]
        if grado.get("activity") == 0:
            return [mal("los eventos llegaron pero no se escribieron aristas de actividad"),
                    "docker compose logs --tail 40 workers"]
        lineas.append(f"telemetría ok: {eventos} eventos en 24 h · grado actividad "
                      f"{grado.get('activity')} · backbone {grado.get('backbone')}")
    grafo = leer_grafo()
    if grafo is not None:
        esperados = pares_esperados_novedosos(caso.specs())
        nuevos = esperados - grafo[0]
        if not nuevos:
            return lineas + [mal(f"0 de {len(esperados)} pares son novedosos: el sistema ya los "
                                 "tiene en el backbone"),
                             "python -m demo.demo_defensa --escena preparar"]
        lineas.append(f"novedad estructural: {len(nuevos)} de {len(esperados)} pares")
    lineas.append("mirá qué ventana vio la inferencia:")
    lineas.append('  docker compose logs --tail 40 inference | grep "ventana \\["')
    lineas.append("si todo está bien, subí el volumen: --intensity 1.5")
    return lineas


# --- Preflight local ---
def preflight(ctx: motor.Ctx) -> None:
    for linea in resumen_bases(BASES):
        detalle(linea)
    # sin la clave de ingesta, los POST responden 401
    if not settings.ingest_api_key.strip():
        raise motor.ErrorDeEntorno("falta INGEST_API_KEY: cp .env.example .env y completala")
    motor.preflight(ctx, exigir_sandbox=False)


# --- CLI ---
ESCENAS = ("preflight", "preparar", *motor.PILARES, "supresion", "replay", "ciclo")


def construir_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Demo en vivo del SIEM Cognitivo contra el stack local — la misma "
                    "demostración que demo/remota/demo_remota.py.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "escenas (el analista resuelve en el frontend, salvo en `ciclo`):\n"
            "  preparar   reset + topología con su ficha + tráfico normal\n"
            "  p1         identidad: u.soporte (FP) y u.corp016 (amenaza)\n"
            "  p2         endpoints: WS-ADMIN-01 (FP) y WS-CORP-017 (amenaza)\n"
            "  p3         red: SRV-BACKUP-02 (FP) y WS-CONTA-014 (amenaza), dos ventanas\n"
            "  p4-web     peticiones [:PIDIO]: SRV-REPORTES-01 (FP) y WS-CORP-012 (amenaza)\n"
            "  p4-db      consultas [:CONSULTO]: SRV-ETL-01 (FP) y svc_bi (amenaza)\n"
            "  supresion  la regla determinista de supresión (tras el FP de p4-web)\n"
            "  replay     --pilar X: el mismo tráfico tras los veredictos\n"
            "  ciclo      ensayo: todo de un tirón, FIRMA los veredictos por la API\n"
            "             y termina con la tabla PASA/FALLA\n"
        ),
    )
    parser.add_argument("--escena", choices=ESCENAS, default="preflight")
    parser.add_argument("--pilar", choices=[*motor.PILARES, "todos"], default="todos",
                        help="para `replay`: qué escena reemitir")
    parser.add_argument("--gateway", default="http://localhost:8000", help="gateway de ingesta")
    parser.add_argument("--soc-api", default="http://localhost:8001", help="API del SOC")
    parser.add_argument("--frontend", default="http://localhost:5173", help="URL del frontend")
    parser.add_argument("--user", default="admin", help="usuario del SOC")
    parser.add_argument("--password", default="admin",
                        help="contraseña del login JWT (admin/admin es la credencial de la demo)")
    parser.add_argument("--veredictos", choices=("auto", "manual"),
                        help="manual: los firma el analista en el frontend (default en las "
                             "escenas); auto: los firma el guion (default en `ciclo`)")
    parser.add_argument("--espera-manual", type=float, default=900.0,
                        help="segundos que se espera al analista en modo manual")
    parser.add_argument("--pausa-veredicto", type=float, default=0.0,
                        help="segundos de pausa antes de cada veredicto automático")
    parser.add_argument("--pausa", type=motor._pausa, default="auto",
                        help="pausa entre escenas: `auto` (ventana + 15 s) o segundos")
    parser.add_argument("--minutes", type=float, default=4.0,
                        help="ventana de reparto de los eventos (< la de inferencia)")
    parser.add_argument("--intensity", type=float, default=1.0, help="multiplicador de volumen")
    parser.add_argument("--rate", type=float, default=2000.0, help="eventos por segundo")
    parser.add_argument("--batch", type=int, default=200, help="eventos por POST")
    parser.add_argument("--seed", type=int, default=27, help="semilla (determinismo)")
    parser.add_argument("--timeout", type=float, default=0, help="espera máxima (0 = automático)")
    parser.add_argument("--sin-reset-final", action="store_true",
                        help="en `ciclo`: dejar el escenario armado al terminar")
    parser.add_argument("--forzar", action="store_true",
                        help="inyectar aunque el caso ya no sea novedad (probablemente no alerte)")
    parser.add_argument("--reporte-json", help="guarda el informe de la corrida en este archivo")
    return parser


def _args_del_motor(a: argparse.Namespace) -> argparse.Namespace:
    """Los argumentos del motor remoto, con los nombres que él lee."""
    return argparse.Namespace(
        escena=a.escena, pilar=a.pilar, user=a.user, password=a.password, otp=None,
        veredictos=a.veredictos, espera_manual=a.espera_manual,
        pausa_veredicto=a.pausa_veredicto, pausa=a.pausa, timeout=a.timeout,
        esperar_ventana=False, dry_run=False, sin_reset_final=a.sin_reset_final,
        minutos=a.minutes, intensidad=a.intensity, lote=a.batch, tasa=a.rate,
        semilla=a.seed, reporte_json=a.reporte_json,
    )


def main(argv: list[str] | None = None) -> int:
    args = construir_parser().parse_args(argv)
    print(negrita(f"METRIAGE · demo de defensa (local) · {datetime.now(UTC):%Y-%m-%d %H:%M} UTC"))
    motor.regla()

    siem = motor.Siem(args.gateway, args.soc_api, settings.ingest_api_key or None)
    ctx = motor.Ctx(siem=siem, args=_args_del_motor(args), informe=motor.Informe(),
                    resetear=_resetear, sembrar=_sembrar, diagnosticar=_diagnosticar)
    try:
        preflight(ctx)
        say()
        detalle(f"bandeja del analista: {args.frontend}/incidents")
        codigo = _correr(ctx, args)
    except motor.ErrorDeEntorno as exc:
        say(mal(f"no se puede seguir: {exc}"))
        if ctx.informe.chequeos:
            motor.veredicto_final(ctx.informe)
        codigo = 2
    except KeyboardInterrupt:
        say("interrumpido")
        codigo = 130
    finally:
        siem.cerrar()
    if args.reporte_json:
        import json

        with open(args.reporte_json, "w", encoding="utf-8") as fh:
            json.dump(ctx.informe.a_json(), fh, ensure_ascii=False, indent=2)
    return codigo


def _correr(ctx: motor.Ctx, args: argparse.Namespace) -> int:
    if args.escena == "preparar":
        motor.escena_reset(ctx, esperar_ventana=False)
        motor.escena_seed(ctx)
        motor.escena_baseline(ctx)
        virgen, lineas = postcondicion_preparar(ctx)
        for linea in lineas:
            detalle(linea)
        detalle("No se espera ninguna alerta: esto es el 'normal' contra el que comparar.")
        return 0 if virgen else 4
    if args.escena in motor.PILARES and not args.forzar:
        seguir, lineas = verificar_precondicion(args.escena)
        for linea in lineas:
            detalle(linea)
        if not seguir:
            return 3
    return motor.correr_escena(ctx)


if __name__ == "__main__":
    sys.exit(main())
