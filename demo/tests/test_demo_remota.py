"""Demo remota (`demo/remota/demo_remota.py`): frontera, contrato y orquestación.

1. **Frontera.** El script corre sin el repositorio: sólo biblioteca estándar + `httpx`,
   ningún driver de base y ningún puerto interno.
2. **Contrato.** Cada evento valida contra `EventoEntrante` del gateway y el body del seed
   contra `SeedIn` del sandbox.
3. **Orquestación.** El `ciclo` completo contra un SIEM simulado con `httpx.MockTransport` y
   reloj virtual.
"""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path

import httpx
import pytest
from services.common.schemas import EventoEntrante
from services.soc_api.routers import sandbox

from demo.remota import demo_remota as d

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "demo" / "remota" / "demo_remota.py"


# --- 1) Frontera ---
def _imports() -> list[tuple[str, int]]:
    """`(módulo raíz, nivel)` de cada import del script, en cualquier lugar del archivo."""
    arbol = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    out: list[tuple[str, int]] = []
    for nodo in ast.walk(arbol):
        if isinstance(nodo, ast.Import):
            out += [(a.name.split(".")[0], 0) for a in nodo.names]
        elif isinstance(nodo, ast.ImportFrom):
            out.append(((nodo.module or "").split(".")[0], nodo.level))
    return out


def test_solo_importa_la_biblioteca_estandar_y_httpx() -> None:
    permitidos = set(sys.stdlib_module_names) | {"httpx", "__future__"}
    ajenos = sorted({m for m, _ in _imports() if m not in permitidos})
    assert not ajenos, f"el script importa algo que no es stdlib ni httpx: {ajenos}"
    assert not [m for m, nivel in _imports() if nivel > 0], "sin imports relativos"


def test_no_importa_nada_del_repositorio_ni_drivers_de_base() -> None:
    prohibidos = {
        "services", "models", "demo", "herramientas_dev", "entrenamiento", "Capa0_dev",
        "neo4j", "asyncpg", "psycopg", "psycopg2", "clickhouse_connect", "redis", "sqlalchemy",
    }
    assert not {m for m, _ in _imports()} & prohibidos


def test_no_menciona_puertos_ni_esquemas_internos() -> None:
    texto = SCRIPT.read_text(encoding="utf-8")
    hallados = re.findall(r"bolt://|neo4j://|:(?:7687|7474|5432|8123|9000|6379)\b", texto)
    assert not hallados, f"el script apunta a una base: {hallados}"


def test_corre_aislado_fuera_del_repositorio(tmp_path) -> None:
    """Copiado a una carpeta vacía y con `-I` (sin el repositorio en el path), arranca."""
    copia = tmp_path / "demo_remota.py"
    shutil.copy(SCRIPT, copia)
    proc = subprocess.run(
        [sys.executable, "-I", str(copia), "--help"],
        cwd=tmp_path, capture_output=True, text=True, encoding="utf-8", timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert "--escena" in proc.stdout and "--ingest-url" in proc.stdout


def test_las_credenciales_no_tienen_valor_por_defecto(monkeypatch) -> None:
    for var in ("METRIAGE_USER", "METRIAGE_PASSWORD", "METRIAGE_INGEST_KEY", "METRIAGE_OTP"):
        monkeypatch.delenv(var, raising=False)
    args = d.construir_parser().parse_args([])
    assert args.user is None and args.password is None and args.ingest_key is None


# --- 2) Contrato con el SIEM ---
def _todos_los_specs() -> list[d.Spec]:
    return d.trafico_normal() + [
        s for p in d.PILARES.values() for c in (p.fp, p.tp) for s in c.specs()
    ]


def test_cada_evento_valida_contra_el_gateway_sin_campos_de_cargador() -> None:
    eventos = d.construir_eventos(_todos_los_specs(), datetime.now(UTC), 4.0, 1.0, 27)
    assert len(eventos) > 1000
    for ev in eventos:
        EventoEntrante.model_validate(ev)
        assert not {"dataset", "label", "attack"} & set(ev), "403 con una clave de agente"
        for lado in ("src_entity", "dst_entity"):
            assert ev[lado]["namespace"] == d.NS
        assert ev["src_ip"] == f"{ev['src_entity']['type']}:{d.NS}:{ev['src_entity']['id']}"


def test_los_eventos_se_fechan_con_la_hora_del_servidor() -> None:
    fin = datetime(2026, 10, 16, 12, 0, tzinfo=UTC)
    eventos = d.construir_eventos(d.trafico_normal(), fin, 4.0, 1.0, 27)
    horas = [datetime.fromisoformat(e["event_time"]) for e in eventos]
    assert all(fin - timedelta(minutes=4) <= h < fin for h in horas)
    assert horas == sorted(horas)


def test_el_body_del_seed_valida_contra_el_sandbox() -> None:
    body = sandbox.SeedIn.model_validate(d.cuerpo_seed())
    assert len(body.assets) == 79 and len(body.validated) == 100
    ids = {a.id for a in body.assets}
    assert len(ids) == len(body.assets)
    for a in body.assets:
        assert sandbox._tipo_en_namespace(a.id, "demo")
    for p in body.validated:
        assert p.src in ids and p.dst in ids


def test_todo_lo_que_se_inyecta_tiene_ficha_sembrada() -> None:
    ids = {a.id for a in d.ACTIVOS}
    usados = {x for s in _todos_los_specs() for x in (s.src, s.dst)}
    assert usados <= ids, sorted(usados - ids)


def test_diez_sujetos_distintos_y_cada_uno_inicia_su_incidente() -> None:
    casos = [c for p in d.PILARES.values() for c in (p.fp, p.tp)]
    sujetos = [c.sujeto for c in casos]
    assert len(set(sujetos)) == 10
    assert all(d.es_sujeto(s) for s in sujetos)
    # el SIEM alerta sobre quien inicia: el sujeto es el origen de cada par
    for c in casos:
        assert {s.src for s in c.specs()} == {c.sujeto}
        assert c.negocio and c.observar, f"{c.sujeto}: sin ficha para el presentador"
    assert [c.veredicto for c in casos] == ["false_positive", "true_positive"] * 5


@pytest.mark.parametrize("clave", list(d.PILARES))
def test_cada_caso_es_novedad_estructural_de_su_pilar(clave) -> None:
    p = d.PILARES[clave]
    for c in (p.fp, p.tp):
        nuevos = d.novedosos(c)
        assert len(nuevos) >= 6, f"{c.sujeto}: {len(nuevos)} pares nuevos"
        for s in c.specs():
            pilar = "network" if isinstance(s, d.Flujo) else s.pilar
            assert pilar == p.pilar
            assert _rel(s.src, s.dst, pilar) == p.rel
    # el FP y la amenaza del mismo pilar no comparten pares
    assert not set(d._pares(p.fp.specs())) & set(d._pares(p.tp.specs()))


def test_la_amenaza_de_identidad_trae_fallos_y_pidio_y_consulto_van_por_separado() -> None:
    p1 = d.PILARES["p1"].tp.specs()
    assert {s.resultado for s in p1} == {"failure", "success"}
    for clave, prefijo in (("p4-web", "url:"), ("p4-db", "objeto_db:")):
        for c in (d.PILARES[clave].fp, d.PILARES[clave].tp):
            assert all(s.dst.startswith(prefijo) for s in c.specs()), (clave, c.sujeto)
    eventos = d.construir_eventos(d.PILARES["p4-db"].tp.specs(), datetime.now(UTC), 4.0, 1.0, 1)
    assert {e["event_type"] for e in eventos} == {"db"}
    assert {e["user"] for e in eventos} == {"svc_bi"}, "una cuenta de servicio es el usuario"


def test_la_red_va_en_dos_ventanas_y_el_resto_en_una() -> None:
    """En la misma ventana, el barrido hunde el z-score del backup y su alerta no sale."""
    assert [k for k, p in d.PILARES.items() if p.ventanas_separadas] == ["p3"]


# --- 3) Orquestación contra un SIEM simulado ---
_REL_DE_PILAR = {"identity": "AUTENTICO_EN", "host": "EJECUTO", "network": "CONECTO"}


def _rel(src: str, dst: str, pilar: str) -> str:
    if pilar == "appdb":
        return "CONSULTO" if dst.startswith("objeto_db:") else "PIDIO"
    return _REL_DE_PILAR[pilar]


class SiemSimulado:
    """Las dos superficies del SIEM, con una «inferencia» determinista.

    Un sujeto alerta cuando le llegan eventos de sus pares novedosos. Con un FP previo vuelve
    sin evidencia y suprimido; con una amenaza confirmada, nace con `severity_reason` y con
    la severidad de `severidad_escalada`.
    """

    def __init__(self, *, desfase: timedelta = timedelta(0)) -> None:
        self.desfase = desfase
        self.peticiones: list[tuple[str, str, str, dict]] = []
        self.eventos: list[dict] = []
        self.alertas: dict[int, dict] = {}
        self.veredictos: dict[str, str] = {}
        self.firmas: list[tuple[str, str]] = []  # cada veredicto aplicado, en orden
        self.pendientes: list[str] = []
        self.resueltas_manual: dict[int, int] = {}
        # perillas de los casos de falla
        self.sandbox = True
        self.severidad_escalada = "critical"
        self.sin_motivo_de_escalada = False
        self.fp_vuelve_abierta = False
        self.mudos: set[str] = set()
        self.analista_tras: int | None = None  # modo manual: resuelve tras N lecturas
        self.respuestas_503 = 0
        self._id = 100
        self._novedad = {
            c.sujeto: (d.novedosos(c), p.pilar)
            for p in d.PILARES.values() for c in (p.fp, p.tp)
        }

    def __call__(self, req: httpx.Request) -> httpx.Response:
        cuerpo = json.loads(req.content) if req.content else {}
        self.peticiones.append((req.url.host, req.method, req.url.path, dict(req.headers)))
        fecha = {"date": format_datetime(datetime.now(UTC) + self.desfase, usegmt=True)}
        estado, data = self._responder(req, cuerpo)
        extra = {"retry-after": "1"} if estado == 503 else {}
        return httpx.Response(estado, json=data, headers={**fecha, **extra})

    def _responder(self, req: httpx.Request, cuerpo: dict) -> tuple[int, dict]:
        ruta, metodo = req.url.path, req.method
        if ruta == "/health":
            return 200, {"status": "ok"}
        if req.url.host == "gw" and ruta == "/events/batch":
            if self.respuestas_503:
                self.respuestas_503 -= 1
                return 503, {"detail": "cola llena"}
            self.eventos += cuerpo["events"]
            pares = {(e["src_ip"], e["dst_ip"]) for e in cuerpo["events"]}
            for sujeto, (nuevos, _) in self._novedad.items():
                if pares & nuevos and sujeto not in self.pendientes:
                    self.pendientes.append(sujeto)
            return 202, {"status": "accepted", "count": len(cuerpo["events"])}
        if ruta == "/auth/login":
            return 200, {"access_token": "jwt-demo", "expires_in": 3600, "user": {}}
        if ruta == "/settings":
            return 200, {"inference_interval_sec": 60, "inference_window": "5m",
                         "alert_threshold": 0.8, "engine": {"served": True, "checkpoint": "x.pt"}}
        if ruta == "/admin/demo/reset":
            if not self.sandbox:
                return 404, {"detail": "Not Found"}
            dry = cuerpo.get("dry_run", False)
            if not dry:
                self.alertas.clear()
                self.veredictos.clear()
            return 200, {
                "namespace": "demo", "dry_run": dry,
                "neo4j": {"total_nodes": 64, "total_relationships": 91, "relationships": {}},
                "postgres": {"alerts": 0, "asset_metadata": 64},
                "clickhouse": {"events_last_24h": 0, "deleted": 0, "window_clear_at": None,
                               "note": "no se borran"},
                "remaining": {"neo4j_nodes": 0, "alerts": 0, "asset_metadata": 0},
                "clean": not dry,
            }
        if ruta == "/admin/demo/seed":
            return 200, {"nodes_written": len(cuerpo["assets"]),
                         "validated_written": len(cuerpo["validated"]), "assets_by_type": {}}
        if ruta == "/alerts" and metodo == "GET":
            self._inferir()
            return 200, {"items": sorted(self.alertas.values(), key=lambda a: -a["id"])}
        m = re.fullmatch(r"/alerts/(\d+)(/feedback)?", ruta)
        if m and m.group(2):
            return 200, self._veredicto(int(m.group(1)), cuerpo["verdict"])
        if m:
            a = dict(self.alertas[int(m.group(1))])
            if self.analista_tras is not None and not a.get("resolution"):
                n = self.resueltas_manual.get(a["id"], 0) + 1
                self.resueltas_manual[a["id"]] = n
                if n >= self.analista_tras:
                    sujeto = a["target_nodes"][0]
                    esperado = next(c.veredicto for p in d.PILARES.values()
                                    for c in (p.fp, p.tp) if c.sujeto == sujeto)
                    self._veredicto(a["id"], esperado)
                    a = dict(self.alertas[a["id"]])
            a["explanation"] = {"text": (
                "No requiere acción: la cerró la regla determinista de supresión."
                if a.get("suppressed") else "La cuenta inició sesión en hosts nuevos.")}
            return 200, a
        raise AssertionError(f"ruta inesperada: {metodo} {req.url}")

    def _inferir(self) -> None:
        for sujeto in self.pendientes:
            if sujeto in self.mudos:
                continue
            nuevos, pilar = self._novedad[sujeto]
            previo = self.veredictos.get(sujeto)
            suprime = previo == "false_positive" and not self.fp_vuelve_abierta
            # como la inferencia: una suprimida absorbe las siguientes del mismo sujeto
            previa = next((a for a in self.alertas.values()
                           if a["target_nodes"] == [sujeto] and a["suppressed"]), None)
            if suprime and previa is not None:
                previa["occurrences"] += 1
                continue
            self._id += 1
            alerta = {
                "id": self._id, "target_nodes": [sujeto], "score": 0.97,
                "severity": "high", "status": "open", "suppressed": False,
                "severity_reason": None, "occurrences": 1, "title": "Novedad estructural",
                "target_edges": [{"src": s, "dst": t, "rel": _rel(s, t, pilar)}
                                 for s, t in sorted(nuevos)],
            }
            if previo == "false_positive":
                # sus pares ya están graduados: vuelve sin novedad
                alerta["target_edges"] = []
                if suprime:
                    alerta.update(
                        suppressed=True, status="resolved",
                        suppressed_reason="Cerrada por regla determinista de supresión "
                                          "(feedback_fp_sin_novedad): …",
                    )
            elif previo == "true_positive":
                alerta["severity"] = self.severidad_escalada
                if not self.sin_motivo_de_escalada:
                    alerta["severity_reason"] = "Escalada por amenaza confirmada: INC-0001"
            self.alertas[self._id] = alerta
        self.pendientes = []

    def _veredicto(self, aid: int, verdict: str) -> dict:
        a = self.alertas[aid]
        a["status"] = "resolved"
        sujeto = a["target_nodes"][0]
        self.veredictos[sujeto] = verdict
        self.firmas.append((sujeto, verdict))
        pares = [{"src": e["src"], "dst": e["dst"]} for e in a["target_edges"]]
        efecto = {
            "graduated_edges": pares if verdict == "false_positive" else [],
            "confirmed_edges": pares if verdict == "true_positive" else [],
        }
        # como `GET /alerts/{id}`: la resolución vigente trae lo que escribió en el grafo
        a["resolution"] = {"verdict": verdict, **efecto}
        return efecto


class Reloj:
    """Reloj virtual: `dormir` avanza el tiempo sin esperar."""

    def __init__(self) -> None:
        self.t = 1000.0
        self.siestas: list[float] = []

    def ahora(self) -> float:
        return self.t

    def dormir(self, s: float) -> None:
        self.siestas.append(s)
        self.t += s


def _ctx(server: SiemSimulado, *extra: str, escena: str = "ciclo") -> tuple[d.Ctx, Reloj]:
    reloj = Reloj()
    args = d.construir_parser().parse_args([
        "--escena", escena, "--soc-url", "http://soc", "--ingest-url", "http://gw",
        "--ingest-key", "clave", "--user", "analista", "--password", "x", *extra,
    ])
    siem = d.Siem(args.ingest_url, args.soc_url, args.ingest_key,
                  transport=httpx.MockTransport(server), dormir=reloj.dormir, reloj=reloj.ahora)
    return d.Ctx(siem=siem, args=args, informe=d.Informe()), reloj


def _fallados(ctx: d.Ctx) -> list[str]:
    return [f"{c.paso}: {c.descripcion} ({c.observado})" for c in ctx.informe.chequeos if not c.ok]


def test_el_ciclo_completo_cumple_todo_y_solo_habla_con_las_dos_superficies() -> None:
    server = SiemSimulado()
    ctx, reloj = _ctx(server)
    assert d.correr(ctx) == 0, _fallados(ctx)
    # 16 por escena (FP y amenaza: 4 + 4; objetos y colaterales; 2 veredictos;
    # replay: 4) × 5, más 5 de la supresión y 1 del reset final
    assert len(ctx.informe.chequeos) == 86 and ctx.informe.cumplido
    # la regla de supresión actuó de verdad: una alerta cerrada por la regla
    assert ctx.informe.alertas["supresion"]["suppressed"] is True
    # es la misma suprimida que dejó el replay del FP: la deduplicación no crea otra
    replay_fp = ctx.informe.alertas["p4-web-replay-fp"]
    assert ctx.informe.alertas["supresion"]["id"] == replay_fp["id"]
    assert ctx.informe.alertas["supresion"]["occurrences"] > replay_fp["occurrences"]

    permitidas = {
        ("gw", "GET", "/health"), ("gw", "POST", "/events/batch"),
        ("soc", "GET", "/health"), ("soc", "POST", "/auth/login"), ("soc", "GET", "/settings"),
        ("soc", "POST", "/admin/demo/reset"), ("soc", "POST", "/admin/demo/seed"),
        ("soc", "GET", "/alerts"), ("soc", "GET", "/alerts/{id}"),
        ("soc", "POST", "/alerts/{id}/feedback"),
    }
    vistas = {(h, m, re.sub(r"/alerts/\d+", "/alerts/{id}", p)) for h, m, p, _ in server.peticiones}
    assert vistas <= permitidas, vistas - permitidas
    for host, _m, ruta, cab in server.peticiones:
        if host == "gw" and ruta == "/events/batch":
            assert cab.get("x-ingest-key") == "clave"
        if host == "soc" and ruta not in ("/health", "/auth/login"):
            assert cab.get("authorization") == "Bearer jwt-demo"
    # la pausa entre pilares espera a que el último envío salga de la ventana
    assert sum(1 for s in reloj.siestas if s >= 25) >= 3


def test_firma_cada_veredicto_con_el_que_corresponde() -> None:
    server = SiemSimulado()
    ctx, _ = _ctx(server)
    assert d.correr(ctx) == 0, _fallados(ctx)
    esperado = [(c.sujeto, c.veredicto) for p in d.PILARES.values() for c in (p.fp, p.tp)]
    assert server.firmas == esperado  # una por caso, en orden de pilar, ninguna en el replay
    for clave in d.PILARES:
        assert {f"{clave}-fp", f"{clave}-tp", f"{clave}-replay"} <= set(ctx.informe.alertas)


def test_no_valida_niveles_de_severidad_solo_que_la_escalada_actuo() -> None:
    """Una amenaza que vuelve en `low` con motivo de escalada cumple; una que vuelve
    `critical` sin motivo, no."""
    baja = SiemSimulado()
    baja.severidad_escalada = "low"
    ctx, _ = _ctx(baja)
    assert d.correr(ctx) == 0, _fallados(ctx)

    sin_motivo = SiemSimulado()
    sin_motivo.sin_motivo_de_escalada = True
    ctx, _ = _ctx(sin_motivo)
    assert d.correr(ctx) == 1
    fallas = _fallados(ctx)
    assert len(fallas) == 5 and all("escalada aplicada" in f for f in fallas)


def test_un_falso_positivo_que_vuelve_a_la_bandeja_es_una_falla() -> None:
    server = SiemSimulado()
    server.fp_vuelve_abierta = True
    ctx, _ = _ctx(server)
    assert d.correr(ctx) == 1
    fallas = _fallados(ctx)
    replays = [f for f in fallas if "ya no molesta" in f]
    assert len(replays) == 5
    # y la escena de supresión lo dice: la regla no la cerró
    assert [f for f in fallas if f not in replays] == [
        "supresion: la regla determinista la cierra: no entra a la bandeja abierta "
        "(no quedó suprimida)",
        "supresion: la explicación nombra la regla que la cerró (40 caracteres)",
    ]


def test_la_supresion_exige_el_falso_positivo_previo() -> None:
    server = SiemSimulado()
    ctx, _ = _ctx(server, escena="supresion")
    d.preflight(ctx)
    d.fase_supresion(ctx)
    assert _fallados(ctx) == [
        "supresion: SRV-REPORTES-01 ya tiene un veredicto de falso positivo "
        "(corré antes --escena p4-web y resolvé su falso positivo)"
    ]
    assert not [p for _h, m, p, _c in server.peticiones if p == "/events/batch"]


def test_una_alerta_colateral_es_una_falla() -> None:
    """Si un destino alerta solo, la bandeja muestra algo no anunciado."""
    server = SiemSimulado()
    ctx, _ = _ctx(server, escena="p1")
    d.preflight(ctx)
    marca = d.marca_de_agua(ctx.siem)
    server._id += 1
    server.alertas[server._id] = {
        "id": server._id, "target_nodes": [d.DB_SRV], "score": 0.85, "severity": "high",
        "status": "open", "suppressed": False, "occurrences": 1, "target_edges": [],
    }
    d._anotar_colaterales(ctx, "p1", marca, (d.SOPORTE, d.USUARIO_P1_TP))
    assert _fallados(ctx) == [
        f"p1: ninguna alerta colateral (un destino que alerte solo) (INC-{server._id:04d} "
        "SRV-DB-01)"
    ]


def test_si_el_siem_no_alerta_lo_dice_y_no_firma_nada() -> None:
    server = SiemSimulado()
    server.mudos = {d.PILARES["p2"].tp.sujeto}
    ctx, _ = _ctx(server, escena="p2")
    ctx.args.veredictos = "auto"
    d.preflight(ctx)
    d.fase_pilar(ctx, "p2", "auto")
    fallas = _fallados(ctx)
    assert fallas == ["p2-tp: el SIEM alerta solo sobre WS-CORP-017 (sin alerta en 240 s)"]
    feedbacks = [p for _h, m, p, _c in server.peticiones if p.endswith("/feedback")]
    assert len(feedbacks) == 1, "sólo se firma el caso que sí alertó"


def test_modo_manual_espera_al_analista() -> None:
    server = SiemSimulado()
    server.analista_tras = 3
    ctx, _ = _ctx(server, escena="p1")
    d.preflight(ctx)
    d.fase_pilar(ctx, "p1", "manual")
    assert ctx.informe.cumplido, _fallados(ctx)
    assert not [p for _h, _m, p, _c in server.peticiones if p.endswith("/feedback")]
    assert set(server.veredictos.values()) == {"false_positive", "true_positive"}


def test_el_sandbox_apagado_corta_con_el_remedio(capsys) -> None:
    server = SiemSimulado()
    server.sandbox = False
    codigo = d.main(
        ["--escena", "preflight", "--soc-url", "http://soc", "--ingest-url", "http://gw",
         "--ingest-key", "k", "--user", "u", "--password", "p"],
        transport=httpx.MockTransport(server),
    )
    assert codigo == 2
    assert "SOC_DEMO_SANDBOX_ENABLED=true" in capsys.readouterr().out


def test_el_alias_scene_y_la_cli_sin_urls(monkeypatch) -> None:
    for var in ("METRIAGE_SOC_URL", "METRIAGE_INGEST_URL"):
        monkeypatch.delenv(var, raising=False)
    args = d.construir_parser().parse_args(["--scene", "reset"])
    assert args.escena == "reset"
    with pytest.raises(SystemExit) as exc:
        d.main(["--escena", "preflight", "--user", "u", "--password", "p"])
    assert exc.value.code == 2


def test_fecha_los_eventos_con_el_reloj_del_servidor() -> None:
    server = SiemSimulado(desfase=timedelta(minutes=10))
    ctx, _ = _ctx(server)
    d.preflight(ctx)
    d.escena_baseline(ctx)
    ultima = max(datetime.fromisoformat(e["event_time"]) for e in server.eventos)
    assert ultima > datetime.now(UTC) + timedelta(minutes=8)


def test_respeta_el_503_de_la_cola_de_ingesta() -> None:
    server = SiemSimulado()
    server.respuestas_503 = 2
    ctx, reloj = _ctx(server)
    eventos = d.construir_eventos(d.trafico_normal(), datetime.now(UTC), 4.0, 1.0, 27)
    assert ctx.siem.enviar(eventos, lote=200, tasa=0) == len(eventos)
    assert reloj.siestas[:2] == [1.0, 1.0]
    assert len(server.eventos) == len(eventos)


def test_la_deduplicacion_cuenta_como_deteccion() -> None:
    marca = d.Marca(ultimo_id=10, vivas={7: 3})
    assert d.es_deteccion({"id": 11}, marca)
    assert d.es_deteccion({"id": 7, "occurrences": 4}, marca)
    assert not d.es_deteccion({"id": 7, "occurrences": 3}, marca)
    assert not d.es_deteccion({"id": 5, "occurrences": 9}, marca)


def test_la_marca_sigue_a_las_suprimidas_y_no_a_las_cerradas_a_mano(monkeypatch) -> None:
    """Una suprimida absorbe reobservaciones del mismo veredicto; una que cerró un
    analista, no (la inferencia crea otra)."""
    alertas = [
        {"id": 3, "status": "resolved", "suppressed": True, "occurrences": 2},
        {"id": 4, "status": "resolved", "suppressed": False, "occurrences": 1},
        {"id": 5, "status": "open", "suppressed": False, "occurrences": 4},
    ]
    monkeypatch.setattr(d, "alertas_del_escenario", lambda _siem: alertas)
    marca = d.marca_de_agua(None)  # type: ignore[arg-type]
    assert marca.ultimo_id == 5 and marca.vivas == {3: 2, 5: 4}
    assert d.es_deteccion({"id": 3, "occurrences": 3}, marca)


def test_el_informe_json_se_guarda(tmp_path) -> None:
    server = SiemSimulado()
    ruta = tmp_path / "reporte.json"
    args = ["--escena", "seed", "--soc-url", "http://soc", "--ingest-url", "http://gw",
            "--ingest-key", "k", "--user", "u", "--password", "p", "--reporte-json", str(ruta)]
    assert d.main(args, transport=httpx.MockTransport(server)) == 0
    informe = json.loads(ruta.read_text(encoding="utf-8"))
    assert informe["cumplido"] is True and "chequeos" in informe
