"""El camino que recorre el navegador: nginx → SOC API → ficha del nodo.

nginx tiene que resolver `soc-api` en cada request, y la API tiene que rutear ids de nodo
con `/` (`url:demo:/admin/config`, ADR-10).
"""

from __future__ import annotations

import re
from pathlib import Path

from starlette.routing import Match

RAIZ = Path(__file__).resolve().parents[1]
NGINX_CONF = RAIZ / "frontend" / "nginx.conf"


def test_nginx_resuelve_soc_api_en_cada_request() -> None:
    """Con un hostname literal en `proxy_pass`, nginx cachea la IP al arrancar y toda la SPA
    da 502 cuando soc-api se reinicia con otra. Una variable más `resolver` (el DNS embebido
    de Docker) fuerza la resolución por request."""
    conf = NGINX_CONF.read_text(encoding="utf-8")

    proxy_pass = re.findall(r"^\s*proxy_pass\s+([^;]+);", conf, re.MULTILINE)
    assert proxy_pass, "no hay ningún proxy_pass en nginx.conf"
    for destino in proxy_pass:
        assert "$" in destino, (
            f"`proxy_pass {destino.strip()};` usa un hostname literal: nginx "
            "cachea la IP al arrancar y el frontend da 502 en cuanto soc-api "
            "se reinicia. Usar una variable (`set $soc_api soc-api;`)."
        )

    assert re.search(r"^\s*resolver\s+127\.0\.0\.11", conf, re.MULTILINE), (
        "falta `resolver 127.0.0.11` (DNS embebido de Docker): sin él, nginx "
        "no sabe resolver la variable del upstream y devuelve 502."
    )


def test_nginx_no_reenvia_x_user_del_navegador() -> None:
    """El fallback de identidad sin verificar no puede entrar por el proxy."""
    conf = NGINX_CONF.read_text(encoding="utf-8")
    assert re.search(r'proxy_set_header\s+X-User\s+""\s*;', conf), (
        "nginx tiene que borrar X-User: es el fallback de identidad sin "
        "verificar del backend y un navegador no debe poder mandarlo."
    )


def _match(metodo: str, path: str):
    """Qué endpoint de la SOC API atiende `path`, resolviendo como Starlette."""
    from services.soc_api.routers.graph import router

    for ruta in router.routes:
        modo, alcance = ruta.matches({"type": "http", "method": metodo, "path": path})
        if modo is Match.FULL:
            return ruta.endpoint.__name__, alcance["path_params"]
    return None, {}


def test_la_ficha_de_un_nodo_con_barra_llega_a_su_endpoint() -> None:
    """El servidor ASGI decodifica `%2F` antes de rutear: con un `{node_id}` de un solo
    segmento la ruta no matchearía y respondería 404."""
    endpoint, params = _match("GET", "/graph/node/url:demo:/admin/config/context")
    assert endpoint == "node_context", (
        f"la ficha de un nodo con `/` en el id cayó en {endpoint!r}"
    )
    assert params["node_id"] == "url:demo:/admin/config"

    endpoint, params = _match("GET", "/graph/node/url:demo:/admin/config")
    assert endpoint == "subgraph_for_node"
    assert params["node_id"] == "url:demo:/admin/config"

    endpoint, params = _match("PUT", "/graph/node/url:demo:/admin/config")
    assert endpoint == "update_node"
    assert params["node_id"] == "url:demo:/admin/config"


def test_la_ruta_de_contexto_gana_a_la_generica() -> None:
    """`{node_id:path}` matchea `.*`: declarada antes que `/context` se tragaría el sufijo y
    devolvería el K-hop de un nodo inexistente, sin error."""
    from services.soc_api.routers.graph import router

    paths = [r.path for r in router.routes if "GET" in (r.methods or set())]
    # por forma y no por literal exacto: fija el orden, no el convertidor
    ctx = next(i for i, p in enumerate(paths) if p.endswith("}/context"))
    generica = next(
        i
        for i, p in enumerate(paths)
        if p.startswith("/graph/node/{") and p.endswith("}")
    )
    assert ctx < generica, (
        "`/node/{node_id:path}` está declarada antes que su `/context`: se "
        "come el sufijo y la ficha del nodo deja de funcionar."
    )

    # y el caso normal, una IP
    endpoint, params = _match("GET", "/graph/node/10.20.1.14/context")
    assert endpoint == "node_context"
    assert params["node_id"] == "10.20.1.14"
