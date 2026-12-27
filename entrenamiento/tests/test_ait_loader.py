"""Loader de AIT-LDS v2: mapeo de línea cruda a `Event`, inventario, período y etiquetas.

Protege que el pilar de cada fuente sea explícito, que las identidades salgan de
`servers.yaml` y que la etiqueta nunca entre al `raw_message`. Con los zips en disco compara
además los conteos de russellmitchell con los congelados al final; sin ellos se saltea.
"""

from __future__ import annotations

import io
import json
import zipfile
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from services.common.graph import relationship_type
from services.common.schemas import Event

from entrenamiento.datos.loaders import ait

NS = "ait-prueba"

#: Un `servers.yaml` reducido, con la forma del de russellmitchell.
SERVERS = {
    "intranet_server": {
        "hostname": "intranet-server",
        "groups": ["beatservers", "intranet", "servers"],
        "ipv4_addresses": ["10.143.2.4"],
        "fqdns": ["intranet.smith.russellmitchell.com"],
        "logs": [
            {"path": "apache2/*access*.log*", "type": "apache_access"},
            {"path": "audit/audit.log*", "type": "audit"},
            {"path": "auth.log*", "type": "auth"},
        ],
    },
    "internal_share": {
        "hostname": "internal-share",
        "groups": ["intranet", "servers", "share"],
        "ipv4_addresses": ["10.143.0.103"],
        "logs": [{"path": "audit/audit.log*", "type": "audit"}],
    },
    "internal_employee_2": {
        "hostname": "internal-employee-2",
        "groups": ["employee", "internal_employee", "intranet"],
        "username": "tstevenson",
        "ipv4_addresses": ["10.143.2.25"],
    },
    "vpn": {
        "hostname": "vpn",
        "groups": ["dmz", "dnat", "servers"],
        "ipv4_addresses": ["172.19.131.174"],
        "logs": [
            {"path": "openvpn.log*", "type": "openvpn"},
            {"path": "auth.log*", "type": "auth"},
        ],
    },
    "inet-firewall": {
        "hostname": "inet-firewall",
        "groups": ["dnsservers", "firewall", "servers"],
        "ipv4_addresses": ["172.19.128.1", "192.168.230.4", "10.143.0.1"],
        "logs": [{"path": "dnsmasq.log*", "type": "dnsmasq"}],
    },
    "inet-dns": {
        "hostname": "inet-dns",
        "groups": ["dnsservers", "internet"],
        "ipv4_addresses": ["192.168.231.254"],
        "logs": [{"path": "dnsmasq.log*", "type": "dnsmasq"}],
    },
    "remote_employee_2": {
        "hostname": "remote-employee-2",
        "groups": ["employee", "internet", "remote_employee"],
        "username": "jhall",
        "openvpn_user": "jhall",
        "ipv4_addresses": ["192.168.230.165"],
    },
    "attacker_0": {
        "hostname": "attacker-0",
        "groups": ["attacker", "internet"],
        "ipv4_addresses": ["192.168.230.122"],
    },
}

META = {"name": "processed_prueba_scenario", "start": "2022-01-21T00:00:00", "end": "2022-01-25T00:00:00"}
ATTACKS = (
    "2022-01-24 03:01:00.063877+00:00 vpn_connect\n"
    "2022-01-24 04:37:40.530254+00:00 login_user\n"
    "2022-01-24 13:50:03.250776+00:00 dnsteal_stop\n"
)

INV = ait.Inventario.desde_servers(SERVERS, NS)
PERIODO = ait.periodo_desde(META, ATTACKS)
CTX = ait.Contexto(inventario=INV, periodo=PERIODO, dataset="ait-prueba-x")

# Muestras reales de russellmitchell.
AUTH_SU = "Jan 24 04:37:40 intranet-server su[27950]: Successful su for jhall by www-data"
AUTH_CRON = (
    "Jan 23 20:39:01 intranet-server CRON[25952]: pam_unix(cron:session): session opened "
    "for user root by (uid=0)"
)
AUTH_SSH = (
    "Jan 22 10:12:01 intranet-server sshd[14362]: Accepted publickey for jhall from "
    "172.19.131.174 port 40876 ssh2: RSA SHA256:abc"
)
AUTH_SUDO = (
    "Jan 24 04:38:06 intranet-server sudo:    jhall : TTY=pts/1 ; PWD=/var/www ; USER=root ; "
    "COMMAND=/bin/cat /etc/shadow"
)
AUTH_CERRADA = (
    "Jan 23 20:39:01 intranet-server CRON[25952]: pam_unix(cron:session): session closed for user root"
)
VPN_ATAQUE = "2022-01-24 03:01:00 192.168.230.122:53581 VERIFY OK: depth=0, CN=jhall"
VPN_CA = (
    "2022-01-21 09:28:49 twhite/192.168.230.95:60795 VERIFY OK: depth=1, C=AT, ST=Vienna, "
    "CN=OpenVPN CA"
)
AUDIT_SU = (
    "type=USER_AUTH msg=audit(1642999060.603:2226): pid=27950 uid=33 auid=4294967295 "
    "ses=4294967295 msg='op=PAM:authentication acct=\"jhall\" exe=\"/bin/su\" hostname=? "
    "addr=? terminal=/dev/pts/1 res=success'"
)
AUDIT_SERVICIO = (
    "type=SERVICE_START msg=audit(1642738152.700:471): pid=1 uid=0 auid=4294967295 "
    "ses=4294967295 msg='unit=phpsessionclean comm=\"systemd\" exe=\"/lib/systemd/systemd\" "
    "hostname=? addr=? terminal=? res=success'"
)
AUDIT_CMD = (
    "type=USER_CMD msg=audit(1642999086.239:2230): pid=27966 uid=1002 auid=4294967295 "
    "ses=4294967295 msg='cwd=\"/var/www\" cmd=636174202F6574632F736861646F77 terminal=pts/1 "
    "res=success'"
)
AUDIT_LOGIN = (
    "type=LOGIN msg=audit(1642723741.076:377): pid=10125 uid=0 old-auid=4294967295 auid=0 "
    "tty=(none) old-ses=4294967295 ses=65 res=1"
)
HTTP_BENIGNA = (
    '10.143.2.25 - - [23/Jan/2022:10:37:53 +0000] "GET /wp-content/plugins/wpdiscuz/x.js?ver=7 '
    'HTTP/1.1" 200 71266 "-" "Mozilla/5.0"'
)
HTTP_ATAQUE = (
    '172.19.131.174 - - [24/Jan/2022:03:57:01 +0000] "POST /sdk HTTP/1.1" 404 360 "-" '
    '"Mozilla/5.0 (compatible; Nmap Scripting Engine)"'
)
HTTP_LOOPBACK = '::1 - - [23/Jan/2022:06:25:01 +0000] "OPTIONS * HTTP/1.0" 200 126 "-" "Apache"'
DNS_EXFIL = (
    "Jan 21 00:00:09 dnsmasq[3468]: query[A] 3x6-.596-.IunW.customers_2017.xlsx.email-19."
    "kennedy-mendoza.info from 10.143.0.103"
)
DNS_FORWARDED = (
    "Jan 21 00:00:09 dnsmasq[3468]: forwarded 3x6-.596-.IunW.kennedy-mendoza.info to 192.168.231.254"
)

CABECERA_UDP = (
    "#c_ip:1,c_port:2,c_first_abs:3,c_durat:4,c_bytes_all:5,c_pkts_all:6,s_ip:10,s_port:11,"
    "s_bytes_all:14,s_pkts_all:15,timestamp,role_cli,role_serv,label"
)
COLUMNAS_UDP = {ait.nombre_de_columna(h): i for i, h in enumerate(CABECERA_UDP.split(","))}
FLUJO_EXFIL = (
    "192.168.231.254,50312,1642723209631.0127,0.0,221,1,192.168.230.122,53,240,1,"
    "2022-01-21 00:00:09.631012608,inet-dns,attacker_0,data exfiltration"
)
FLUJO_SCAN = (
    "172.19.131.174,40000,1643000000000.0,0.0,60,1,10.143.7.7,22,0,0,"
    "2022-01-24 03:40:00.000000000,vpn,external,host_discover_local"
)
FLUJO_EXTERNO = (
    "192.168.230.122,50848,1642742726342.5967,0.2,724,9,54.171.230.55,443,5306,7,"
    "2022-01-21 05:25:26.342596608,attacker_0,external,browsing/update"
)


def registro(texto: str, *, host: str = "", fqdn: str = "", etiquetas=None) -> ait.Registro:
    return ait.Registro("x.log", 1, texto, None, None, etiquetas, host, fqdn)


def registro_flujo(fila: str, etiquetas=None) -> ait.Registro:
    return ait.Registro("udp_complete.csv", 2, "", fila.split(","), COLUMNAS_UDP, etiquetas, "", "")


def traducir(fuente: str, reg: ait.Registro, ctx: ait.Contexto = CTX) -> Event | ait.Descarte:
    return ait.BUILDERS[fuente](reg, ctx)


def evento(fuente: str, reg: ait.Registro, ctx: ait.Contexto = CTX) -> Event:
    ev = traducir(fuente, reg, ctx)
    assert isinstance(ev, Event), ev
    return ev


MUESTRAS = [
    ("auth", registro(AUTH_SU, host="intranet_server", etiquetas=("attacker_change_user", "escalate"))),
    ("auth", registro(AUTH_CRON, host="intranet_server")),
    ("vpn", registro(VPN_ATAQUE, host="vpn", etiquetas=("attacker_vpn", "foothold"))),
    ("audit", registro(AUDIT_SU, host="intranet_server")),
    ("audit", registro(AUDIT_SERVICIO, host="internal_share")),
    ("flows", registro_flujo(FLUJO_EXFIL, etiquetas=("data exfiltration",))),
    ("flows", registro_flujo(FLUJO_SCAN)),
    ("http", registro(HTTP_BENIGNA, host="intranet_server", fqdn="intranet.smith.russellmitchell.com")),
    ("http", registro(HTTP_ATAQUE, host="intranet_server", fqdn="intranet.smith.russellmitchell.com")),
    ("dns", registro(DNS_EXFIL, host="inet-firewall", etiquetas=("dnsteal", "attacker"))),
]


# La tabla de fuentes
@pytest.mark.parametrize(
    ("fuente", "pilar", "rel"),
    [
        ("auth", "identity", "AUTENTICO_EN"),
        ("vpn", "identity", "AUTENTICO_EN"),
        ("audit", "host", "EJECUTO"),
        ("flows", "network", "CONECTO"),
        ("http", "appdb", "PIDIO"),
        ("dns", "appdb", "PIDIO"),
    ],
)
def test_cada_fuente_declara_su_pilar_y_la_arista_sale_del_pilar(fuente: str, pilar: str, rel: str) -> None:
    assert ait.SOURCES[fuente].pillar == pilar
    for f, reg in MUESTRAS:
        if f == fuente:
            ev = evento(f, reg)
            assert ev.pillar == pilar
            assert relationship_type(ev) == rel


def test_la_tabla_cubre_las_seis_fuentes() -> None:
    assert list(ait.SOURCES) == ["auth", "vpn", "audit", "flows", "http", "dns"]
    assert set(ait.BUILDERS) == set(ait.SOURCES)


@pytest.mark.parametrize(("fuente", "reg"), MUESTRAS)
def test_los_extremos_respetan_los_tipos_y_van_en_las_columnas_legacy(fuente: str, reg) -> None:
    ev = evento(fuente, reg)
    assert ev.src_entity.type in ait.SOURCES[fuente].src_types
    assert ev.dst_entity.type in ait.SOURCES[fuente].dst_types
    assert ev.src_ip == ev.src_entity.key and ev.dst_ip == ev.dst_entity.key
    assert ev.src_entity.namespace == NS and ev.dst_entity.namespace == NS
    assert ev.dataset == "ait-prueba-x"


@pytest.mark.parametrize(("fuente", "reg"), MUESTRAS)
def test_la_etiqueta_nunca_entra_al_raw_message(fuente: str, reg) -> None:
    secreta = reg._replace(etiquetas=("ETIQUETA_SECRETA",))
    ev = evento(fuente, secreta)
    assert ev.label == 1
    assert "ETIQUETA_SECRETA" not in ev.raw_message
    # en los netflows la etiqueta viene en la fila: tampoco puede filtrarse por ahí
    assert "exfiltration" not in ev.raw_message and "host_discover" not in ev.raw_message


# Línea cruda → Event, por fuente
def test_su_toma_como_sujeto_a_quien_lo_invoca() -> None:
    ev = evento("auth", MUESTRAS[0][1])
    assert ev.src_entity.key == f"usuario:{NS}:www-data@intranet_server"
    assert ev.dst_entity.key == f"host:{NS}:intranet_server"
    assert ev.user == "jhall"
    assert ev.action == "su" and ev.outcome == "success"
    assert ev.label == 1 and ev.attack == "attacker_change_user"
    assert ev.event_time == datetime(2022, 1, 24, 4, 37, 40, tzinfo=UTC)


def test_cron_es_una_cuenta_local_calificada_con_el_host() -> None:
    ev = evento("auth", registro(AUTH_CRON, host="intranet_server"))
    assert ev.src_entity.key == f"usuario:{NS}:root@intranet_server"
    assert ev.label == 0 and ev.attack == ""


def test_sshd_usa_la_cuenta_de_la_organizacion_sin_calificar_y_la_ip_va_en_host() -> None:
    ev = evento("auth", registro(AUTH_SSH, host="intranet_server"))
    assert ev.src_entity.key == f"usuario:{NS}:jhall"
    assert ev.host == "172.19.131.174"
    assert ev.action == "ssh_login" and ev.outcome == "success"


def test_sudo_toma_como_sujeto_a_quien_lo_invoca() -> None:
    ev = evento("auth", registro(AUTH_SUDO, host="intranet_server"))
    assert ev.src_entity.key == f"usuario:{NS}:jhall"
    assert ev.user == "root" and ev.action == "sudo"
    assert "/bin/cat /etc/shadow" in ev.raw_message


def test_una_linea_que_no_autentica_se_descarta_con_motivo() -> None:
    assert traducir("auth", registro(AUTH_CERRADA, host="intranet_server")) == ait.Descarte(
        "no es un acto de autenticación"
    )


def test_vpn_entra_por_el_certificado_de_cliente_verificado() -> None:
    ev = evento("vpn", MUESTRAS[2][1])
    assert ev.src_entity.key == f"usuario:{NS}:jhall"
    assert ev.dst_entity.key == f"host:{NS}:vpn"
    assert ev.host == "192.168.230.122"
    assert ev.label == 1 and ev.attack == "attacker_vpn"


def test_vpn_el_resto_del_protocolo_se_descarta() -> None:
    assert isinstance(traducir("vpn", registro(VPN_CA, host="vpn")), ait.Descarte)


def test_audit_pam_usa_el_ejecutable() -> None:
    ev = evento("audit", registro(AUDIT_SU, host="intranet_server"))
    assert ev.src_entity.key == f"host:{NS}:intranet_server"
    assert ev.dst_entity.key == f"proceso:{NS}:/bin/su"
    assert ev.user == "jhall" and ev.action == "audit_user_auth"
    assert ev.event_time == datetime(2022, 1, 24, 4, 37, 40, 603000, tzinfo=UTC)


def test_audit_service_usa_la_unidad_y_no_systemd() -> None:
    ev = evento("audit", registro(AUDIT_SERVICIO, host="internal_share"))
    assert ev.dst_entity.key == f"proceso:{NS}:unit/phpsessionclean"


def test_audit_user_cmd_decodifica_el_hex() -> None:
    ev = evento("audit", registro(AUDIT_CMD, host="intranet_server"))
    assert ev.dst_entity.id == "cat"
    assert ait.binario_de_cmd('"ls -la"') == "ls"


def test_audit_un_registro_sin_binario_se_descarta() -> None:
    assert traducir("audit", registro(AUDIT_LOGIN, host="intranet_server")) == ait.Descarte(
        "registro sin binario"
    )


def test_flows_usa_el_rol_de_tstat_y_los_bytes_de_los_dos_sentidos() -> None:
    ev = evento("flows", registro_flujo(FLUJO_EXFIL, etiquetas=("data exfiltration",)))
    assert ev.src_entity.key == f"host:{NS}:inet-dns"
    assert ev.dst_entity.key == f"host:{NS}:attacker_0"
    assert (ev.out_bytes, ev.in_bytes) == (221, 240)
    assert ev.proto == "UDP" and ev.dst_port == 53
    assert ev.label == 1 and ev.attack == "data exfiltration"


def test_flows_una_ip_sin_inventario_de_la_red_propia_va_al_centinela() -> None:
    ev = evento("flows", registro_flujo(FLUJO_SCAN))
    assert ev.src_entity.key == f"host:{NS}:vpn"
    assert ev.dst_entity.key == f"ip:{NS}:sin-inventario/10.143.0.0-16"


def test_flows_una_ip_externa_es_un_nodo_ip() -> None:
    ev = evento("flows", registro_flujo(FLUJO_EXTERNO))
    assert ev.dst_entity.key == f"ip:{NS}:54.171.230.55"


def test_http_va_al_path_sin_query_y_el_query_queda_en_el_raw() -> None:
    ev = evento("http", MUESTRAS[7][1])
    assert ev.src_entity.key == f"host:{NS}:internal_employee_2"
    assert ev.dst_entity.key == f"url:{NS}:intranet.smith.russellmitchell.com/wp-content/plugins/wpdiscuz/x.js"
    assert "query=ver=7" in ev.raw_message
    assert ev.in_bytes == 71266 and ev.outcome == "success"
    assert ev.event_time == datetime(2022, 1, 23, 10, 37, 53, tzinfo=UTC)


def test_http_una_respuesta_4xx_va_al_centinela_del_servidor() -> None:
    ev = evento("http", MUESTRAS[8][1])
    assert ev.src_entity.key == f"host:{NS}:vpn"  # el NAT de la VPN
    assert ev.dst_entity.key == f"url:{NS}:intranet.smith.russellmitchell.com/<4xx>"
    assert "path=/sdk" in ev.raw_message  # el path real queda como evidencia
    assert ev.outcome == "failure"


def test_http_el_loopback_es_el_propio_host() -> None:
    ev = evento(
        "http", registro(HTTP_LOOPBACK, host="intranet_server", fqdn="intranet.smith.russellmitchell.com")
    )
    assert ev.src_entity.key == f"host:{NS}:intranet_server"


def test_dns_va_al_dominio_registrado_y_el_nombre_completo_al_raw() -> None:
    ev = evento("dns", MUESTRAS[9][1])
    assert ev.src_entity.key == f"host:{NS}:internal_share"
    assert ev.dst_entity.key == f"url:{NS}:dns/kennedy-mendoza.info"
    assert "customers_2017.xlsx" in ev.raw_message
    assert ev.label == 1 and ev.attack == "dnsteal"
    assert ev.event_time == datetime(2022, 1, 21, 0, 0, 9, tzinfo=UTC)


def test_dns_solo_entran_las_consultas() -> None:
    assert traducir("dns", registro(DNS_FORWARDED, host="inet-firewall")) == ait.Descarte(
        "no es una consulta (forwarded)"
    )


@pytest.mark.parametrize(
    ("nombre", "registrado"),
    [
        ("a.b.kennedy-mendoza.info.", "kennedy-mendoza.info"),
        ("4.3.2.1.in-addr.arpa", "in-addr.arpa"),
        ("localhost", "localhost"),
        ("WWW.Example.COM", "example.com"),
        # limitación declarada: sin lista de sufijos públicos, co.uk es el «dominio»
        ("www.bbc.co.uk", "co.uk"),
    ],
)
def test_el_dominio_registrado_son_las_dos_ultimas_etiquetas(nombre: str, registrado: str) -> None:
    assert ait.dominio_registrado(nombre) == registrado


def test_la_familia_saca_las_etiquetas_de_fase() -> None:
    assert ait.familia(("attacker_http", "foothold", "dirb")) == "dirb"
    assert ait.familia(("attacker_http", "foothold")) == "attacker_http+foothold"
    assert ait.familia(("dnsteal", "attacker", "dnsteal-received")) == "dnsteal+dnsteal-received"
    assert ait.familia(None) == ""


def test_el_rebase_es_un_desplazamiento_constante() -> None:
    d = timedelta(days=1720)
    ctx = ait.Contexto(inventario=INV, periodo=PERIODO, desplazamiento=d)
    for fuente, reg in MUESTRAS:
        assert evento(fuente, reg, ctx).event_time == evento(fuente, reg).event_time + d


# Inventario y período
def test_todas_las_ips_del_host_resuelven_a_su_clave() -> None:
    for ip in ("172.19.128.1", "192.168.230.4", "10.143.0.1"):
        assert INV.extremo_ip(ip).key == f"host:{NS}:inet-firewall"


def test_el_loopback_solo_es_el_host_dentro_de_su_propio_log() -> None:
    assert INV.extremo_ip("127.0.0.1", host_del_log="inet-firewall").key == f"host:{NS}:inet-firewall"
    assert INV.extremo_ip("127.0.0.1").key == f"ip:{NS}:127.0.0.1"


def test_las_redes_propias_son_las_16_de_intranet_y_dmz() -> None:
    assert [str(r) for r in INV.redes_propias] == ["10.143.0.0/16", "172.19.0.0/16"]
    # la "internet" simulada no es de la organización: una IP suya es un nodo propio
    assert INV.extremo_ip("192.168.230.200").key == f"ip:{NS}:192.168.230.200"


def test_una_ip_en_dos_hosts_se_rechaza() -> None:
    doble = {"a": {"ipv4_addresses": ["10.0.0.1"]}, "b": {"ipv4_addresses": ["10.0.0.1"]}}
    with pytest.raises(ValueError, match="dos hosts"):
        ait.Inventario.desde_servers(doble, NS)


def test_atacantes_y_organizacion_salen_de_los_grupos() -> None:
    assert INV.atacantes == {"attacker_0"}
    assert "vpn" in INV.de_la_organizacion and "inet-dns" not in INV.de_la_organizacion


def test_el_baseline_termina_a_las_00_del_dia_anterior_al_primer_paso() -> None:
    assert PERIODO.tramo("baseline") == (
        datetime(2022, 1, 21, tzinfo=UTC), datetime(2022, 1, 23, tzinfo=UTC)
    )
    assert PERIODO.tramo("carga") == (datetime(2022, 1, 23, tzinfo=UTC), datetime(2022, 1, 25, tzinfo=UTC))
    assert PERIODO.cumple


def test_el_primer_paso_es_el_mas_temprano_aunque_no_encabece_attacks_log() -> None:
    # santos: dnsteal_stop va primero en el archivo y es del mismo día del ataque
    log = "2022-01-17 11:15:00+00:00 vpn_connect\n2022-01-17 09:48:02+00:00 dnsteal_stop\n"
    meta = {"start": "2022-01-14T00:00:00", "end": "2022-01-18T00:00:00"}
    assert ait.periodo_desde(meta, log).corte == datetime(2022, 1, 16, tzinfo=UTC)


def test_un_baseline_de_menos_de_un_dia_no_cumple() -> None:
    log = "2022-01-21 15:00:00+00:00 vpn_connect\n"
    p = ait.periodo_desde(META, log)
    assert p.corte == p.inicio and not p.cumple


def test_syslog_toma_el_anio_del_periodo_aunque_cruce_el_anio_nuevo() -> None:
    meta = {"start": "2021-12-30T00:00:00", "end": "2022-01-03T00:00:00"}
    p = ait.periodo_desde(meta, "2022-01-02 10:00:00+00:00 x\n")
    assert ait._ts_syslog("Dec", "31", "10:00:00", p) == datetime(2021, 12, 31, 10, tzinfo=UTC)
    assert ait._ts_syslog("Jan", "2", "10:00:00", p) == datetime(2022, 1, 2, 10, tzinfo=UTC)


def test_label_info_separa_benignas_y_maliciosas() -> None:
    texto = (
        "Benign labels in TCP:\nbrowsing/update\nSSH\n\nMalicious labels in TCP:\nservice_scan\n"
        "dirb_scan\n\nBenign labels in UDP:\nOpenVPN\n\nMalicious labels in UDP:\ndata exfiltration\n"
    )
    v = ait.leer_label_info(texto)
    assert v.maliciosas == {"service_scan", "dirb_scan", "data exfiltration"}
    assert v.benignas == {"browsing/update", "SSH", "OpenVPN"}


def test_la_cabecera_de_tstat_se_normaliza() -> None:
    assert ait.nombre_de_columna("#15#c_ip:1") == "c_ip"
    assert ait.nombre_de_columna("#c_ip:1") == "c_ip"
    assert ait.nombre_de_columna("timestamp") == "timestamp"


# El testbed: archivos, cobertura, etiquetas y seed (zip sintético)
AUTH_LOG = "\n".join(
    [
        "Jan 21 06:39:01 intranet-server CRON[1]: pam_unix(cron:session): session opened for user root by (uid=0)",
        "Jan 22 04:37:40 intranet-server su[2]: Successful su for jhall by www-data",
        "Jan 24 04:37:40 intranet-server su[3]: Successful su for jhall by www-data",
        "Jan 24 04:39:01 intranet-server CRON[4]: pam_unix(cron:session): session opened for user root by (uid=0)",
    ]
) + "\n"


def _zip_de_prueba(tmp_path: Path, *, etiquetas: list[int], label_flujo: str = "OpenVPN") -> ait.Testbed:
    principal = tmp_path / "prueba.zip"
    with zipfile.ZipFile(principal, "w") as z:
        z.writestr("dataset.yaml", yaml.safe_dump(META))
        z.writestr("processing/config/servers.yaml", yaml.safe_dump(SERVERS))
        z.writestr("rules/0_auth.yaml", yaml.safe_dump([{"index": ["auth-intranet_server"]}]))
        z.writestr("gather/attacker_0/logs/attacks.log", ATTACKS)
        z.writestr("gather/intranet_server/logs/auth.log", AUTH_LOG)
        z.writestr("gather/vpn/logs/auth.log", AUTH_LOG)  # sin regla: no se carga
        z.writestr(
            "labels/intranet_server/logs/auth.log",
            "".join(json.dumps({"line": n, "labels": ["attacker_change_user"]}) + "\n" for n in etiquetas),
        )
    flujos = tmp_path / "prueba_netflows.zip"
    with zipfile.ZipFile(flujos, "w") as z:
        z.writestr("tcp_complete.csv", CABECERA_UDP + "\n")
        z.writestr("tcp_nocomplete.csv", CABECERA_UDP + "\n")
        z.writestr("udp_complete.csv", CABECERA_UDP + "\n" + FLUJO_EXTERNO.replace("browsing/update", label_flujo) + "\n")
    info = tmp_path / "label_info.txt"
    info.write_text(
        "Benign labels in TCP:\nbrowsing/update\n\nMalicious labels in TCP:\nservice_scan\n\n"
        "Benign labels in UDP:\nOpenVPN\n\nMalicious labels in UDP:\ndata exfiltration\n",
        encoding="utf-8",
    )
    return ait.Testbed("prueba", principal, flujos, info)


def test_solo_se_leen_los_archivos_que_alguna_regla_cubre(tmp_path: Path) -> None:
    tb = _zip_de_prueba(tmp_path, etiquetas=[2, 3])
    assert [a.ruta for a in tb.archivos("auth")] == ["gather/intranet_server/logs/auth.log"]
    assert tb.excluidas("auth") == [("vpn", "auth")]
    assert tb.archivos("vpn") == []  # openvpn sin regla en este zip
    assert tb.excluidas("vpn") == [("vpn", "openvpn")]


def test_las_etiquetas_cuentan_desde_la_linea_1(tmp_path: Path) -> None:
    tb = _zip_de_prueba(tmp_path, etiquetas=[2, 3])
    stats = ait.Stats()
    ctx = ait.contexto(tb, "auth")
    eventos = list(ait.iter_eventos(tb, "auth", ctx, desde=tb.periodo.inicio, hasta=tb.periodo.fin, stats=stats))
    assert [e.label for e in eventos] == [0, 1, 1, 0]
    assert stats.etiquetadas == 2 and stats.etiquetas_fuera_de_rango == 0


def test_una_etiqueta_fuera_del_archivo_se_cuenta(tmp_path: Path) -> None:
    tb = _zip_de_prueba(tmp_path, etiquetas=[2, 99])
    stats = ait.Stats()
    ctx = ait.contexto(tb, "auth")
    list(ait.iter_eventos(tb, "auth", ctx, desde=tb.periodo.inicio, hasta=tb.periodo.fin, stats=stats))
    assert stats.etiquetas_fuera_de_rango == 1


def test_el_seed_usa_solo_el_baseline_y_sin_etiqueta(tmp_path: Path) -> None:
    tb = _zip_de_prueba(tmp_path, etiquetas=[2, 3])
    pares = ait.pares_del_baseline(tb, "auth", ait.Stats())
    # el su del 22 está en el baseline pero etiquetado: no entra; el del 24 es de la carga
    assert pares == {("usuario:ait-prueba:root@intranet_server", "host:ait-prueba:intranet_server")}


def test_la_carga_es_el_tramo_complementario_del_baseline(tmp_path: Path) -> None:
    tb = _zip_de_prueba(tmp_path, etiquetas=[2, 3])
    stats = ait.Stats()
    desde, hasta = tb.periodo.tramo("carga")
    eventos = list(ait.iter_eventos(tb, "auth", ait.contexto(tb, "auth"), desde=desde, hasta=hasta, stats=stats))
    assert len(eventos) == 2 and stats.fuera_del_tramo == 2 and stats.positivos_fuera_del_tramo == 1
    assert all(e.dataset == "ait-prueba-auth" for e in eventos)


def test_la_carga_se_niega_con_una_etiqueta_de_netflow_no_declarada(tmp_path: Path) -> None:
    tb = _zip_de_prueba(tmp_path, etiquetas=[2], label_flujo="rara")
    assert tb.etiquetas_no_declaradas() == Counter({"rara": 1})
    with pytest.raises(ValueError, match="no declara"):
        ait.run_load(tb, ["flows"], rebase_end=datetime(2026, 10, 8, tzinfo=UTC), batch=10, dry_run=True)


def test_un_zip_de_otro_testbed_se_rechaza(tmp_path: Path) -> None:
    tb = _zip_de_prueba(tmp_path, etiquetas=[2])
    with pytest.raises(ValueError, match="no el testbed"):
        ait.Testbed("santos", tb.zip_path, tb.netflows_path, tb.label_info_path)


def test_fox_no_se_abre_sin_pedirlo(tmp_path: Path) -> None:
    # Ni siquiera llega a abrir el archivo: el guardia va antes.
    with pytest.raises(PermissionError, match="test-3"):
        ait.Testbed("fox", tmp_path / "no-existe.zip")


def test_el_dry_run_del_seed_no_toca_neo4j(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    tb = _zip_de_prueba(tmp_path, etiquetas=[2, 3])
    assert ait.run_seed(tb, ["auth"], batch=10, dry_run=True, reset=False) == {"auth": 1}
    assert "--dry-run" in capsys.readouterr().out


def test_un_flujo_en_memoria_se_lee_con_la_cabecera_de_tstat() -> None:
    lector = io.StringIO(CABECERA_UDP + "\n" + FLUJO_EXFIL + "\n")
    cabecera = lector.readline().strip().split(",")
    assert {ait.nombre_de_columna(h) for h in cabecera} >= {"c_ip", "s_ip", "timestamp", "label"}


# Conteos congelados sobre russellmitchell (requieren los zips)
RAW = Path(__file__).resolve().parents[1] / "datos" / "raw" / "ait-lds-v2"
_HAY_ZIPS = all(
    (RAW / n).exists() for n in ("russellmitchell.zip", "russellmitchell_netflows.zip", "label_info.txt")
)
integracion = pytest.mark.skipif(not _HAY_ZIPS, reason="sin los zips de AIT-LDS v2 en datos/raw")


@pytest.fixture(scope="module")
def mapeo() -> ait.Mapeo:
    tb = ait.Testbed(
        "russellmitchell",
        RAW / "russellmitchell.zip",
        RAW / "russellmitchell_netflows.zip",
        RAW / "label_info.txt",
    )
    return ait.mapear(tb)


@integracion
def test_rm_periodo(mapeo: ait.Mapeo) -> None:
    assert mapeo.periodo.tramo("baseline") == (
        datetime(2022, 1, 21, tzinfo=UTC), datetime(2022, 1, 23, tzinfo=UTC)
    )
    assert mapeo.periodo.fin == datetime(2022, 1, 25, tzinfo=UTC)


@integracion
def test_rm_etiquetas_por_archivo(mapeo: ait.Mapeo) -> None:
    a = "gather/intranet_server/logs/"
    assert mapeo.etiquetas_por_archivo == {
        "gather/inet-firewall/logs/dnsmasq.log": 54035,
        "gather/internal_share/logs/audit/audit.log": 2,
        a + "apache2/intranet.smith.russellmitchell.com-access.log.2": 7695,
        a + "apache2/intranet.smith.russellmitchell.com-error.log.2": 36,  # no se carga
        a + "audit/audit.log": 9,
        a + "auth.log": 8,
        "gather/monitoring/logs/logstash/intranet-server/2022-01-24-system.cpu.log": 49,  # no se carga
        "gather/vpn/logs/openvpn.log": 28,
    }


@integracion
def test_rm_ninguna_etiqueta_fuera_de_rango_ni_sin_declarar(mapeo: ait.Mapeo) -> None:
    for st in mapeo.stats.values():
        assert st.etiquetas_fuera_de_rango == 0
        assert not st.etiquetas_desconocidas


@integracion
def test_rm_conteos_traducidos_y_no_traducidos(mapeo: ait.Mapeo) -> None:
    resumen = {
        f: (st.leidas, st.emitidos, st.etiquetadas, st.positivos, dict(st.etiquetadas_sin_traducir))
        for f, st in mapeo.stats.items()
    }
    no_autentica = "no es un acto de autenticación"
    assert resumen == {
        "auth": (628, 304, 8, 3, {no_autentica: 5}),
        "vpn": (5537, 235, 28, 1, {no_autentica: 27}),
        "audit": (3048, 2622, 11, 11, {}),
        "flows": (377704, 377704, 171028, 171028, {}),
        "http": (11184, 11184, 7695, 7695, {}),
        "dns": (
            275900, 81277, 54035, 17978,
            {
                "no es una consulta (forwarded)": 17994,
                "no es una consulta (reply)": 17943,
                "no es una consulta (cached)": 4,
                "no es una consulta (otra línea de dnsmasq)": 116,
            },
        ),
    }


@integracion
def test_rm_huecos(mapeo: ait.Mapeo) -> None:
    # vpn: el VERIFY OK de la renegociación de 03:59:38 desde la IP del atacante.
    # http: el pedido a la webshell de 04:37:25 que abre la reverse shell.
    # flows: el túnel (2, etiquetado OpenVPN) y la reverse shell (2 completos + 4 en
    # tcp_nocomplete)
    assert {f: len(h) for f, h in mapeo.huecos.items()} == {"vpn": 1, "http": 1, "flows": 8}
    assert mapeo.huecos["vpn"][0].ts == datetime(2022, 1, 24, 3, 59, 38, tzinfo=UTC)
    assert mapeo.huecos["http"][0].ts == datetime(2022, 1, 24, 4, 37, 25, tzinfo=UTC)


@integracion
def test_rm_nodos_por_ventana(mapeo: ait.Mapeo) -> None:
    # sin el centinela, una ventana llegaba a 9.033 nodos
    assert mapeo.nodos_por_ventana["flows (período entero)"][0] == 164
    assert mapeo.nodos_por_ventana["grupo"][0] == 208


@integracion
def test_rm_tabla_paso_a_fuentes(mapeo: ait.Mapeo) -> None:
    por_paso = {nombre: dict(c) for _t, nombre, c in mapeo.pasos}
    assert por_paso["vpn_connect"] == {"vpn": 1}
    assert por_paso["host_discover_local"] == {"flows": 131068, "dns": 18}
    assert por_paso["dirb_scan"] == {"flows": 90, "http": 4462, "dns": 2}
    assert por_paso["wpscan"] == {"flows": 76, "http": 3186, "dns": 2}
    assert por_paso["upload_rce_shell"] == {"flows": 2, "http": 3}
    assert por_paso["crack_wphash"] == {"flows": 11, "http": 4, "dns": 4}
    assert por_paso["login_user"] == {"auth": 1, "audit": 4}
    assert por_paso["read_shadow"] == {"auth": 1, "audit": 5}
    # P2 no ve ningún comando de la webshell: cada uno de los 28 pasos entre la subida y el
    # cracking son 2 flujos y 1 pedido http
    nombres = [nombre for _t, nombre, _c in mapeo.pasos]
    webshell = nombres[nombres.index("upload_rce_shell") + 1 : nombres.index("recon_host_finish")]
    assert len(webshell) == 28
    assert all(por_paso[n] == {"flows": 2, "http": 1} for n in webshell)
    assert dict(mapeo.fondo) == {"audit": 2, "flows": 15778, "dns": 17693}
    assert not mapeo.antes_del_primer_paso


@integracion
def test_rm_nodos_ventana_positivos_del_tramo_de_carga(mapeo: ait.Mapeo) -> None:
    assert {k: v for k, v in mapeo.positivos.items() if k.startswith("pilar:")} == {
        "pilar:identity": 5,
        "pilar:host": 2,
        "pilar:network": 720,
        "pilar:appdb": 460,
    }
    assert mapeo.positivos["http"] == 1 and mapeo.positivos["dns"] == 460


@integracion
def test_rm_familias_de_p4_con_el_centinela(mapeo: ait.Mapeo) -> None:
    fam = {k: (c["lineas"], c["estructural"], c["volumetrica"], c["solo_payload"]) for k, c in mapeo.familias_p4.items()}
    assert fam == {
        ("http", "dirb"): (4462, 7, 4455, 0),
        ("http", "wpscan"): (3186, 13, 3173, 0),
        ("http", "webshell_cmd"): (32, 32, 0, 0),
        ("http", "service_scan"): (12, 0, 12, 0),
        ("http", "webshell_upload"): (3, 0, 2, 1),
        ("dns", "dnsteal+dnsteal-received"): (7759, 7759, 0, 0),
        ("dns", "dnsteal+dnsteal-dropped"): (24, 24, 0, 0),
        ("dns", "dns_scan"): (135, 1, 134, 0),
        ("dns", "service_scan"): (116, 20, 92, 4),
        ("dns", "network_scan"): (24, 24, 0, 0),
        ("dns", "webshell_cmd"): (4, 4, 0, 0),
        ("dns", "traceroute"): (2, 2, 0, 0),
        ("dns", "dirb"): (2, 0, 0, 2),
        ("dns", "wpscan"): (2, 2, 0, 0),
    }


@integracion
def test_rm_dominios_registrados(mapeo: ait.Mapeo) -> None:
    assert mapeo.dominios == 878
    assert mapeo.dominios_dudosos == [
        "co.in", "co.jp", "co.kr", "co.uk", "com.br", "com.pl", "gov.uk", "ne.jp", "net.id",
    ]
