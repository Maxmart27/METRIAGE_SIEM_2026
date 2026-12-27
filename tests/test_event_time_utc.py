"""`write_events` manda a ClickHouse instantes UTC con zona.

clickhouse-connect interpreta un `datetime` naive en la zona local del proceso: el mismo
evento entraría corrido según desde dónde se cargue. El instante que viaja tiene que ser el
mismo en cualquier zona.

Puros: un doble de cliente captura las filas del `insert`.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

from services.common.schemas import Event
from services.workers.sinks import _EVENTS_COLUMNS, utc_aware, write_events

_INSTANTE = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)


class _Cliente:
    def __init__(self) -> None:
        self.filas: list[list] = []

    def insert(self, table, rows, column_names=None):
        assert table == "siem.events"
        assert column_names == _EVENTS_COLUMNS
        self.filas.extend(rows)


def _event_time_escrito(ev: Event) -> datetime:
    cliente = _Cliente()
    assert write_events(cliente, [ev], ["h" * 40]) == 1
    return cliente.filas[0][_EVENTS_COLUMNS.index("event_time")]


def test_utc_aware_conserva_un_instante_utc() -> None:
    assert utc_aware(_INSTANTE) == _INSTANTE
    assert utc_aware(_INSTANTE).utcoffset() == timedelta(0)


def test_utc_aware_convierte_un_offset_en_vez_de_descartarlo() -> None:
    """09:00 en UTC−3 son 12:00 UTC."""
    local = datetime(2026, 10, 3, 9, 0, 0, tzinfo=timezone(timedelta(hours=-3)))
    convertido = utc_aware(local)
    assert convertido == _INSTANTE
    assert convertido.utcoffset() == timedelta(0)
    assert convertido.hour == 12


def test_utc_aware_toma_un_naive_como_utc_no_como_hora_local() -> None:
    naive = datetime(2026, 10, 3, 12, 0, 0)
    assert utc_aware(naive) == _INSTANTE


def test_write_events_nunca_manda_un_datetime_naive() -> None:
    """Con zona, `timestamp()` da lo mismo en cualquier proceso: una carga desde el host y
    una desde el contenedor (UTC) coinciden."""
    for event_time in (
        _INSTANTE,
        datetime(2026, 10, 3, 9, 0, 0, tzinfo=timezone(timedelta(hours=-3))),
        datetime(2026, 10, 3, 14, 0, 0, tzinfo=timezone(timedelta(hours=2))),
    ):
        escrito = _event_time_escrito(
            Event(src_ip="10.0.0.1", dst_ip="10.0.0.2", event_time=event_time)
        )
        assert escrito.tzinfo is not None, "naive → clickhouse-connect usa la zona local"
        assert escrito.timestamp() == _INSTANTE.timestamp()


def test_write_events_con_el_default_del_evento() -> None:
    """El default (`datetime.now(UTC)`) sale con zona y sin moverse."""
    ev = Event(src_ip="10.0.0.1", dst_ip="10.0.0.2")
    escrito = _event_time_escrito(ev)
    assert escrito.tzinfo is not None
    assert escrito == ev.event_time
