"""Colector SNMPv3: traduce las notificaciones y el estado de los equipos de red a `Event` (ADR-30).

Recibe TRAP e INFORM y consulta a los equipos por polling. Sólo SNMPv3 authPriv. Entrega al gateway por `POST /events/batch` con su propia clave de
agente, como uno más: el gateway y los workers no lo distinguen. Decisiones de diseño, puesta
en marcha y límites, en `docs/colector-snmp.md`.

Módulos: `catalogo` (qué significa cada OID), `inventario` (qué equipos se aceptan), `traductor`
(OID → `Event`), `configuracion`, `receptor` y `poller` (pysnmp), `emisor` (buffer y HTTP) y
`colector` (entrypoint).
"""
