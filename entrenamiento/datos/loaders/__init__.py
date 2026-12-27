"""Loaders de datasets públicos → `Event` (ADR-10 / ADR-11).

Un módulo por dataset, con su **traductor de etiquetas**: cada uno etiqueta algo distinto
(un evento de autenticación en LANL, una petición en CSIC, una línea de log o un netflow en
AIT) y un traductor mal hecho no falla, entrena mal en silencio.

Módulos: `lanl` (P1+P2+P3), `csic` (P4) y `ait` (los cuatro pilares). Modos comunes: `seed`
(backbone del baseline), `load` (eventos por el pipeline de los workers), `report` (ventanas
con novedad estructural) y `reset` (saca el dataset del grafo). `ait` agrega `mapping`.
"""
