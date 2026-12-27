"""Carga de los datasets públicos del corpus de entrenamiento.

Carga masiva de NF-* (`nf_bulk_load`), replay de NF-* contra el gateway (`nf_replay`),
siembra del backbone desde NF-* (`seed_backbone`) y loaders por dataset en `loaders/`
(`lanl`: P1+P2+P3; `csic`: P4; `ait`: los cuatro). Los crudos van en `raw/`, fuera de git.
"""
