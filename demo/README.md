# `demo/` — demo de defensa

El guion en vivo y su escenario. **El sistema no lo necesita para funcionar**: en producción la
telemetría la mandan los agentes de endpoint; ningún servicio importa esta carpeta y ningún
Dockerfile la copia.

Hay **un solo escenario**: el de la demo remota, que es la fuente única de los
activos con su ficha, los diez casos (FP y amenaza por clase de arista, `[:PIDIO]` y
`[:CONSULTO]` por separado), la escena de la regla de supresión y el motor de escenas y
criterios. La local lo importa y sólo cambia el camino de la siembra y el reset.

| qué | dónde |
|---|---|
| Escenario, motor de escenas y demo contra un despliegue (sólo HTTP, copiable sin el repo) | `remota/demo_remota.py` |
| Guion local: mismas escenas, siembra y reset abriendo las bases desde el host | `demo_defensa.py` |
| Siembra, reset y eventos de la demo local | `demo_scenario.py` |
| Runbook de la demo y guion de la defensa | [`demo.md`](demo.md), [`demo-defensa.md`](demo-defensa.md) |
| Tests | `tests/` |

```bash
pip install -r demo/requirements.txt
python -m demo.demo_defensa --escena ciclo     # 86/86 y exit 0 (~37 min)
python demo/remota/demo_remota.py --escena ciclo   # lo mismo, contra un despliegue
```

**Depende de** `services/` (el sistema corriendo con `docker compose up -d`) y de
`herramientas_dev/` (redirige las bases a `localhost` desde el host).

**Entrega sin la demo:** se borra esta carpeta entera. Antes, conviene revisar la credencial
`admin/admin` que siembra la migración `0006` y el largo mínimo de contraseña
(`services/soc_api/security.py`): están pensados para la demo académica.
