"""STGCN en PyTorch puro: adyacencia fija por ventana y actividad como señal temporal.

Implementa la Opción A del ADR-3. Contrato de tensores (los arma
`services/inference/loader.py`):
    X      : (T, N, F)   T buckets, N nodos activos de la ventana, F features
    A_hat  : (N, N) la adyacencia unión, o (R, N, N) una capa por clase de relación

Salida: un logit por nodo; `anomaly_score` lo lleva a [0, 1].

Referencia del bloque ST-Conv: Yu, Yin & Zhu (IJCAI 2018). Acá la activación es ReLU, no la
compuerta GLU del artículo.
"""

from __future__ import annotations

import torch
import torch.nn as nn

# Esquema de normalización de entrada de los modelos nuevos. Viaja en el checkpoint y
# `prepare_input` despacha por versión.
INPUT_NORM = "window_zscore_v2"

# Entrada sin normalizar, declarado. `registry.load_checkpoint` se lo asigna a los
# checkpoints que no traen la clave.
INPUT_NORM_NONE = "none"

# Esquemas que `prepare_input` sabe servir; cualquier otro levanta.
INPUT_NORMS = (INPUT_NORM_NONE, "window_zscore_v1", "window_zscore_v2")

# Distingue «el modelo no declara `input_norm`» de «declara None».
_SIN_DECLARAR = object()

# Agregación espacial del `GraphConv` (ADR-13). Viaja en el checkpoint.
# - `gcn`: `x' = W₁·(Â·x) + W₂·x`, sobre la adyacencia normalizada. Es la del modelo servido.
# - `gin`: `x' = MLP((1+ε)·x + Σ_r softplus(w_r)·A_r·x)`, sobre la adyacencia cruda. La suma
#   distingue multiconjuntos de vecinos (Xu et al., ICLR 2019). Evaluada y no adoptada.
CONV_GCN = "gcn"
CONV_GIN = "gin"
CONVS = (CONV_GCN, CONV_GIN)

# Prior opcional: con `prior="heuristico"` el logit es `prior(x) + f_θ(x, A)`, la cuenta del
# baseline más una corrección aprendida. Sus pesos son fijos, no parámetros. Va dentro del
# forward para que entrenamiento, servicio e Integrated Gradients vean lo mismo. El modelo
# entregado no lo usa.
PRIOR_HEURISTICO = "heuristico"
PRIORS: tuple[str | None, ...] = (None, PRIOR_HEURISTICO)
#: Columnas que lee el prior; tienen que estar en el esquema del modelo.
PRIOR_COLUMNAS: tuple[str, ...] = ("novel_edges", "validated_frac", "out_flows", "in_flows")


def prior_logit(x: torch.Tensor, columnas: dict[str, int]) -> torch.Tensor:
    """Logit del prior heurístico por nodo, `(N,)`, sobre `x` `(T, N, F)`.

    Usa los pesos de `scoring.heuristic_scores` sobre la entrada ya normalizada, así que la
    actividad es el promedio de los z-scores de los dos flujos.
    """
    nov = x[:, :, columnas["novel_edges"]].mean(dim=0)
    val = x[:, :, columnas["validated_frac"]].mean(dim=0)
    act = (x[:, :, columnas["out_flows"]].mean(dim=0) + x[:, :, columnas["in_flows"]].mean(dim=0)) / 2
    return 1.5 * nov + 0.5 * torch.relu(act) - 1.0 * val

# Tope del z-score en `v2`. El |z| máximo de un outlier entre N nodos es √(N−1): crece con
# la red, y un modelo entrenado en redes grandes aprendería umbrales que una chica no
# alcanza (con N=14 el máximo es ≈ 3,6).
Z_CLAMP = 3.0


#: Estadísticas de una ventana por columna: `(media cruda | None, media, desvío)`, cada una
#: `(T, 1)`. La media cruda sólo existe para las `count`; las `bounded` no tienen entrada.
NormStats = dict[int, tuple[torch.Tensor | None, torch.Tensor, torch.Tensor]]

_NORM_EPS = 1e-6


def _count_transform(col: torch.Tensor, raw_mean: torch.Tensor) -> torch.Tensor:
    """`log1p(x / media)` de una columna `count`: el paso previo al z-score."""
    return torch.log1p(col.clamp(min=0.0) / raw_mean)


def window_norm_stats(
    x: torch.Tensor, feature_names: list[str] | None = None
) -> NormStats:
    """Estadísticas entre nodos que usa `normalize_features`, por columna.

    Permiten normalizar otro tensor con las de esta ventana. Lo necesita la referencia de
    Integrated Gradients (ADR-15): con las suyas propias cambiarían también los demás nodos.
    """
    from services.inference.loader import FEATURE_NAMES, scaling_policy

    names = feature_names if feature_names is not None else FEATURE_NAMES
    _assert_schema_matches(x, names)
    stats: NormStats = {}
    if x.numel() == 0:
        return stats
    for k, name in enumerate(names):
        policy = scaling_policy(name)
        if policy == "bounded":
            continue
        col = x[:, :, k]
        raw_mean = None
        if policy == "count":
            raw_mean = col.clamp(min=0.0).mean(dim=1, keepdim=True).clamp(min=_NORM_EPS)
            col = _count_transform(col, raw_mean)
        mean = col.mean(dim=1, keepdim=True)  # media entre nodos
        # `unbiased=False`: con N=1 la corrección de Bessel daría NaN.
        std = col.std(dim=1, unbiased=False, keepdim=True).clamp(min=_NORM_EPS)
        stats[k] = (raw_mean, mean, std)
    return stats


def _assert_schema_matches(x: torch.Tensor, names: list[str]) -> None:
    """El esquema tiene que describir el tensor columna por columna."""
    if x.ndim != 3 or len(names) != x.shape[2]:
        raise ValueError(
            f"desajuste de esquema en normalize_features: {len(names)} nombres de "
            f"feature contra un tensor de forma {tuple(x.shape)} — se esperaba "
            f"(T, N, {len(names)}). El tensor y su esquema tienen que venir del mismo "
            f"lado: quien construye la ventana declara `feature_names` "
            f"(services/inference/loader.py) y quien hace forward lo pasa a "
            f"`prepare_input`. Nombres: {list(names)}"
        )


def normalize_features(
    x: torch.Tensor,
    feature_names: list[str] | None = None,
    clamp: float | None = None,
    *,
    stats: NormStats | None = None,
) -> torch.Tensor:
    """Estandariza X entre los nodos de la ventana, por bucket y feature. Sin estado.

    La pregunta pasa a ser «¿este activo es raro respecto de sus pares ahora?», comparable
    entre redes de distinta escala. Según la política de la feature:

    - `count`: se divide por la media de la ventana, se aplica `log1p` y después z-score.
      Es invariante a la escala; `log1p` sobre el crudo no lo sería.
    - `log`: z-score sobre el `log1p` que trae el loader. Escalar los bytes suma casi una
      constante, que el z-score elimina.
    - `bounded`: no se toca.

    Args:
        x: tensor `(T, N, F)` crudo. No se muta.
        feature_names: orden de las columnas (default: `loader.FEATURE_NAMES`).
        clamp: tope simétrico del z-score; `None` = sin tope.
        stats: estadísticas de otra ventana (`window_norm_stats`); `None` = las de `x`.

    Raises:
        ValueError: si `feature_names` no describe las columnas del tensor.
        KeyError: si una feature no declara política de escalado.
    """
    from services.inference.loader import FEATURE_NAMES

    # `is None` y no `or`: una lista vacía es un esquema roto, no una ausencia.
    names = feature_names if feature_names is not None else FEATURE_NAMES
    out = x.clone()

    # Antes del corte por tensor vacío: un esquema desalineado es un error también sin nodos.
    _assert_schema_matches(out, names)

    if x.numel() == 0:
        return out

    # Las `bounded` no tienen entrada en `stats` y quedan como están.
    if stats is None:
        stats = window_norm_stats(x, names)
    for k, (raw_mean, mean, std) in stats.items():
        col = out[:, :, k]
        if raw_mean is not None:
            col = _count_transform(col, raw_mean)
        z = (col - mean) / std
        if clamp is not None:
            z = z.clamp(-clamp, clamp)
        out[:, :, k] = z
    return torch.nan_to_num(out, nan=0.0, posinf=0.0, neginf=0.0)


def prepare_input(
    x: torch.Tensor,
    model: STGCN | None,
    feature_names: list[str] | None = None,
    *,
    stats: NormStats | None = None,
) -> torch.Tensor:
    """Deja X en la escala que el modelo declara haber usado al entrenar.

    Punto único por el que pasa todo forward. Despacha por el `input_norm` declarado: `v1`
    normaliza sin tope, `v2` con `Z_CLAMP` y `"none"` deja la entrada cruda. Sin modelo, X
    también sale cruda. `stats` normaliza con las estadísticas de otra ventana.

    Raises:
        ValueError: si el esquema de features del modelo no es el de la ventana, o si no
            declara un `input_norm` conocido.
    """
    if model is None:
        # sin modelo no hay escala que respetar
        return x

    # Antes del despacho: la rama `"none"` devolvería X sin controlar el esquema.
    assert_feature_schema(model, feature_names)

    norm = getattr(model, "input_norm", _SIN_DECLARAR)
    if norm == "window_zscore_v1":
        return normalize_features(x, feature_names, clamp=None, stats=stats)
    if norm == "window_zscore_v2":
        return normalize_features(x, feature_names, clamp=Z_CLAMP, stats=stats)
    if norm == INPUT_NORM_NONE:
        return x
    declarado = (
        "no declara `input_norm`"
        if norm is _SIN_DECLARAR
        else f"declara input_norm={norm!r}"
    )
    raise ValueError(
        f"{type(model).__name__} {declarado}, y esta versión sólo sabe servir "
        f"{list(INPUT_NORMS)}. Un modelo nuevo lo recibe de `STGCN.__init__` "
        f"(default {INPUT_NORM!r}) y uno cargado de disco, de "
        f"`models.registry.load_checkpoint` ({INPUT_NORM_NONE!r} para los .pt "
        f"anteriores a la normalización). Servir con otra escala que la del "
        f"entrenamiento da resultados silenciosamente equivocados: por eso no "
        f"hay default."
    )


def served_feature_names(model: STGCN | None, feature_names: list[str] | None = None) -> list[str]:
    """Esquema de features que consume `model`, para rotular salidas (lo usa el XAI).

    Sin modelo, o si no declara esquema, rige el de la ventana.
    """
    from services.inference.loader import FEATURE_NAMES

    declarado = getattr(model, "feature_names", None) if model is not None else None
    if declarado:
        return list(declarado)
    return list(feature_names if feature_names is not None else FEATURE_NAMES)


def assert_feature_schema(model: STGCN, feature_names: list[str] | None = None) -> None:
    """Exige que el esquema de features del modelo sea el de la ventana (ADR-12).

    Servir con otro esquema puntuaría desde columnas que significan otra cosa.
    `scoring.load_model` lo captura para caer al baseline y `gates.gate_schema`, para bloquear
    la promoción; los demás llamadores lo propagan.

    Raises:
        ValueError: nombra las dos listas de columnas.
    """
    from services.inference.loader import FEATURE_NAMES

    ventana = list(feature_names if feature_names is not None else FEATURE_NAMES)
    declarado = getattr(model, "feature_names", None)
    if declarado is not None and list(declarado) == ventana:
        return

    esquema = getattr(model, "feature_schema", None) or {}
    version = esquema.get("version", "sin declarar")
    if declarado is None:
        detalle = (
            "el modelo NO declara esquema de features y su `in_features` no "
            "corresponde a ninguno conocido: no hay forma de saber qué significaba "
            "cada una de sus columnas"
        )
    else:
        faltan = [n for n in declarado if n not in ventana]
        sobran = [n for n in ventana if n not in declarado]
        detalle = (
            f"esquema del modelo ({version}, {len(declarado)} columnas): {list(declarado)}\n"
            f"esquema de la ventana ({len(ventana)} columnas): {ventana}\n"
            f"columnas que el modelo espera y la ventana no tiene: {faltan}\n"
            f"columnas que la ventana tiene y el modelo no espera: {sobran}"
        )
    raise ValueError(
        f"{type(model).__name__} no se puede servir con este esquema de features "
        f"(ADR-12). {detalle}\n"
        "Servir un checkpoint con otro esquema puntúa desde columnas que "
        "significan otra cosa: por eso se rechaza en vez de recortar o rellenar. "
        "Reentrenalo con el esquema vigente."
    )


def normalize_adjacency(adj: torch.Tensor, degree: torch.Tensor | None = None) -> torch.Tensor:
    r"""Normalización simétrica con self-loops: :math:`\hat A = D^{-1/2}(A+I)D^{-1/2}`.

    `degree` `(N,)` reemplaza al grado de `A+I`. El XAI pasa los grados del grafo completo
    al explicar un subgrafo K-hop: así `Â_S` es el bloque exacto `Â[S][:, S]` y el logit del
    nodo objetivo coincide con el del grafo entero.
    """
    n = adj.size(0)
    adj = adj + torch.eye(n, device=adj.device, dtype=adj.dtype)
    deg = adj.sum(dim=1) if degree is None else degree.to(adj.dtype)
    d_inv_sqrt = torch.pow(deg.clamp(min=1e-12), -0.5)
    return d_inv_sqrt.unsqueeze(1) * adj * d_inv_sqrt.unsqueeze(0)


def normalize_adjacency_stack(
    adj_by_rel: torch.Tensor, degree: torch.Tensor | None = None
) -> torch.Tensor:
    r"""Normaliza cada clase de relación por su grado: `(R,N,N)` → `(R,N,N)`.

    :math:`\tilde A_r = D_r^{-1/2} A_r D_r^{-1/2}`, sin self-loops: con ellos, una clase
    ausente aportaría `w_r·I` en vez de 0 y el camino propio del nodo se contaría R veces.
    Ese camino lo da el `self_weight` del `GraphConv`.

    `degree` `(R, N)` es el grado por canal del grafo completo (ver `normalize_adjacency`).
    """
    deg = adj_by_rel.sum(dim=2) if degree is None else degree.to(adj_by_rel.dtype)
    d_inv_sqrt = torch.pow(deg.clamp(min=1e-12), -0.5)
    # los nodos sin aristas en el canal quedan en 0, no en 1/sqrt(eps)
    d_inv_sqrt = torch.where(deg > 0, d_inv_sqrt, torch.zeros_like(d_inv_sqrt))
    return d_inv_sqrt.unsqueeze(2) * adj_by_rel * d_inv_sqrt.unsqueeze(1)


def prepare_adjacency(
    model: STGCN | None,
    adjacency: torch.Tensor | None = None,
    adjacency_by_rel: torch.Tensor | None = None,
    *,
    degree: torch.Tensor | None = None,
    degree_by_rel: torch.Tensor | None = None,
) -> torch.Tensor:
    """Deja A en la forma que el modelo declara consumir. Punto único, como `prepare_input`.

    - Sin `relations`: la adyacencia unión, `(N, N)`. Una ventana tipada se colapsa.
    - Con `relations`: la pila `(R, N, N)`, un canal por clase. Una adyacencia sin tipos
      entra en el canal `CONECTO` y el resto queda en cero.
    - Con `conv="gin"` va cruda, sin normalizar ni self-loops: agrega por suma, y el camino
      propio es su `(1+ε)·x`. `degree` y `degree_by_rel` se ignoran.

    `adjacency` acepta las dos formas y se despacha por su dimensión.
    """
    relations = getattr(model, "relations", None) if model is not None else None
    conv = getattr(model, "conv", CONV_GCN) if model is not None else CONV_GCN
    if adjacency is not None and adjacency.dim() == 3:
        adjacency, adjacency_by_rel = None, adjacency
    if adjacency is None and adjacency_by_rel is None:
        raise ValueError(
            "prepare_adjacency necesita la adyacencia unión `(N,N)` o la pila por "
            "clase de relación `(R,N,N)`; llegaron las dos en None."
        )
    if not relations:
        if adjacency is None:
            # el modelo consume un solo canal: la unión binaria de la pila
            adjacency = (adjacency_by_rel.sum(dim=0) > 0).to(adjacency_by_rel.dtype)
        return adjacency if conv == CONV_GIN else normalize_adjacency(adjacency, degree)

    from services.common.graph import DEFAULT_REL, rel_channel_index

    if adjacency_by_rel is None:
        n = adjacency.size(0)
        adjacency_by_rel = torch.zeros(
            (len(relations), n, n), dtype=adjacency.dtype, device=adjacency.device
        )
        adjacency_by_rel[rel_channel_index(list(relations))[DEFAULT_REL]] = adjacency
    if adjacency_by_rel.size(0) != len(relations):
        raise ValueError(
            f"la adyacencia trae {adjacency_by_rel.size(0)} canales de relación y "
            f"el modelo declara {len(relations)}: {list(relations)}. Los canales "
            "viajan en el checkpoint con nombre justamente para que un desajuste "
            "se vea acá y no como un peso aplicado a la clase de arista equivocada."
        )
    if conv == CONV_GIN:
        return adjacency_by_rel
    return normalize_adjacency_stack(adjacency_by_rel, degree_by_rel)


class GraphConv(nn.Module):
    """Convolución espacial de 1 salto sobre la adyacencia de la ventana.

    `conv="gcn"`: `x' = W₁·agg(x) + W₂·x`. El camino propio `W₂` (`self_weight=True`) evita
    que la normalización diluya la evidencia de un nodo con muchos vecinos, como un atacante
    que barre la red (ADR-13).

    `conv="gin"`: `x' = MLP((1+ε)·x + Σ_u x_u)`, por suma y con `ε` aprendido. Su camino propio
    es el término `(1+ε)·x`, por eso no se construye `lin_self`.

    `gcn` espera la adyacencia normalizada y `gin` la cruda: las da `prepare_adjacency`.
    """

    def __init__(
        self,
        in_features: int,
        out_features: int,
        self_weight: bool = False,
        n_relations: int = 0,
        conv: str = CONV_GCN,
    ) -> None:
        super().__init__()
        if conv not in CONVS:
            raise ValueError(
                f"{type(self).__name__} recibió conv={conv!r} y esta versión sólo "
                f"sabe construir {list(CONVS)}. Sin esta guarda, un typo caería a "
                f"{CONV_GCN!r} en silencio y el checkpoint quedaría declarando una "
                "arquitectura que no es la que tiene."
            )
        if conv == CONV_GIN and not self_weight:
            raise ValueError(
                "conv='gin' con self_weight=False es una contradicción: el "
                "`(1+ε)·x_v` de GIN **es** el camino propio y no se puede apagar. "
                "Pasá self_weight=True (que es lo que el flag declara en el "
                "checkpoint) o quedate con conv='gcn'."
            )
        self.conv = conv
        self.n_relations = n_relations
        if conv == CONV_GIN:
            # MLP de 2 capas (Xu et al. §3). `eps` arranca en 0 (GIN-0) y se aprende.
            self.lin = None
            self.lin_self = None
            self.eps = nn.Parameter(torch.zeros(1))
            self.mlp = nn.Sequential(
                nn.Linear(in_features, out_features),
                nn.ReLU(),
                nn.Linear(out_features, out_features),
            )
        else:
            self.lin = nn.Linear(in_features, out_features)
            self.lin_self = nn.Linear(in_features, out_features) if self_weight else None
            self.eps = None
            self.mlp = None
        # Un peso por clase de arista, pasado por `softplus`: siempre positivo, y en cero
        # deja los canales equiponderados al iniciar.
        self.rel_weight = (
            nn.Parameter(torch.zeros(n_relations)) if n_relations > 0 else None
        )

    def forward(self, x: torch.Tensor, a_hat: torch.Tensor) -> torch.Tensor:
        """x: `(T, N, F_in)`; `a_hat`: `(N, N)` o `(R, N, N)` → `(T, N, F_out)`."""
        if a_hat.dim() == 2:
            if self.rel_weight is not None:
                raise ValueError(
                    f"{type(self).__name__} declara {self.n_relations} clases de "
                    "relación y recibió una adyacencia de 2 dimensiones. Pasá la "
                    "adyacencia por `prepare_adjacency`, que es el punto único "
                    "donde se decide la forma (models/stgcn.py)."
                )
            support = torch.einsum("nm,tmf->tnf", a_hat, x)
        else:
            if self.rel_weight is None:
                raise ValueError(
                    f"{type(self).__name__} no declara clases de relación y "
                    f"recibió una adyacencia de {a_hat.size(0)} canales. Un "
                    "checkpoint sin clases de relación se sirve con la adyacencia "
                    "unión: usá `prepare_adjacency`."
                )
            # Σ_r softplus(w_r)·Â_r·x, en un bucle sobre r para no materializar un intermedio
            # `(T, R, N, F)`.
            w = nn.functional.softplus(self.rel_weight)
            support = torch.zeros(
                (x.size(0), x.size(1), x.size(2)), dtype=x.dtype, device=x.device
            )
            for r in range(a_hat.size(0)):
                # un canal vacío aporta exactamente 0
                if not bool(a_hat[r].any()):
                    continue
                support = support + w[r] * torch.einsum("nm,tmf->tnf", a_hat[r], x)
        if self.conv == CONV_GIN:
            # `(1+ε)·x` entra adentro del MLP: es lo que hace inyectiva a la función sobre
            # el multiconjunto del nodo y sus vecinos (Xu et al., ICLR 2019).
            return self.mlp((1.0 + self.eps) * x + support)
        out = self.lin(support)
        if self.lin_self is not None:
            out = out + self.lin_self(x)
        return out

    def relation_weights(self) -> list[float]:
        """`softplus(w_r)`: cuánto pesa cada clase de arista. Vacía si es de un canal."""
        if self.rel_weight is None:
            return []
        return nn.functional.softplus(self.rel_weight).detach().tolist()


class TemporalConv(nn.Module):
    """Convolución temporal 1D por nodo, sobre los T buckets."""

    def __init__(self, in_features: int, out_features: int, kernel_size: int = 3) -> None:
        super().__init__()
        self.conv = nn.Conv1d(in_features, out_features, kernel_size, padding=kernel_size // 2)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        # x: (T, N, F_in) → conv sobre T para cada nodo
        z = x.permute(1, 2, 0)  # (N, F_in, T)
        z = self.conv(z)  # (N, F_out, T)
        return z.permute(2, 0, 1)  # (T, N, F_out)


class STConvBlock(nn.Module):
    """Bloque sándwich: temporal → espacial → temporal, con ReLU."""

    def __init__(
        self,
        in_features: int,
        hidden: int,
        self_weight: bool = False,
        n_relations: int = 0,
        conv: str = CONV_GCN,
    ) -> None:
        super().__init__()
        self.t1 = TemporalConv(in_features, hidden)
        self.g = GraphConv(
            hidden, hidden, self_weight=self_weight, n_relations=n_relations, conv=conv
        )
        self.t2 = TemporalConv(hidden, hidden)
        self.act = nn.ReLU()

    def forward(self, x: torch.Tensor, a_hat: torch.Tensor) -> torch.Tensor:
        h = self.act(self.t1(x))
        h = self.act(self.g(h, a_hat))
        h = self.act(self.t2(h))
        return h


class STGCN(nn.Module):
    """STGCN Opción A (ADR-3): dos bloques ST-Conv y una cabeza de score por nodo.

    Todos los argumentos viajan en el checkpoint. Los defaults reconstruyen un `.pt` que no
    trae la clave; el entrenamiento los elige.

    Args:
        self_weight: habilita el camino propio del `GraphConv`.
        input_norm: escala de entrada con la que se entrena y se sirve el modelo.
        relations: clases de arista de la adyacencia multi-relación, con nombre para que un
            reorden no aplique un peso a otra clase. `None` = adyacencia unión.
        feature_names: esquema de las columnas de X. `None` = se reconoce por `in_features`.
        conv: agregación espacial, `"gcn"` o `"gin"`.
        prior: `"heuristico"` suma el prior fijo de `prior_logit`; `None` = sin prior.
    """

    def __init__(
        self,
        in_features: int,
        hidden: int = 64,
        self_weight: bool = False,
        input_norm: str = INPUT_NORM,
        relations: tuple[str, ...] | list[str] | None = None,
        feature_names: list[str] | None = None,
        conv: str = CONV_GCN,
        prior: str | None = None,
    ) -> None:
        super().__init__()
        from services.inference.loader import (
            FEATURE_NAMES,
            FEATURE_SCHEMA_VERSION,
            LEGACY_FEATURE_NAMES,
            LEGACY_SCHEMA_VERSION,
        )

        self.in_features = in_features
        self.hidden = hidden
        self.self_weight = self_weight
        self.input_norm = input_norm
        self.conv = conv
        self.relations = tuple(relations) if relations else None
        # Se valida antes de construir los bloques para que el error nombre al modelo.
        if conv not in CONVS:
            raise ValueError(
                f"STGCN recibió conv={conv!r} y esta versión sólo sabe construir "
                f"{list(CONVS)} (models/stgcn.py::CONVS)."
            )
        if self.relations and not self_weight:
            # `Â_r` no lleva self-loops: sin camino propio, un nodo sin aristas se puntuaría
            # ignorando sus propias features.
            raise ValueError(
                "un STGCN multi-relación requiere `self_weight=True`: con "
                "`Â_r` sin self-loops, el camino propio del GraphConv es el "
                "único que lleva las features del nodo a su propio score "
                "(models/stgcn.py::normalize_adjacency_stack). Con `conv='gin'` "
                "ese camino es el `(1+ε)·x_v`, y `self_weight=True` es cómo se "
                "declara que existe."
            )
        # Un `in_features` desconocido deja el esquema en `None` y `assert_feature_schema`
        # lo rechaza: no se adivina qué significan las columnas.
        if feature_names is None:
            if in_features == len(FEATURE_NAMES):
                feature_names = list(FEATURE_NAMES)
            elif in_features == len(LEGACY_FEATURE_NAMES):
                feature_names = list(LEGACY_FEATURE_NAMES)
        self.feature_names = list(feature_names) if feature_names else None
        self.feature_schema = (
            None
            if self.feature_names is None
            else {
                "version": (
                    FEATURE_SCHEMA_VERSION
                    if self.feature_names == list(FEATURE_NAMES)
                    else LEGACY_SCHEMA_VERSION
                    if self.feature_names == list(LEGACY_FEATURE_NAMES)
                    else "desconocido"
                ),
                "names": list(self.feature_names),
            }
        )
        n_rel = len(self.relations) if self.relations else 0
        self.block1 = STConvBlock(
            in_features, hidden, self_weight=self_weight, n_relations=n_rel, conv=conv
        )
        self.block2 = STConvBlock(
            hidden, hidden, self_weight=self_weight, n_relations=n_rel, conv=conv
        )
        self.head = nn.Linear(hidden, 1)
        # prior estructural opcional
        if prior not in PRIORS:
            raise ValueError(f"STGCN recibió prior={prior!r}; los válidos son {list(PRIORS)}")
        self.prior = prior
        self._prior_columnas: dict[str, int] = {}
        if prior is not None:
            faltan = [c for c in PRIOR_COLUMNAS if c not in (self.feature_names or [])]
            if faltan:
                raise ValueError(
                    f"el prior {prior!r} lee {list(PRIOR_COLUMNAS)} y el esquema del modelo "
                    f"no trae {faltan}"
                )
            self._prior_columnas = {c: self.feature_names.index(c) for c in PRIOR_COLUMNAS}
            # la corrección arranca en cero: sin entrenar, el modelo es el prior
            nn.init.zeros_(self.head.weight)
            nn.init.zeros_(self.head.bias)

    def relation_weights(self) -> dict[str, list[float]]:
        """`softplus(w_r)` por bloque, en el orden de `relations`. Vacío si no hay."""
        if not self.relations:
            return {}
        return {
            f"block{i}": bloque.g.relation_weights()
            for i, bloque in enumerate((self.block1, self.block2), start=1)
        }

    def forward(self, x: torch.Tensor, a_hat: torch.Tensor) -> torch.Tensor:
        """Logits por nodo `(N,)`."""
        h = self.block1(x, a_hat)
        h = self.block2(h, a_hat)
        h = h.mean(dim=0)  # pooling temporal → (N, hidden)
        logits = self.head(h).squeeze(-1)  # (N,)
        if self.prior is not None:
            logits = logits + prior_logit(x, self._prior_columnas)
        return logits

    @torch.no_grad()
    def anomaly_score(self, x: torch.Tensor, a_hat: torch.Tensor) -> torch.Tensor:
        """Score de anomalía por nodo en [0, 1] (sigmoide del logit)."""
        self.eval()
        return torch.sigmoid(self.forward(x, a_hat))
