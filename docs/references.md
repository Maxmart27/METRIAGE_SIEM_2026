# Referencias

Papers, libros y datasets que respaldan las decisiones de diseño
([`design-decisions.md`](design-decisions.md)).

## Modelos de grafo espaciotemporales / dinámicos

- **STGCN** — Yu, B., Yin, H., & Zhu, Z. (2018). *Spatio-Temporal Graph Convolutional
  Networks: A Deep Learning Framework for Traffic Forecasting*. IJCAI, 3634–3640.
  arXiv:1709.04875. — Justifica el supuesto de adyacencia fija.
- **T-GCN** — Zhao, L., Song, Y., Zhang, C., Liu, Y., Wang, P., Lin, T., Deng, M., & Li, H.
  (2019). *T-GCN: A Temporal Graph Convolutional Network for Traffic Prediction*. IEEE
  Transactions on Intelligent Transportation Systems, 21(9), 3848–3858. — GCN + GRU.
- **EvolveGCN** — Pareja, A. et al. (2020). *EvolveGCN: Evolving Graph Convolutional Networks
  for Dynamic Graphs*. AAAI, 5363–5370. arXiv:1902.10191. — Opción B (adyacencia que muta
  sobre nodos fijos).

## GNN para detección de intrusiones / movimiento lateral

- **E-GraphSAGE** — Lo, W. W., Layeghy, S., Sarhan, M., Gallagher, M., & Portmann, M. (2022).
  *E-GraphSAGE: A Graph Neural Network based Intrusion Detection System for IoT*. IEEE/IFIP
  NOMS. arXiv:2103.16329. — Flujos NetFlow → grafo (extremos=nodos, flujos=aristas).
- **Euler** — King, I. J., & Huang, H. H. (2022). *Euler: Detecting Network Lateral Movement
  via Scalable Temporal Link Prediction*. NDSS (versión extendida en ACM TOPS 26(3), 2023).
- **Jbeil** — Khoury, J., Klisura, D., Zanddizari, H., De La Torre Parra, G., Najafirad, P.,
  & Bou-Harb, E. (2024). *Jbeil: Temporal Graph-Based Inductive Learning to Infer Lateral
  Movement in Evolving Enterprise Networks*. IEEE S&P.
- **GNN-IDS** — Candan, B., Friji, H., Olivereau, A., & Sarkiss, M. (2024). *GNN-IDS: Graph
  Neural Network based Intrusion Detection System*. ARES 2024.
- **NetFlow datasets** — Sarhan, M., Layeghy, S., Moustafa, N., & Portmann, M.
  *NetFlow Datasets for Machine Learning-Based NIDS*. arXiv:2011.09144. — La familia NF-\* alimenta la
  capa de actividad.

## Explicabilidad (XAI) de GNNs

- **GNNExplainer** — Ying, Z., Bourgeois, D., You, J., Zitnik, M., & Leskovec, J. (2019).
  *GNNExplainer: Generating Explanations for Graph Neural Networks*. NeurIPS 32, 9240–9251.
- **T-GNNExplainer** — Xia, W. et al. (2023). *Explaining Temporal Graph Models through an
  Explorer-Navigator Framework*. ICLR. — Para el caso temporal/por eventos (futuro).
- **TempME** — Chen, J., & Ying, R. (2023). *TempME: Towards the Explainability of Temporal
  Graph Neural Networks via Motif Discovery*. NeurIPS.

## Parsing y detección de anomalías en logs

- **Drain** — He, P., Zhu, J., Zheng, Z., & Lyu, M. R. (2017). *Drain: An Online Log Parsing
  Approach with Fixed Depth Tree*. IEEE ICWS.
- **LogBERT** — Guo, H., Yuan, S., & Wu, X. (2021). *LogBERT: Log Anomaly Detection via
  BERT*. arXiv:2103.04475. — Drain + BERT; log keys como vocabulario.

## Datasets

El catálogo, con el uso de cada uno, está en
[`entrenamiento/datasets.md`](../entrenamiento/datasets.md).

- **LANL** — Kent, A. D. (2015). *Comprehensive, Multi-Source Cybersecurity Events*. Los
  Alamos National Laboratory. DOI 10.17021/1179829. — 58 días de eventos reales, con la
  verdad de terreno del movimiento lateral en `redteam.txt`.
- **CERT Insider Threat** — Glasser, J., & Lindauer, B. (2013). *Bridging the Gap: A
  Pragmatic Approach to Generating Insider Threat Data*. IEEE Security and Privacy Workshops.
- **DARPA OpTC** — Anjum, M. M., Iqbal, S., & Hamelin, B. (2021). *Analyzing the Usefulness
  of the DARPA OpTC Dataset in Cyber Threat Detection Research*. arXiv:2103.03080.
- **CSIC 2010** — Torrano Giménez, C., Pérez Villegas, A., & Álvarez Marañón, G. (2010).
  *HTTP dataset CSIC 2010*. Consejo Superior de Investigaciones Científicas.
- **Loghub** — Zhu, J., He, S., He, P., Liu, J., & Lyu, M. R. (2020). *Loghub: A Large
  Collection of System Log Datasets for AI-driven Log Analytics*. arXiv:2008.06448.
- **Mordor / Security Datasets** — Open Threat Research Forge.
  <https://github.com/OTRF/Security-Datasets>. — Eventos de Windows mapeados a MITRE ATT&CK.

## Expresividad y abstracción de grafos (ADR-13)

- **GIN** — Xu, K., Hu, W., Leskovec, J., & Jegelka, S. (2019). *How Powerful are Graph
  Neural Networks?* ICLR. arXiv:1810.00826. — Compara las GNN con el test de
  Weisfeiler-Lehman; es el marco de la dilución de la evidencia en la agregación por media.
- **k-GNN** — Morris, C. et al. (2019). *Weisfeiler and Leman Go Neural: Higher-order Graph
  Neural Networks*. AAAI. DOI 10.1609/aaai.v33i01.33014602. arXiv:1810.02244.
- **DiffPool** — Ying, R. et al. (2018). *Hierarchical Graph Representation Learning with
  Differentiable Pooling*. NeurIPS. arXiv:1806.08804. — Alternativa descartada.
- **R-GCN** — Schlichtkrull, M. et al. (2018). *Modeling Relational Data with Graph
  Convolutional Networks*. ESWC. DOI 10.1007/978-3-319-93417-4_38. arXiv:1703.06103.
- **HGT** — Hu, Z., Dong, Y., Wang, K., & Sun, Y. (2020). *Heterogeneous Graph Transformer*.
  WWW. arXiv:2003.01332.

## Interpretabilidad por features (ADR-15)

- **Integrated Gradients** — Sundararajan, M., Taly, A., & Yan, Q. (2017). *Axiomatic
  Attribution for Deep Networks*. ICML. arXiv:1703.01365. — El axioma de completitud es lo
  que hace que las barras del panel sumen el score.
- **SHAP** — Lundberg, S., & Lee, S.-I. (2017). *A Unified Approach to Interpreting Model
  Predictions*. NeurIPS. arXiv:1705.07874.
- **LIME** — Ribeiro, M. T., Singh, S., & Guestrin, C. (2016). *"Why Should I Trust You?":
  Explaining the Predictions of Any Classifier*. KDD. arXiv:1602.04938.
- **GraphLIME** — Huang, Q. et al. (2022). *GraphLIME: Local Interpretable Model Explanations
  for Graph Neural Networks*. IEEE TKDE. DOI 10.1109/TKDE.2022.3187455. arXiv:2001.06216.
- **GraphSVX** — Duval, A., & Malliaros, F. D. (2021). *GraphSVX: Shapley Value Explanations
  for Graph Neural Networks*. arXiv:2104.10482.
- **SubgraphX** — Yuan, H., Yu, H., Wang, J., Li, K., & Ji, S. (2021). *On Explainability of
  Graph Neural Networks via Subgraph Explorations*. ICML, PMLR 139. arXiv:2102.05152.

## Operación del SOC

- Bollinger, J., Enright, B., & Valites, M. (2015). *Crafting the InfoSec Playbook: Security
  Monitoring and Incident Response Master Plan*. O'Reilly. — Origen de los cuatro pilares
  (cap. 7), la normalización (cap. 4), el contexto de los activos (cap. 2) y los falsos
  positivos como problema central (cap. 8).
