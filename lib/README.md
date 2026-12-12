Vendored charm libraries:

- `charms.dwellir_observability.v0.machine_observability`: copied unchanged from
  `dwellir-public/dwellir-observability-reference` commit
  `182da0c2341a9f3658394b54981bc689d9bc389`.
- `charms.grafana_k8s.v0.grafana_dashboard`: copied unchanged from
  `canonical/grafana-k8s-operator` commit
  `3f4b65e6b3be6ff65d47341e0afe8c16e8d2eda4`.

Each library retains its original license notice.

COSL currently brings in `diskcache` 5.6.3, which has advisory
`PYSEC-2026-2447` and no fixed release. The dashboard provider imports COSL's
dashboard helpers only; no diskcache cache or pickle data is opened. CI has a
narrow audit exception for this advisory. Remove it when COSL drops diskcache
or a fixed diskcache release exists.
