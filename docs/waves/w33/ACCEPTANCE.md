# W33 — Registro de aceite

**Resultado: ACEITA** no escopo de limites de recursos e custo observado.

| Critério | Evidência |
|---|---|
| Workloads fixos com artefatos conferidos antes da comparação | `resource-profile.json`, `test_workloads_are_verified_and_budgets_fail_closed` |
| Tempo, memória, I/O e tamanho medidos sem metas inventadas | Amostras, medianas, `max_rss_kib`, hashes/tamanhos |
| Limites definidos com evidência | `budgets`, casos de excesso |
| Excesso termina de modo controlado | `excess_cases`, `source-size-budget` |
| Contratos antigos preservados | `legacy_suites` |
| Custo opcional separado da montagem | Workloads `ordinary-assembly` e demais |

Próxima wave: **W34 — falhas de I/O e recuperação transacional**.
