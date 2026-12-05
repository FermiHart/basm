# W13 — Registro de aceite

**Resultado: ACEITA** no escopo do contrato de política.

| Critério | Evidência |
|---|---|
| Política declarativa e limitada, sem código arbitrário | `load_policy`, `admission-policy.md` |
| Regras, composição e defaults definidos; ambíguo/desconhecido recusa | `test_unknown_policy_fields_are_rejected` |
| Ativação explícita preservando montagem e perfis | CLI `evaluate`; nenhum caminho comum alterado |
| Requisitos de evidência/perfil/target/análise cobertos | `evaluate_policy`, `test_*` |
| Análise não implementada não vira aprovação | `test_analysis_requirement_is_not_pretended` |

Próxima wave: **W14 — identidade da política e ciclo de vida das chaves**.
