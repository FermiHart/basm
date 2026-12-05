# W16 — Registro de aceite

**Resultado: ACEITA** no escopo de admissão no publicador.

| Critério | Evidência |
|---|---|
| Integração opcional sem substituir assembler/publicador | `test_policy_publish_and_verify` |
| Seleção somente após validar objeto, prova e obrigações | `policy_admission`, `test_policy_publish_and_verify` |
| Recusa preserva geração anterior | `test_policy_refusal_preserves_previous_generation`, `test_verify_refusal_does_not_change_generation` |
| Remover recibo/requisito não contorna política externa | `test_policy_contract_requirement_cannot_bypass_generation` |

Próxima wave: **W17 — recibos auditáveis de decisão**.
