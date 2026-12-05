# W18 — Registro de aceite

**Resultado: ACEITA** no escopo de frescor, rollback e concorrência.

| Critério | Evidência |
|---|---|
| Geração antiga ainda assinada não satisfaz o estado de frescor | `test_old_generation_and_old_state_are_rejected` |
| Novidade não é deduzida da assinatura; sequência/estado externos são explícitos | `create_state`, `test_external_state_is_required_and_bound_to_generation` |
| Concorrentes avançam uma única sequência sem seleção parcial | `test_concurrent_publications_advance_one_state` |
| Interrupção entre estado e ponteiro falha fechada e permite recuperação | `test_interrupted_pointer_publication_fails_closed_and_recovers` |
| Adulteração do estado ou signatário não autorizado é recusada | `test_state_tampering_and_unanchored_signer_are_rejected` |
| CAS e piso de sequência impedem reuso/rollback do estado | `test_publish_uses_cas_and_sequence_floor` |
| Validade temporal do signatário usa `now` explícito | `test_freshness_signer_validity_uses_explicit_time` |
| Fluxo legado sem frescor permanece inalterado | suíte `publisher-policy`, `test_external_state_is_required_and_bound_to_generation` |

Próxima wave: **W19 — negativos de confiança e política**.
