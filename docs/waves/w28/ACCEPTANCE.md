# W28 — Registro de aceite

**Resultado: ACEITA** no escopo de verificação da cadeia completa.

| Critério | Evidência |
|---|---|
| Artefatos e elos de derivação validados segundo política externa | `verify_chain`, `test_complete_chain_admits` |
| Pai substituído/pacote não usado recusado | `test_parent_and_package_substitution_are_rejected` |
| Ligação quebrada por alteração/remoção recusada | `test_capsule_tamper_and_signature_removal_are_rejected` |
| Ciclo, identidade duplicada e aresta quebrada recusados | `test_graph_cycle_is_rejected` |
| Assinatura válida para papel diferente recusada | `test_wrong_role_and_expected_identities_are_rejected`, `test_disjoint_role_keys_are_enforced` |
| Cadeia de artefatos separada da custódia de ferramentas | `toolchain_custody`, `chain-policy.md` |
| Contrato final obrigatório e preservação de bytes | `test_missing_final_contract_is_rejected`, `preserve_object_bytes` |

Próxima wave: **W29 — consumo local e controlado da cápsula**.
