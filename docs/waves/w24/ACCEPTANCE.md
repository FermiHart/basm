# W24 — Registro de aceite

**Resultado: ACEITA** no escopo de verificação independente pós-link.

| Critério | Evidência |
|---|---|
| Hashes, segmentos, entrypoint, permissões e ranges conferidos sem executar | `test_structure_entry_permissions_and_ranges` |
| ELF malformado recusado | `test_malformed_headers_segments_and_stack_are_rejected` |
| Transformação sem evidência suficiente não é aprovada como derivada | `mode: structural-only`, `derivation_verified:false` |
| Evidência W23 vincula a imagem final | `test_evidence_binds_final_image` |
| Imagem válida substituída é recusada | `test_substituted_valid_image_is_rejected` |
| Validação estrutural não vira garantia funcional/runtime | `functional_result:NOT_CHECKED`, `execution_verified:false` |

Próxima wave: **W25 — contratos sobre os bytes finais**.
