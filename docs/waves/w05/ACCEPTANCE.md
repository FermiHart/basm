# W05 — Registro de aceite

**Resultado: ACEITA** no escopo de fechamento de entradas.

| Critério | Evidência |
|---|---|
| Fonte, includes, incbin e configuração vinculados aos bytes consumidos | `tools/portable_closure.py`, `test_build_portable_closure` |
| Ordem e configuração preservadas | IDs sequenciais e `configuration_digest` |
| Modificação/omissão invalida verificação exigida | `test_missing_or_changed_dependency_is_rejected`, `test_modified_or_missing_blob_is_rejected` |
| Hashes registrados separados de propriedades rederivadas | `input-closure.md`, seção “O que é rederivado” |
| Seeds, caches e arquivos alheios excluídos | Teste de arquivo secreto não empacotado |
| Prova adulterada ou configuração divergente recusada | `test_tampered_proof_is_rejected`, `test_configuration_mismatch_is_rejected` |

Próxima wave: **W06 — verificador portátil independente e offline**.
