# W08 — Registro de aceite

**Resultado: ACEITA** no escopo de migração e reprodutibilidade.

| Critério | Evidência |
|---|---|
| Matriz de consumidores antigos e novos | `compatibility-matrix.md` |
| Mesmo conjunto reproduzível em raízes distintas | `test_relative_roots_are_reproducible` |
| Bytes, símbolos, relocations e comportamentos antigos preservados | Suíte standalone 29/29 e `test_legacy_proofs_stay_readable_and_unmodified` |
| Novidades só alteram fluxos explicitamente selecionados | `test_ordinary_assembly_has_no_implicit_evidence` |
| Diferenças de identidade por configuração/metadata explicadas | `test_absolute_include_path_changes_metadata_not_object` |
| Provas antigas nunca reescritas para parecer portáteis | `test_legacy_proofs_stay_readable_and_unmodified` |

Próxima wave: **W09 — negativos da atestação portátil**.
