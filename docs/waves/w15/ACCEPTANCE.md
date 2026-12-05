# W15 — Registro de aceite

**Resultado: ACEITA** no escopo do avaliador determinístico.

| Critério | Evidência |
|---|---|
| Mesma decisão para mesmos artefatos, política e âncoras | `test_decision_is_deterministic` |
| Razões causais separadas por requisito | `checks` e `reasons` |
| Resultado humano e estruturado com semântica de saída | `format_decision`, `test_cli_text_and_exit_codes` |
| Falha de ferramenta/requisito não comprovado não aprova | `test_missing_tool_anchor_is_controlled_failure`, `test_missing_tool_member_is_controlled_failure` |
| Digest da decisão para recibos futuros | `decision_digest` |

Próxima wave: **W16 — admissão no publicador existente**.
