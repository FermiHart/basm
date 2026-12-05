# W23 — Registro de aceite

**Resultado: ACEITA** no escopo de evidência do executável final.

| Critério | Evidência |
|---|---|
| Imagem final vinculada a objetos admitidos, transformação e ferramenta | `create_evidence`, `test_evidence_binds_admitted_objects_and_final_image` |
| Identidade da ferramenta e entradas capturadas autenticada | Fechamento embutido e assinatura, `test_evidence_binds_admitted_objects_and_final_image` |
| Alteração de bytes/imagem depois do link quebra verificação | `test_tampered_image_inputs_and_evidence_are_rejected` |
| Falha de ligação ou objeto sem admissão não promove prova | `test_every_code_object_needs_an_admitted_package` |
| Imagem relocada verificável e digests fixáveis | `test_relocated_image_and_expected_digests` |
| Saída e papel de confiança explícitos | `test_cli_exit_codes_and_role` |

Próxima wave: **W24 — verificação independente pós-link**.
