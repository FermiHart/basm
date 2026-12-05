# W27 — Registro de aceite

**Resultado: ACEITA** no escopo de empacotamento e evidência da cápsula.

| Critério | Evidência |
|---|---|
| Identidade reproduzível do conteúdo | `test_build_sign_verify_and_roundtrip`, manifesto/digest e archive determinístico |
| Remoção, adição e alteração de membros cobertas | `test_tamper_and_undeclared_files_are_rejected` |
| Arquivos não declarados e segredos excluídos | `test_tamper_and_undeclared_files_are_rejected` |
| Falha/pacote parcial não seleciona nova geração | `test_build_failure_does_not_promote_capsule`, `test_unpack_failures_preserve_destination` |
| Vínculo autenticado com executável verificado | `build_verified_capsule`, `verify_signature` |
| Papel de assinatura confundido é recusado | `test_signature_role_is_enforced` |
| Execução não é implícita | `test_build_sign_verify_and_roundtrip` (nenhuma execução), limites documentados |

Próxima wave: **W28 — verificação da cadeia completa**.
