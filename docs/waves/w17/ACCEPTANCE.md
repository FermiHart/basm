# W17 — Registro de aceite

**Resultado: ACEITA** no escopo de recibos auditáveis.

| Critério | Evidência |
|---|---|
| Artefato, prova, política, âncoras, ferramenta, contrato, target e checker vinculados | `create_receipt`, `test_receipt_binds_decision_and_identities`, `test_receipt_binds_contract_target_and_checker` |
| Escopo e propriedades não verificadas explícitos | `scope`, `unverified`, `test_receipt_binds_decision_and_identities` |
| Alteração de recibo ou identidade invalida uso | `test_receipt_tamper_is_rejected`, `test_receipt_cannot_mix_decision_policy_or_package` |
| Resultado salvo não substitui revalidação/autenticação | `admission_revalidated:false`, `test_receipt_does_not_replace_revalidation` |
| Signatário autorizado e tempo explícito | `test_receipt_signer_validity_time` |
| CLI e saídas estruturadas | `test_receipt_cli_roundtrip_and_tamper` |

Próxima wave: **W18 — frescor, rollback e concorrência da admissão**.
