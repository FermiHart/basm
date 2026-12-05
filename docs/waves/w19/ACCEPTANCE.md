# W19 — Registro de aceite

**Resultado: ACEITA** no escopo de negativos de confiança e política.

| Critério | Evidência |
|---|---|
| Chave não autorizada, revogação e prova sem assinatura cobertas | `test_unauthorized_and_revoked_keys`, `test_missing_signature_and_downgrade` |
| Downgrade coberto | `downgrade-v3-closure`, `downgrade-policy-version` |
| Recibo removido e política trocada cobertos | `test_removed_receipt_does_not_bypass_analysis_requirement`, `test_policy_swap_invalidates_decision_and_receipt` |
| Manifesto coerente sem autoridade coberto | `test_coherent_manifest_without_authority` |
| Seleção de gerações/rollback coberta | `test_freshness_rollback_and_state_substitution` |
| Logs e resultados conservados | `evidence/negative-campaign.json`, `evidence/make-check.log` |
| Fluxo normal sem políticas preservado | `test_normal_flow_without_new_policy` |

Próxima wave: **W20 — marco local: primeiro produto útil**.
