# W14 — Registro de aceite

**Resultado: ACEITA** no escopo de identidade e ciclo de vida.

| Critério | Evidência |
|---|---|
| Política e verificadores fixados por identidade | `policy.digest`, `anchors_digest`, `test_policy_digest_pinning`, `test_anchor_and_checker_change_is_detectable` |
| Rotação/revogação de chaves | `test_key_rotation_uses_explicit_time` |
| Assinatura válida não satisfaz âncora revogada/expirada | Mesmo teste |
| Troca de política/checker detectável | `test_policy_digest_pinning`, `test_anchor_and_checker_change_is_detectable` |
| Atualização do estado externo e tempo explícito documentados | `lifecycle.md`, `test_bounded_anchors_require_explicit_now`, `test_policy_validity_interval` |

Próxima wave: **W15 — avaliador e decisões determinísticas**.
