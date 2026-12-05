# W06 — Registro de aceite

**Resultado: ACEITA** no escopo de verificação offline.

| Critério | Evidência |
|---|---|
| Consumidor sem workspace original verifica membros fornecidos | `test_move_root_preserves_digest_and_admission` |
| Alteração de byte, arquivo ausente e ferramenta divergente detectados | `test_tampered_object_is_rejected`, `test_missing_dependency_is_rejected`, `test_tool_divergence_is_rejected` |
| Assinatura e identidade verificadas sobre o mesmo `package_digest` | `test_embedded_signature_requires_external_authorization` |
| Nenhum conteúdo executado | Implementação sem `exec`/subprocesso de payload; `analysis.status=not_checked` |
| Chave embutida não vira confiança automática | `authorized:false` sem `--trusted-key` |
| Primitiva criptográfica independente validada | `test_rfc8032_test_vector` |

Próxima wave: **W07 — transporte e publicação consistentes da evidência**.
