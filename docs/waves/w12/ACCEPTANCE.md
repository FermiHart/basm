# W12 — Registro de aceite

**Resultado: ACEITA** no escopo de âncoras externas.

| Critério | Evidência |
|---|---|
| Somente identidades externamente autorizadas para o papel | `authorize_package`, `test_listed_key_is_authorized` |
| Chave ausente, errada ou apenas embutida não satisfaz | `test_unlisted_key_is_rejected`, `test_revoked_anchor_is_rejected` |
| Interfaces de chave confiável preservadas | `test_legacy_trusted_key_interface_is_unchanged` |
| Sem seeds, identidade oficial ou descoberta por rede | Cofre contém somente chaves públicas/hashes; nenhuma chamada de rede |

Próxima wave: **W13 — contrato da política de admissão**.
