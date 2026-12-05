# W35 — Registro de aceite

**Resultado: ACEITA** no escopo de segredos e privacidade da proveniência.

| Critério | Evidência |
|---|---|
| Sentinelas de seeds, arquivos não declarados e caminhos privados testadas | `privacy-audit.json`, `test_sentinels_do_not_enter_new_metadata` |
| Integridade das provas legadas preservada | `opaque_members`, verificação de bytes |
| Proveniência da criptografia preservada | `NOTICE`, `REUSE.toml`, `portable-verify` |
| Chaves sintéticas não viram identidade de release | `key_material:"synthetic-test-only"`, `release_identity:false` |
| Logs/diagnósticos revisados | `ddc-scrub.json`, `privacy.md` |
| Segredo não consumido excluído | `unconsumed-secret-excluded` |

Próxima wave: **W36 — UX de inspeção e decisão**.
