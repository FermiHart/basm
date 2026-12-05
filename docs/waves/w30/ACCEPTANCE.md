# W30 — Registro de aceite

**Resultado: ACEITA** como checkpoint local da cadeia de artefatos.

| Critério | Evidência |
|---|---|
| Fluxo objeto→executável→cápsula reproduzido | `test_checkpoint_is_reproducible_and_rejects_tampering`, `checkpoint.json` |
| Recusas por adulteração em cada etapa | `negatives`, casos W22/W23/W27/W28/W29 |
| Produto útil W20 preservado | `product.status: PASS` |
| Waves 21–29 consolidadas com hashes/toolchains/escopos | `CHECKPOINT.md`, `evidence/` |
| Resultado local não promovido a release/runtime | `lanes`, `sandbox:"none"`, limites |
| Execução benigna revisada e sem guest | `execution`, `beyond_guest:"NOT_RUN"` |

Próxima wave: **W31 — integração de interfaces e toolchains**.
