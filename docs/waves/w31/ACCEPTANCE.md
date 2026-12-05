# W31 — Registro de aceite

**Resultado: ACEITA** no escopo de integração de interfaces e toolchains.

| Critério | Evidência |
|---|---|
| Perfis, formatos, preprocessor, batch, cache, explicações, notas e provas exercitados | `matrix.json`, casos `cli`, `inputs`, `batch`, `profile`, `rel8-cache`, `elftool-*`, `exec-proof`, `trust`, `intent-*` |
| Bytes e recusas esperadas preservados | Suítes existentes, `no-auxiliary-tools.bytes_preserved` |
| Lanes host/soberana/Beyond identificadas | `lanes`, `unavailable_reason` |
| Dependência auxiliar não obrigatória na montagem comum | `no-auxiliary-tools` |
| Lanes indisponíveis não viram sucesso | `UNAVAILABLE` explícito |

Próxima wave: **W32 — entradas hostis e fronteiras de leitura**.
