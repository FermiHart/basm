# W32 — Registro de aceite

**Resultado: ACEITA** no escopo de entradas hostis e fronteiras de leitura.

| Critério | Evidência |
|---|---|
| Overflow, ambiguidades, NUL, truncamento, arquivos especiais, symlinks, aliases e escape cobertos | `hostile-corpus.json`, suítes legadas |
| Recusas limitadas e reproduzíveis sem execução de payloads | `test_hostile_corpus_refuses_without_crashes`, `payload_execution:false` |
| Crash não é contado como recusa | Critérios de recusa; correção de `mov` sem operando |
| Corpus integrado para parsers, política, ELF, caminhos e pacotes | `hostile_boundaries.py` |
| Escopo real do assembler preservado | Limites em `hostile-boundaries.md` |

Próxima wave: **W33 — limites de recursos e custo observado**.
