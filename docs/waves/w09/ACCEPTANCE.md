# W09 — Registro de aceite

**Resultado: ACEITA** no escopo do corpus negativo.

| Critério | Evidência |
|---|---|
| Corpus cobre truncamento, duplicação, versões, hashes, NUL, symlinks, FIFO, tamanho e escape | `tests/campaign/test_portable_negative.py`, `negative-corpus.md` |
| Resultados e códigos verificáveis | `evidence/negative-corpus.json`; testes CLI com retorno não zero |
| Crash/timeout/divergência não contam como recusa | Testes exigem `decision:reject`/exceção controlada e ausência de traceback |
| Relatórios retidos | `evidence/negative-corpus.json` |
| Correções de robustez | Recursão JSON, ciclo iterativo e validação de trailer v4 |

Próxima wave: **W10 — checkpoint local de atestação portátil**.
