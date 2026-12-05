# W18 — Frescor, rollback e concorrência da admissão

**Estado:** ACEITA  
**Entregas:** `tools/portable_freshness.py`, extensões de
`tools/publish_generation.py`, `tests/campaign/test_portable_freshness.py`,
`freshness.md`.

Adiciona estado externo assinado e monotônico, piso de sequência, CAS por
digest, lock local e recuperação fail-closed, com oito testes de regressão.
