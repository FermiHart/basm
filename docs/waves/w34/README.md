# W34 — Falhas de I/O e recuperação transacional

**Estado:** ACEITA  
**Entregas:** `tools/io_recovery.py`,
`tests/campaign/test_io_recovery.py`, escritas atômicas em
`portable_closure.py`, `portable_verify.py`, `portable_policy.py`,
`capsule.py`, `capsule_contract.py`, `io-recovery.md`.

Cobre injeção de falhas de escrita/leitura, permissões, staging, assinaturas,
recibos, transporte, geração e instalação, com 12 casos.
