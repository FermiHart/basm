# W34 — Registro de aceite

**Resultado: ACEITA** no escopo de falhas de I/O e recuperação transacional.

| Critério | Evidência |
|---|---|
| Short writes, ENOSPC, permissões e interrupções injetados | `assembler-fault-injection`, `permission-denied`, suítes de publicação |
| Bytes, seleção e recuperação após nova invocação verificados | `closure-staging-cleanup`, `freshness-recovery`, `install-recovery` |
| Falha antes/depois do ponto de publicação distinguida | `io-recovery.md`, testes de geração/estado/ponteiro |
| Sem promessa de atomicidade universal | `universal_atomicity_claim:false`, limites |
| Fluxos de publicação, admissão, transporte e instalação cobertos | `io-recovery.json` |

Próxima wave: **W35 — segredos e privacidade da proveniência**.
