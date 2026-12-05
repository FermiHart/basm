# W40 — Registro de aceite

**Resultado: ACEITA** como candidato integrado local.

| Critério | Evidência |
|---|---|
| Waves 01–39 aceitas somente com evidências correspondentes | `waves.accepted:39`, `waves.gaps:[]`, auditoria de `evidence/` |
| Fluxo integrado preserva montagem simples e análises opcionais | `ordinary_assembly`, `product`, `chain`, `final-candidate.json` |
| Revisão e hashes locais fixados | `evidence/revision.json`, `binaries`, `revision.source_digest` |
| Limitações e pendências registradas | `lanes`, `limitations`, W38/W39 |
| Publicação remota pausada até liberação explícita | `remote_publication:false` |

Próxima etapa: liberação explícita do usuário para qualquer publicação
remota.
