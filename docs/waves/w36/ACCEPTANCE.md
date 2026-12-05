# W36 — Registro de aceite

**Resultado: ACEITA** no escopo de UX de inspeção e decisão.

| Critério | Evidência |
|---|---|
| Integridade, signatário, política, propriedades e execução distinguidos | `decision-separates-integrity-signer-policy`, `receipt-scope-is-explicit`, `post-link-execution-boundary` |
| Ajuda e receitas curtas | `cookbook.md`, `basm-help`, `contract-describe` |
| Espaços, hífens, saídas estruturadas e falhas validados | `hyphen-source`, `hyphen-policy-paths`, `bad-elf-error`, `missing-*-error` |
| Opções existentes preservadas e novidades opcionais | `test_cli`, `no-auxiliary-tools`, `product-flow` |
| Falhas sem traceback | `ux_check` verifica stderr |

Próxima wave: **W37 — empacotamento e reprodução por terceiros**.
