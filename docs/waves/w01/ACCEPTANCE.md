# W01 — Registro de aceite

**Resultado: ACEITA** no escopo host/inventário.

## Critérios do roadmap

| Critério | Evidência |
|---|---|
| Inventariar assembler, `elftool`, checker, publicador e consumidores Beyond | `evidence-formats.md`, `toolchains-consumers.md` |
| Reconciliar comandos documentados com arquivos presentes | `cli-contract.md`, seção 10 |
| Fixar comportamento a preservar, gates por lane e fronteira opcional | `cli-contract.md`, `toolchains-consumers.md`, `gates-baseline.md` |
| Registrar falhas e gates não executados sem convertê-los em sucesso | `gates-baseline.md`, `evidence/` |

## Baseline

- HEAD: `9f999aeed57f14f4601acc0637eba5577a2f55d1`
- Host: 24/24 suítes PASS com Python 3.11.18.
- Gates focais: contratos 32, política de versão 6, revisão 7/38,
  `elftool attest` PASS.
- Sovereign, Beyond e lab: **UNAVAILABLE/UNRUN**, com motivos e hashes
  registrados.
- Falhas legadas opcionais: preservadas em `gates-baseline.md` e
  `evidence/optional/`; triagem obrigatória antes de alegações amplas de
  paridade nas W08/W31/W38.

## Limites

Esta aceitação não qualifica build soberano, boot Beyond, guest, hardware,
compatibilidade NASM completa ou segurança de execução. Ela estabelece a
baseline de contratos e evidências para a W02.
