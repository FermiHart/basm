# W01 — Contrato de evolução e consumidores

Estado: **ACEITA** — ver `ACCEPTANCE.md`

## Entrega observável

Inventário da CLI, funções, formatos, toolchains e consumidores atuais, com contrato de compatibilidade e baseline identificada.

## Critérios de aceitação

- Mapear assembler, elftool, checker de contratos, publicador de gerações e consumidores Beyond; reconciliar comandos documentados com arquivos presentes.
- Fixar o comportamento a preservar, os gates por lane e a fronteira opcional das novidades; registrar falhas e gates não executados sem convertê-los em sucesso.

## Evidências desta wave

- `cli-contract.md` — inventário da CLI e comportamento a preservar.
- `evidence-formats.md` — formatos, ferramentas e contratos de evidência.
- `toolchains-consumers.md` — lanes, consumidores e dependências externas.
- `gates-baseline.md` — comandos, hashes e matriz de qualificação.

## Resultado

Aceita no escopo host/inventário. A W02 pode iniciar; os limites e gates indisponíveis permanecem registrados.
