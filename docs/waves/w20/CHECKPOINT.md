# W20 — Checkpoint local do primeiro produto útil

## Escopo consolidado

| Bloco | Waves | Resultado |
|---|---|---|
| B1 — Atestação portátil | W01–W10 | Contrato, resolução, fechamento, verificação offline, transporte, migração, negativos e checkpoint |
| B2 — Confiança e política | W11–W19 | Âncoras, política, ciclo de vida, avaliador, publicador, recibos, frescor/rollback e campanha negativa |
| Marco | W20 | Fluxo produtor→consumidor reproduzível, com recusas e limites |

## Evidências principais

- W10: `docs/waves/w10/evidence/checkpoint.json` — produção/consumo offline,
  compatibilidade legada e negativos.
- W19: `docs/waves/w19/evidence/negative-campaign.json` — 18 casos de
  confiança/política e controles do fluxo normal.
- W20: `docs/waves/w20/evidence/product-flow.json` — decisão, recibo,
  identidades e recusas do fluxo integrado.
- W20: `docs/waves/w20/evidence/checkpoint.json` — checkpoint W10 reproduzido
  durante o marco.
- Gate: `docs/waves/w20/evidence/make-check.log` — suítes standalone.

## Propriedades demonstradas

1. O consumidor recebe apenas o archive e seu checksum, em uma raiz distinta.
2. A extração só promove um pacote completo e verificado.
3. A mesma identidade de pacote é preservada no transporte.
4. Âncoras e política são escolhidas pelo consumidor.
5. A decisão é determinística e vinculada a política, âncoras e pacote.
6. O recibo de admissão é verificado sem substituir revalidação.
7. Papel não autorizado, adulteração de pacote e transporte são recusados.
8. O fluxo normal sem política continua funcionando.

## Limites honestos

- O verificador portátil não executa payload nem reexecuta análise.
- `expanded_sha256` permanece `recorded_not_rederived`.
- A exigência de análise de contrato não é fingida; propriedades ainda não
  implementadas continuam em recusa.
- Frescor depende de estado externo; rollback do próprio estado exige piso de
  sequência ou digest obtido por canal confiável.
- O lock de frescor é local (`flock`), sem promessa para hosts ou filesystems
  de rede.
- Build soberano e integração Beyond/AP/lab permanecem indisponíveis neste
  workspace por toolchain/corpus ausentes; nada foi promovido a sucesso.
- A cadeia objeto→executável→cápsula pertence às waves W21–W30.
- Não houve push, tag ou release.

## Reprodução

```sh
/usr/bin/python3.11 tests/campaign/test_product_flow.py
make check PYTHON=/usr/bin/python3.11
```
