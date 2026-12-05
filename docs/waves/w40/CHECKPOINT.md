# W40 — Checkpoint final do candidato integrado

## Escopo

O candidato integra:

- W01–W10: evidência portátil e checkpoint;
- W11–W20: confiança, política e primeiro produto útil;
- W21–W30: cadeia objeto→executável→cápsula e consumo controlado;
- W31–W39: integração, hostilidade, recursos, recuperação, privacidade, UX,
  reprodução, qualificação e revisão independente.

## Fluxos demonstrados

1. Montagem comum com `env -i PATH=/nonexistent`, sem Python/Perl/NASM/Bear,
   produzindo os bytes esperados.
2. Produto W20: pacote, transporte, política, âncoras e recibo do consumidor.
3. Cadeia W30: objetos, link, evidência, contrato final, cápsula, réplicas,
   recusas e execução benigna.
4. Gate completo com 60 suítes, incluindo W37–W39.
5. Qualificação W38 com ASan/UBSan e comparações independentes.
6. Revisão W39 com `blocking_defects: []` e
   `verdict: READY_WITH_LIMITATIONS`.

## Evidências

- `evidence/final-candidate.json`: relatório consolidado, waves, fluxos,
  lanes e limitações.
- `evidence/gate-checks.json`: gate completo.
- `evidence/revision.json`: revisão e hashes locais finais.
- `evidence/qualification.json` e `evidence/review.json`: cópias dos
  resultados W38/W39 quando executados com `--full`.
- `docs/waves/w38/evidence/qualification.json` e
  `docs/waves/w39/evidence/review.json`: evidências detalhadas.

## Limites e pendências

- Lanes soberana, BearLinker, Beyond/guest e AP/lab: `UNAVAILABLE`.
- LeakSanitizer: não executado (`detect_leaks=0`).
- Divergências legacy N05/N07 e diagnósticos W01: documentados como
  `legacy_optional`, sem promoção a sucesso.
- Execução host usa `memfd` e `sandbox:"none"`; não é confinamento.
- Pacote fonte exclui evidências brutas para evitar caminhos privados;
  contratos e suítes permanecem.
- Nenhum push, tag ou release foi feito. Publicação remota depende de
  liberação explícita do usuário.

## Reprodução

```sh
make check PYTHON=/usr/bin/python3.11
python3.11 tools/final_checkpoint.py --basm build/host/basm \
  --compat build/host/basm-compat --elftool build/host/elftool \
  --output /tmp/basm-final --full
```

O teste `tests/campaign/test_final_checkpoint.py` executa a versão leve do
checkpoint; a forma `--full` inclui gate, qualificação e revisão.
