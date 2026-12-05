# W30 — Checkpoint local da cadeia de artefatos

**Implementação:** `tools/chain_checkpoint.py`  
**Testes:** `tests/campaign/test_chain_checkpoint.py`

## Fluxo reproduzido

O checkpoint constrói, em um diretório de trabalho limpo:

1. o produto W20, com produtor, transporte, consumidor, política e recibo;
2. dois objetos com attestation v4 e pacotes W20;
3. ligação host-ld com script explícito, objeto direto e membro de arquivo;
4. evidência W23 assinada pelo papel `linker`;
5. verificação pós-link W24;
6. contrato W25 sobre a função `helper` nos bytes finais, com preservação do
   recibo ET_REL;
7. cápsula W27 assinada pelo papel `packager`;
8. verificação completa W28;
9. admissão W29 e execução host dos bytes exatos.

A imagem contém `_start`, que chama `helper` e termina com status 0. Somente
essa fixture benigna é executada, via `memfd`, com `sandbox:"none"`.

## Reprodução

O teste executa o checkpoint duas vezes no mesmo caminho limpo e compara o
relatório completo. Além disso, a cápsula e os pacotes são copiados para duas
réplicas; decisão, cápsula, executável e execução são comparados. O mapa do
linker é normalizado para o caminho final e o archive usa `ar` determinístico.

## Recusas consolidadas

| Caso | Resultado |
|---|---|
| `link-input-tamper` | Recusa do fechamento W22 |
| `executable-evidence-tamper` | Recusa da evidência W23 |
| `capsule-executable-tamper` | Recusa do fechamento da cápsula |
| `capsule-member-removed` | Recusa por membro ausente |
| `wrong-role` | Recusa por papel de executável incorreto |
| `wrong-admission-identity` | Recusa antes de `_run_memfd` |
| `graph-cycle` | Recusa do grafo de derivação |

## Evidência

`evidence/checkpoint.json` contém:

- digests do produto W20, fechamento, evidência, executável, cápsula e
  decisão;
- `code_sha256` da função final;
- resultado da execução host benigna;
- réplicas e casos negativos;
- hashes de `basm` e `ld`, versão de Python/plataforma;
- lanes: host `PASS`; BearLinker, soberana e Beyond/guest
  `UNAVAILABLE`.

## Limites

- O checkpoint é local e não publica nada.
- `payload_execution` é `reviewed-host-fixture-only`.
- Não há qualificação de loader, isolamento, execução guest ou correção
  funcional.
- A execução usa `memfd` e não prova confinamento.
- As evidências W21–W29 continuam sendo a referência detalhada de cada
  etapa.
