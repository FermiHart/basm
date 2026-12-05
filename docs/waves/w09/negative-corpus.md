# W09 — Corpus negativo da atestação portátil

**Testes:** `tests/campaign/test_portable_negative.py`  
**Relatório:** `evidence/negative-corpus.json`

O corpus exercita 46 casos em oito grupos. Cada caso exige recusa controlada,
sem traceback, crash, bloqueio ou promoção de artefato parcial.

## Cobertura

- Manifesto: truncamento, UTF-8 inválido, whitespace não canônico, float,
  chaves duplicadas, JSON profundo, tamanho excessivo.
- Schema/membros: campos desconhecidos, versão/schema inválido, IDs duplicados,
  ordenação, papel desconhecido, caminho/digest/tamanho inválidos,
  `required:false` indevido, membro obrigatório ausente e dependência extra.
- Relações: duplicidade, tipo desconhecido, papéis incompatíveis e ciclo.
- Resolução: symlink, FIFO e hardlink.
- Assinaturas: campo desconhecido, algoritmo inválido, key-id divergente,
  assinatura inválida e envelope duplicado.
- Fechamento: v2 recusado, prova truncada, NUL e campo duplicado.
- Transporte: truncamento, manifesto ausente, prefixo errado, membro
  duplicado, traversal, symlink, FIFO, membro extra e checksum divergente.
- CLI: recusas sem traceback.

## Correções motivadas pelo corpus

- `parse_v4_proof` agora recusa NUL, ausência de LF final e trailer de
  assinatura não final.
- JSON com profundidade excessiva vira `ClosureError`, não `RecursionError`.
- A verificação de ciclos do grafo usa ordenação topológica iterativa, sem
  estourar a pilha Python.
- Arquivos de assinatura não-JSON e envelopes inválidos são recusados.

## Resultado

- 8 testes, 46 casos, 0 falhas, 0 erros.
- O relatório JSON preserva a lista de casos e o resultado agregado.
- O runner standalone executa o corpus como `portable-negative`.
