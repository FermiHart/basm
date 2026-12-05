# W15 — Avaliador e decisões determinísticas

**Implementação:** extensões de `tools/portable_policy.py`  
**Testes:** `tests/campaign/test_portable_evaluator.py`

## Determinismo

- A ordem das verificações é fixa.
- Chaves ativas são ordenadas por `(papel,key_id)` antes de tentar
  autorização.
- Membros extras são ordenados antes de entrar nos motivos.
- O resultado inclui `decision_digest`, calculado sobre o JSON canônico da
  decisão sem esse campo.
- Mesmos pacote, política, âncoras e `now` produzem a mesma decisão e o mesmo
  digest.

## Saídas

- JSON estruturado (`--format json`, padrão) com `checks`, `reasons`,
  `policy.digest`, `anchors_digest` e `decision_digest`.
- Texto humano (`--format text`) com decisão, identidades, checks e motivos.

## Semântica de saída

| Código | Significado |
|---:|---|
| 0 | `admit` |
| 1 | `reject` por requisito não satisfeito |
| 2 | erro de uso/ferramenta/política inválida |

Uma falha de ferramenta ou requisito não comprovado nunca vira `admit`.

## Falhas controladas

- Âncora de ferramenta ausente ou divergente: `reject`.
- Membro de ferramenta ausente: `reject`.
- Política inválida: erro controlado, sem traceback.
- Propriedade de análise não implementada: `reject`.

## Limites

- A análise de propriedades ainda não é executada; isso é tratado na W16/W17
  para o publicador e nas waves de análise correspondentes.
- O digest da decisão identifica o resultado, mas não o autentica; assinatura
  de decisões pertence à W17.
