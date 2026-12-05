# W17 — Recibos auditáveis de decisão

**Implementação:** extensões de `tools/portable_policy.py`  
**Testes:** `tests/campaign/test_portable_receipts.py`

## Conteúdo

Um recibo `basm-admission-receipt-v1` é canônico e contém:

- a decisão `basm-admission-decision-v1` completa, com `checks`, `reasons` e
  `decision_digest`;
- identidade do pacote, objeto e prova;
- identidade da política e do cofre de âncoras;
- identidade da ferramenta;
- vínculos de `contract`, `target`, `checker` e, quando houver, `receipt` de
  análise;
- escopo `integrity`, `signature`, `admission-policy`;
- propriedades não verificadas: execução, confinamento de runtime e
  rederivação da fonte expandida;
- `now`, quando usado, e assinatura Ed25519 do recibo.

Antes de assinar, `create_receipt` reproduz a decisão com a política, âncoras e
pacote fornecidos. Não é possível combinar uma decisão admitida de um pacote
com outro pacote, política ou cofre.

## Verificação

`verify_receipt` confere:

1. estrutura e digest da decisão embutida;
2. correspondência entre as identidades do recibo e as da decisão;
3. assinatura Ed25519 e papel do signatário;
4. autorização do signatário nas âncoras externas, inclusive validade
   temporal quando `now` é fornecido;
5. política, âncoras, pacote e papel esperados opcionalmente fixados pelo
   consumidor.

O resultado declara `admission_revalidated: false`. Um recibo autêntico não
substitui uma nova avaliação do pacote nem prova execução ou confinamento.

## CLI

```sh
python3.11 tools/portable_policy.py receipt-create \
  --package /pacote --policy politica.json --anchors anchors.json \
  --seed chave.seed --role admission --out recibo.json

python3.11 tools/portable_policy.py receipt-verify \
  --receipt recibo.json --anchors anchors.json \
  --expected-policy-digest <digest> \
  --expected-anchor-digest <digest> \
  --expected-package-digest <digest> --role admission
```

`receipt-create` sai com 1 e não cria recibo quando a avaliação é recusada.
`receipt-verify` sai com 0 para recibo válido, 1 para recibo/autoridade
inválidos e 2 para erro de entrada ou ferramenta.

## Limites

- O recibo não contém nem executa payload.
- A validade temporal depende de `now` explícito, como na W14.
- Frescor e proteção contra rollback pertencem à W18.
- O consumidor deve comparar as identidades retornadas com as que fixou e
  reexecutar a admissão quando exigir estado atual do pacote.
