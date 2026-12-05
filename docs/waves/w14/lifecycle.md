# W14 — Identidade da política e ciclo de vida das chaves

**Implementação:** extensões em `tools/portable_policy.py`  
**Testes:** `tests/campaign/test_portable_lifecycle.py`

## Identidade fixada

Toda decisão retorna:

- `policy.digest`: SHA-256 do documento de política canônico;
- `anchors_digest`: SHA-256 do cofre de âncoras canônico;
- `now`: instante externo usado, quando fornecido.

O consumidor pode passar `expected_policy_digest` e
`expected_anchor_digest`. Uma troca de política, checker ou âncora muda esses
identificadores e invalida recibos/decisões anteriores.

## Validade temporal

- Chaves e artefatos podem declarar `not_before` e `not_after`.
- Se qualquer limite temporal for usado, o chamador deve fornecer `now`.
  Não há relógio de rede ou suposição implícita.
- Sem `now`, entradas com limites temporais ficam inativas.
- `validity` na política define o intervalo em que a política pode ser usada.
- Fora do intervalo, ou sem `now`, a política não admite.

## Rotação e revogação

- Uma chave antiga pode expirar (`not_after`) enquanto uma nova entra em vigor
  (`not_before`).
- Uma assinatura válida de chave revogada/expirada não satisfaz a política.
- O mesmo pacote pode ser aceito antes da rotação e recusado depois, conforme a
  âncora ativa no instante explícito.
- `status: revoked` ou `revoked:true` desativa a entrada.

## Limites

- `now` é uma entrada confiável do chamador; a W14 não obtém tempo de fonte
  externa.
- A política não implementa frescor de geração/rollback; isso pertence à W18.
- A detecção de troca depende de o consumidor comparar os digests retornados
  com os valores que ele fixou externamente.
