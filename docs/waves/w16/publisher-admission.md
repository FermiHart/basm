# W16 — Admissão no publicador existente

**Implementação:** extensões de `tools/publish_generation.py`  
**Testes:** `tests/campaign/test_publisher_policy.py`

## Uso opcional

```sh
python3.11 tools/publish_generation.py publish \
  --basm build/host/basm --root /generation-root \
  --source fonte.basm --include /includes --define VALUE=7 \
  --sign seed --trusted-key chave-publica \
  --policy politica.json --anchors anchors.json \
  --portable-package /pacote-portatil
```

`--policy`, `--anchors` e `--portable-package` são obrigatórios em conjunto
quando a admissão por política é usada. Sem eles, o publicador mantém o
comportamento antigo.

## Verificações

- A política é avaliada sobre o pacote portátil fornecido.
- O objeto do pacote precisa ser byte-idêntico ao objeto da geração.
- A prova da geração continua sendo verificada pelo Basm, e o objeto do pacote
  é verificado pela W06; assim a prova da geração e a do pacote ficam ligadas ao
  mesmo objeto.
- Se a política exige contratos/targets/checkers/análise, a geração precisa ter
  `contract_result`; não basta o pacote declarar análise.
- A avaliação ocorre antes de `current.json` ser substituído.
- Em recusa, o staging é removido e a geração anterior permanece selecionada.
- Na verificação, o resultado inclui `policy_decision` sem alterar o schema
  `basm-generation-v1`.

## Limites

- O pacote portátil é uma entrada adicional do consumidor; o publicador não
  tenta adivinhar defines/includes do fonte para construí-lo.
- A prova do pacote pode ter caminhos diferentes da prova da geração, desde que
  o objeto e as obrigações de política coincidam.
- A análise de contrato continua sendo executada pelo checker existente quando
  `--contract` é usado; a política não a substitui.
