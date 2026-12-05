# W25 — Contratos sobre os bytes finais

**Implementação:** `tools/final_contract.py` e modo `--image` de
`tools/contract_check.py`  
**Testes:** `tests/campaign/test_final_contract.py`

## Reanálise

O modelo fechado `x86-64-sysv-leaf-v1` é reexecutado sobre os bytes da função
lidos da imagem final. A W25 não usa os bytes do objeto como substituto:

1. exige um resultado W24 `evidence-bound` para a mesma imagem;
2. exige imagem estática `ET_EXEC`, sem `PT_INTERP`/`PT_DYNAMIC`;
3. localiza um único `STT_FUNC` global pelo símbolo, sem fallback por
   endereço;
4. exige seção `ALLOC+EXEC` e não gravável, tamanho de 1 a 4096 bytes;
5. decodifica e analisa novamente os bytes finais;
6. emite `bearbasm-final-image-contract-result-v1` com imagem, função,
   endereço virtual, offset de arquivo, `code_sha256`, análise, precondições
   e limites.

`functional_result: NOT_CHECKED` e `execution: NOT_PERFORMED` permanecem
explícitos.

## Preservação do objeto

`--expect-object-receipt` recebe um recibo ET_REL gerado pelo mesmo checker e
compara:

- modelo/checker/inventário de instruções;
- contrato, target e fonte;
- nome e tamanho da função;
- `code_sha256` do objeto e da imagem final.

Se os bytes finais diferirem, o resultado é `OBJECT_BYTES_NOT_PRESERVED`. A
reanálise sozinha não é descrita como preservação. Recibos de um checker
anterior não são migrados silenciosamente.

## CLI

```sh
python3.11 tools/contract_check.py \
  --image programa \
  --post-link-result post-link.json \
  --contract contracts/max_u64.json \
  --target contracts/target-base.json \
  --source contracts/examples/max_u64.basm \
  --expect-object-receipt object-result.json
```

`--object` continua com o comportamento anterior. `--image` é mutuamente
exclusivo com `--object`, `--describe` e `--compare-contracts`.

## Falhas

- Imagem com identidade diferente do resultado W24: recusa.
- Símbolo removido ou ambíguo: recusa; não há busca por bytes prováveis.
- Função final alterada: reanálise falha ou preservação é recusada.
- Recibo de objeto de outro modelo/checker/contrato: recusa.
- Transformações dinâmicas, relocação de runtime e execução: fora do
  recorte.

## Limites

- A W25 não prova correção funcional, segurança de memória geral ou
  confinamento.
- O resultado W24 é uma entrada de identidade; a W28 deve reexecutar a W24
  em vez de confiar apenas no JSON armazenado.
- A preservação de bytes é exigida somente quando
  `--expect-object-receipt` é fornecido; a política da W28 pode torná-la
  obrigatória.
