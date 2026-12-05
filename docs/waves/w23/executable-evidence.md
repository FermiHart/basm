# W23 — Evidência do executável final

**Implementação:** `tools/executable_evidence.py`  
**Testes:** `tests/campaign/test_executable_evidence.py`

## Conteúdo

`basm-executable-evidence-v1` é JSON canônico assinado e contém:

- o fechamento `basm-link-closure-v1` completo e seu SHA-256;
- identidade do linker;
- cada objeto direto e membro de arquivo efetivamente usado, com SHA-256,
  tamanho e o digest do pacote portátil que o admitiu;
- os pacotes e signatários autorizados;
- SHA-256 e tamanho da imagem final;
- escopo: fechamento de entradas, admissão de objetos e identidade da imagem
  final;
- propriedades não verificadas: execução, confinamento, re-link e correção
  funcional;
- assinatura Ed25519 de um papel autorizado externamente.

Não há promoção de saída parcial: a evidência só é criada a partir de um
fechamento válido, com seus arquivos reconferidos por `verify_closure`, e de
pacotes de objeto autorizados. Se um objeto direto ou membro de arquivo usado
pelo linker não tiver pacote correspondente, a criação falha. A assinatura
também vincula papel, chave pública e key id do signatário.

## Comandos

```sh
python3.11 tools/executable_evidence.py create \
  --closure closure.json --base-dir /tmp/trabalho \
  --anchors anchors.json --signing-key producer.seed \
  --object-package main-package --object-package helper-package \
  --out executable-evidence.json

python3.11 tools/executable_evidence.py verify \
  --evidence executable-evidence.json --base-dir /tmp/trabalho \
  --anchors anchors.json \
  --expected-executable-digest <digest> \
  --expected-closure-digest <digest>
```

`--executable` permite verificar uma imagem relocada. `--check-inputs` também
reconfer e os arquivos capturados no fechamento, quando disponíveis. Sem essa
opção, a verificação usa o fechamento autenticado e os bytes da imagem final,
sem reexecutar o linker.

## Verificação

1. Valida a estrutura e o digest do fechamento embutido.
2. Verifica a assinatura e a autoridade do signatário nas âncoras externas.
3. Confere os digests esperados opcionais.
4. Confere os bytes e o tamanho da imagem final.
5. Com `--check-inputs`, reconfer e linker, objetos, arquivos, scripts e mapa
   capturados.

`admission_revalidated:false` e `execution_verified:false` deixam explícito
que o resultado não substitui revalidação nem prova execução.

## Limites

- A transformação de link não é reexecutada; a W24 verifica a estrutura da
  imagem final e a W25 reavalia propriedades locais.
- Pacotes de objetos são verificados na criação; a verificação da cadeia
  completa na W28 pode revalidá-los.
- Membros de arquivos `ar` finos não são expandidos.
- Objetos do sistema sem pacote portátil correspondente são recusados neste
  recorte, em vez de receber admissão implícita.
- Não há promessa de correção funcional, isolamento ou confinamento.
