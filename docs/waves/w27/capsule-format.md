# W27 — Empacotamento e evidência da cápsula

**Implementação:** `tools/capsule.py`  
**Testes:** `tests/campaign/test_capsule_package.py`

## Construção verificada

`build_verified_capsule` só cria a cápsula depois de:

1. verificar o fechamento W22 e seus arquivos;
2. verificar a evidência W23 e o executável;
3. reexecutar a W24 e comparar com o resultado W24 fornecido;
4. se houver resultado W25, reexecutar a análise da imagem final e comparar
   com o resultado fornecido;
5. montar o manifesto e os blobs.

A cápsula inclui executável, recursos/configuração declarados e evidências de
cadeia: fechamento, mapa, linker, entradas do link, evidência W23, resultado
W24 e, opcionalmente, resultado W25. Pacotes de objeto W20 continuam sendo
transportados separadamente para a W28.

## Assinatura

`sign_capsule` verifica o fechamento e assina com papel explícito (`packager`
por padrão). O payload inclui `capsule_digest`, papel, key id e chave pública.
A assinatura é um envelope canônico em `signatures/<role>-<keyid>.json`.
`verify_signature` exige exatamente uma assinatura válida do papel esperado,
feita por uma chave ativa no cofre de âncoras. Uma assinatura de `producer`
não satisfaz `packager`.

## Transporte

`pack_capsule` exige ao menos uma assinatura e produz um `.tar.gz`
determinístico com prefixo `basm-capsule` e sidecar `.sha256`:

- entradas ordenadas, uid/gid zero, modos normalizados e `epoch`;
- somente manifesto, blobs declarados e assinaturas;
- publicação do par archive/checksum com rollback do par anterior.

`unpack_capsule` confere checksum, membros, caminhos, links, duplicatas e
limites antes de extrair em staging. Só promove o diretório após verificar o
fechamento e, quando âncoras são fornecidas, a assinatura. Destino existente
não é alterado.

## CLI

```sh
python3.11 tools/capsule.py build \
  --out /tmp/capsule --executable programa \
  --closure closure.json --base-dir /tmp/trabalho \
  --evidence executable-evidence.json --anchors anchors.json \
  --post-link-result post-link.json \
  --final-contract-result final-contract.json \
  --contract contracts/max_u64.json \
  --target contracts/target-base.json \
  --object-receipt object-result.json \
  --resource resource=resource.txt --config config.json

python3.11 tools/capsule.py sign --capsule /tmp/capsule \
  --anchors anchors.json --key packager.seed --role packager
python3.11 tools/capsule.py verify --capsule /tmp/capsule \
  --anchors anchors.json --role packager
python3.11 tools/capsule.py pack --capsule /tmp/capsule \
  --out /tmp/capsule.tar.gz --epoch 0
python3.11 tools/capsule.py unpack --archive /tmp/capsule.tar.gz \
  --out /tmp/offline --anchors anchors.json --role packager
```

## Limites

- A cápsula não é executada e não prova isolamento de runtime.
- Arquivos não declarados e segredos ao lado das entradas não são incluídos.
- A identidade do archive depende do `epoch`; o manifesto não depende de
  compressão.
- A W28 deve revalidar os pacotes de objeto e os vínculos de derivação; o
  recibo de cápsula não substitui revalidação.
