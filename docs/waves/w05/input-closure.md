# W05 — Fechamento das entradas realmente consumidas

**Implementação:** `tools/portable_closure.py`  
**Testes:** `tests/campaign/test_portable_closure.py`

O construtor parte de uma attestation v4 e dos artefatos do produtor, valida os
snapshots e grava um pacote portátil com manifesto canônico e blobs
content-addressed. O consumidor não usa os caminhos gravados na prova.

## Fluxo

```sh
python3.11 tools/portable_closure.py build \
  --proof proof.basmproof \
  --object output.o \
  --config configuration.json \
  --tool build/host/basm \
  --base-dir /workspace/do/produtor \
  --out /pacote/portatil
```

O diretório de saída deve estar vazio. O construtor:

1. Exige attestation v4 e valida o `dependency_root` dos registros.
2. Reconstrói `configuration_sha256` a partir da declaração JSON.
3. Confere objeto e ferramenta contra `output_sha256` e `tool_sha256`.
4. Lê cada dependência registrada, na ordem, e confere tamanho e SHA-256.
5. Copia somente fonte, includes, incbin, objeto, prova, ferramenta e
   configuração para `blobs/sha256/`.
6. Escreve `manifest.json` canônico com papéis e relações.
7. Reabre o pacote pelo resolvedor W04 antes de reportar sucesso.

## Declaração de configuração

```json
{
  "schema": "basm-configuration-v1",
  "policy": "basm-profile-v1",
  "profile": "public",
  "format": "elf64",
  "exec_mode": 0,
  "exec_pubkey": "00...00",
  "include_paths": ["/caminho/de/include"],
  "defines": [{"name": "VALUE", "value": "7"}]
}
```

A ordem de `include_paths` e `defines` é significativa porque participa do
compromisso da Basm. O construtor reproduz o hash binário
`basm-configuration-v1` e exige igualdade com o campo
`configuration_sha256` da prova.

## O que é rederivado

- `dependency_root` a partir dos registros de dependência;
- bytes, tamanhos e SHA-256 de fonte, includes e incbin;
- `output_sha256` do objeto;
- `tool_sha256` da ferramenta;
- `configuration_sha256` da declaração canônica.

O que permanece apenas registrado:

- `expanded_sha256`, até que um verificador reexecute o preprocessador;
- a veracidade semântica da configuração declarada além do compromisso;
- a relação entre o objeto e a execução de código.

## Exclusões e privacidade

- Seeds, chaves privadas, caches e arquivos não consumidos não são copiados.
- O diretório de saída deve estar vazio; nenhum arquivo extra é varrido para o
  pacote.
- A prova é transportada como bytes opacos; caminhos do produtor dentro dela
  não são usados pelo resolvedor.
- A ferramenta é copiada como membro de identidade; o consumidor ainda precisa
  ancorá-la externamente.

## Limites

- Exige attestation v4; v2/v3 não contêm o fechamento necessário.
- Caminhos de dependências devem ser UTF-8 válidos.
- Não reexecuta o preprocessador nem reconstrói a configuração a partir do
  fonte; a declaração deve corresponder ao compromisso v4.
- Não assina o pacote; confiança externa pertence à W06.
