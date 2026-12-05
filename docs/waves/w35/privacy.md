# W35 — Segredos e privacidade da proveniência

**Implementação:** `tools/privacy_audit.py`  
**Testes:** `tests/campaign/test_privacy_audit.py`

## Sentinelas

A auditoria cria, em um workspace temporário:

- seed privada sintética e sua forma hexadecimal;
- segredo não consumido;
- caminhos de fonte/include/saída com sentinela;
- `BASM_DDC_COMPILER_PATH` e `BASM_DDC_COMPILER_HASH` com sentinela.

Ela executa montagem v4 com assinatura, fechamento, assinatura de pacote,
transporte, política, recibo e demo. Em seguida procura as sentinelas nos
metadados, membros, nomes do archive, decisões, recibos e diagnósticos.

## O que é verificado

- Seed e segredo não consumido não entram no pacote.
- Nomes de membros do archive não contêm caminhos privados.
- Novos manifestos, assinaturas, decisões e recibos não contêm as sentinelas
  de caminho/DDC.
- O segredo não consumido permanece fora da seleção.
- O demo remove a seed sintética e registra `synthetic_seed_removed`.
- `test_portable_verify` e `test_portable_transport` continuam passando.

## Bytes opacos preservados

Três tipos de conteúdo legado/declarado são preservados e verificados:

| Conteúdo | Motivo |
|---|---|
| Attestation v4 | Caminhos de fonte/saída/dependências fazem parte dos bytes assinados; reescrevê-los quebraria a prova |
| Configuração declarada | `include_paths` e defines são parte do compromisso de configuração |
| Objeto ELF | A tabela de símbolos pode conter o caminho de fonte; alterar os bytes mudaria o artefato e a prova |

Esses membros são conferidos por hash contra os arquivos originais, mas não
são reescritos para remover caminhos. A auditoria diferencia esses bytes
opacos dos novos metadados.

## DDC e logs

O `check_standalone.py` remove `BASM_DDC_COMPILER_PATH` e
`BASM_DDC_COMPILER_HASH` do ambiente dos filhos. A evidência W35 executa o
gate com sentinelas DDC e procura essas strings no relatório e nos logs
exportados. Logs brutos locais podem conter caminhos do workspace; os
relatórios públicos da W35 usam identificadores e hashes, não os caminhos
privados.

## Proveniência e chaves

- `NOTICE` e `REUSE.toml` preservam a linhagem da implementação Ed25519.
- As chaves da auditoria são `synthetic-test-only`; `release_identity:false`.
- Nenhuma chave sintética é promovida a identidade oficial de release.
- `payload_execution:false`.

## Limites

- A auditoria cobre os fluxos exportados testados; não prova ausência de
  vazamento em todo log histórico.
- Evidências antigas podem conter caminhos absolutos do workspace; não são
  reescritas para preservar sua integridade histórica.
- A prova v4 e o objeto são opacos por contrato; remover caminhos deles é
  uma decisão de formato futura, não uma mudança silenciosa.
