# W37 — Empacotamento e reprodução por terceiros

**Implementação:** `tools/reproduce_package.py`, ajustes em
`tools/package.py`  
**Testes:** `tests/campaign/test_reproduce_package.py`

## Bloqueio resolvido

O pacote fonte recusava arquivos rastreados sob
`docs/waves/*/evidence/` (`.log`, `.stdout`, `.stderr`, corpora e fixtures).
Esses arquivos são evidência bruta local e podem conter caminhos privados.
A nova política:

- mantém os contratos e documentos das waves;
- exclui `docs/waves/*/evidence/` da distribuição fonte;
- registra os caminhos em `excluded_wave_evidence`;
- valida que o arquivo excluído é regular e não é symlink;
- não altera `excluded_published_artifacts`, que continua reservado aos
  pacotes publicados.

## Reprodução

O teste W37 executa:

1. duas construções do pacote fonte com `SOURCE_DATE_EPOCH=0` e compara
   archive/checksum;
2. duas construções do pacote binário host-diagnostic e compara
   archive/checksum;
3. validação de `MANIFEST.json`, `SHA256SUMS`, modos, hashes e ausência de
   evidências brutas/seeds;
4. extração do fonte em caminho com espaços e Unicode;
5. build da lane host em ambiente limpo, sem checkout Git;
6. comparação dos `source_inputs` do build com o manifesto;
7. `check_standalone.py` completo a partir da árvore extraída, com
   `BASM_PACKAGE_REPRO=1` para evitar recursão do teste W37;
8. extração do pacote binário, verificação de hashes e execução de
   `bin/basm` para produzir os bytes esperados;
9. suíte de instalação/remoção sintética (`test_packaging.py`).

## Plataformas

- Pacote binário: `linux-x86_64`, lane `host-diagnostic`.
- Instalação do candidato soberano: `UNAVAILABLE`; o instalador continua
  recusando a lane host-diagnostic por padrão.
- A suíte sintética de instalação/remoção valida journal, rollback,
  colisões e preservação de arquivos alheios, sem relabelar a lane host.

## Evidência

`evidence/reproduction.json` contém hashes e tamanhos dos pacotes, contagens
de arquivos, resultado do gate isolado, hashes do build e estado da
instalação. Caminhos temporários e privados não são necessários para
interpretar o relatório.

## Limites

- O pacote fonte não inclui evidências brutas; a reprodução do gate usa as
  suites e os contratos, não os logs históricos.
- O pacote binário host-diagnostic não é um release soberano.
- Nenhum pacote é publicado remotamente.
