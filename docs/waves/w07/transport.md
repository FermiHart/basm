# W07 — Transporte e publicação consistentes da evidência

**Implementação:** `tools/portable_transport.py`  
**Testes:** `tests/campaign/test_portable_transport.py`

## Comandos

```sh
python3.11 tools/portable_transport.py pack \
  --package /pacote --out evidencia.tar.gz \
  --trusted-key chave-publica --role producer

python3.11 tools/portable_transport.py unpack \
  --archive evidencia.tar.gz --out /destino \
  --trusted-key chave-publica --role producer
```

## Empacotamento

- Exige que o pacote passe pela verificação W06.
- Inclui somente `manifest.json`, blobs declarados no manifesto e envelopes de
  assinatura válidos.
- Arquivos extras na raiz ou blobs não referenciados não entram no arquivo.
- O tar usa prefixo `basm-evidence/`, caminhos ordenados, UID/GID zero,
  modos fixos e gzip `mtime=0`; duas execuções produzem os mesmos bytes.
- O arquivo e seu `.sha256` são publicados como par recuperável, com lock de
  diretório e rollback da publicação anterior.

## Extração

- Exige sidecar `.sha256` com o nome exato do arquivo.
- Recusa traversal, caminhos absolutos, barras invertidas, NUL, duplicatas,
  symlinks, hardlinks e arquivos especiais.
- Limita membros a 4096+64+8, arquivo individual a 1 GiB e expansão total a
  4 GiB.
- Extrai em staging com criação exclusiva, nunca sobrescrevendo o destino.
- Só promove o pacote depois que a verificação W06 retorna `admit`.
- Em falha, o staging é removido e o destino anterior permanece intacto.
- O pacote extraído mantém o mesmo `package_digest` e as mesmas autorizações.

## Limites

- O arquivo é carregado em memória durante o empacotamento; pacotes grandes
  devem respeitar os limites de W03 e a memória do consumidor.
- A atomicidade é a do par local arquivo/checksum e do rename do destino; não
  há garantia universal para queda de energia ou filesystem de rede.
- O transporte não escolhe política nem âncora; o consumidor continua
  responsável por `--trusted-key` e `--role`.
