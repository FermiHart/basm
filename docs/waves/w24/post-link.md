# W24 — Verificação independente pós-link

**Implementação:** `tools/elf_image.py`, `tools/post_link.py`  
**Testes:** `tests/campaign/test_post_link.py`

## Verificação estrutural

O leitor independente, sem `readelf`, aceita somente ELF64 little-endian
x86-64 `ET_EXEC`/`ET_DYN` e confere:

- cabeçalhos, tamanhos e numeração não estendida;
- ranges de segmentos e seções dentro do arquivo;
- segmentos `PT_LOAD` com `filesz <= memsz`, alinhamento e ranges limitados;
- ausência de segmento gravável+executável;
- `PT_GNU_STACK` único e não executável;
- entrypoint em segmento executável e file-backed para `ET_EXEC`;
- tabelas de símbolos e strings dentro dos limites;
- bytes não nulos fora dos ranges declarados;
- limites de 64 MiB de imagem, 4096 seções, 1024 segmentos e 65536 símbolos.

O resultado inclui tipo, entrypoint, segmentos, permissões, seções, símbolos,
`entry_verified`, `permissions_verified` e `ranges_verified`.
`execution_verified:false` e `functional_result:NOT_CHECKED` são sempre
explícitos.

## Vínculo com a derivação

Sem `--evidence`, o resultado é `structural-only` e não afirma proveniência.
Com `--evidence`, `--closure`, `--base-dir` e `--anchors`:

1. re-verifica o fechamento W22 e seus arquivos capturados;
2. confere que o fechamento é o mesmo autenticado pela evidência W23;
3. verifica a assinatura e as identidades da evidência;
4. confere que o SHA-256 da imagem é o da imagem final registrada;
5. retorna `mode: evidence-bound` e `derivation_verified:true`.

Uma imagem válida substituída por outra também válida estruturalmente é
recusada pelo digest da evidência.

## CLI

```sh
python3.11 tools/post_link.py verify --image programa

python3.11 tools/post_link.py verify \
  --image programa \
  --evidence executable-evidence.json \
  --closure closure.json \
  --base-dir /tmp/trabalho --anchors anchors.json \
  --expected-image-digest <digest>
```

## Limites

- O parser não valida semântica dinâmica, relocations de runtime ou o loader.
- `ET_DYN` pode ser estruturalmente lido, mas a análise de propriedades
  continua limitada ao recorte da W25.
- Validação estrutural não é prova de segurança de memória ou correção
  funcional.
- O payload não é executado.
