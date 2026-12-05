# W26 — Contrato e fechamento da cápsula

**Implementação:** `tools/capsule_contract.py`  
**Testes:** `tests/campaign/test_capsule_contract.py`

## Contêiner

Uma cápsula é um diretório com:

```
manifest.json
blobs/sha256/<digest>
signatures/            (opcional, W27)
```

`basm-capsule-manifest-v1` é JSON canônico. Cada membro tem `id`, `role`,
`path`, `sha256`, `size` e `format`. O caminho é sempre
`blobs/sha256/<digest>`; caminhos de produtor, absolutos e traversal não são
resolvidos.

Papéis:

- exatamente um `executable`, formato `elf64-executable`;
- zero ou mais `resource`;
- no máximo um `configuration` (por convenção, id `configuration`);
- zero ou mais `chain-evidence`.

`dependencies` lista IDs obrigatórios do consumidor. `metadata` é limitado a
pairs string/string. O contrato do consumidor declara:

```json
{
  "runtime": "linux-x86_64-static",
  "entry_symbol": "_start",
  "isolation": "none",
  "network": "none",
  "filesystem": "none"
}
```

Não há campo que declare sandbox, isolamento ou execução segura.

## Fechamento

`verify_capsule` confere:

- manifesto canônico, campos fechados, IDs ordenados e dependências válidas;
- exatamente um executável;
- conjunto de blobs exatamente igual ao declarado;
- cada blob por `PackagePaths`: caminho, digest, tamanho, arquivo regular,
  sem symlink e sem hardlink ambíguo;
- ausência de arquivos/diretórios não declarados;
- identidade `capsule_digest` com separação de domínio.

O resultado declara `execution_verified:false` e
`confinement_verified:false`.

## Construção

`build_capsule` recebe apenas os arquivos explicitamente selecionados. Um
segredo ao lado de um recurso não entra na cápsula. A W27 adiciona assinatura,
empacotamento e transporte; a W28 valida o significado das evidências de
cadeia.

## Limites

- A cápsula não contém loader e não executa o binário.
- O runtime declarado é uma obrigação do consumidor, não uma sondagem do
  ambiente.
- A W26 valida conteúdo e fechamento; a W28 valida os vínculos de derivação
  e as assinaturas.
- Não há suporte a arquivos especiais, symlinks, hardlinks ou blobs
  adicionais.
