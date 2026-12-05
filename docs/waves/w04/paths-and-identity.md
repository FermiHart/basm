# W04 — Identidades e resolução de caminhos portáveis

**Implementação:** `tools/portable_evidence.py`  
**Testes:** `tests/campaign/test_portable_paths.py`

A resolução usa exclusivamente o namespace `blobs/sha256/<digest>` sob a raiz
escolhida pelo consumidor. Ela não consulta caminhos do produtor.

## Regras implementadas

- Raiz deve ser um diretório real, não symlink.
- Componentes de diretório do blob não podem ser symlinks.
- O arquivo final deve ser regular, com `st_nlink == 1`.
- `O_NOFOLLOW|O_NONBLOCK` e `fstat` evitam bloqueio em FIFO e substituições
  entre inspeção e abertura.
- Caminho deve ser exatamente `blobs/sha256/<sha256>` e terminar no digest
  declarado.
- Rejeita absoluto, `..`, `.`, barras vazias/duplicadas, barra invertida, NUL,
  componentes extras e digest inválido.
- Tamanho e SHA-256 são recomputados dos bytes abertos.
- IDs duplicados e inodes compartilhados por caminhos distintos são recusados.
- O mesmo blob pode servir a mais de um ID lógico.
- Raízes com espaços, colchetes e Unicode funcionam; mover a raiz não altera a
  identidade dos bytes.
- Bytes de provas legadas são preservados sem reescrita de caminhos.

## Limites

- A API recebe registros `Member`; o parser completo do manifesto v1 será
  integrado nas waves seguintes.
- A proteção contra substituição concorrente de diretórios após a resolução
  não é prometida.
- A resolução não autentica o conteúdo; W05/W06 farão fechamento, política e
  assinaturas.
