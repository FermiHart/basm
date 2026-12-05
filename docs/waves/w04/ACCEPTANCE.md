# W04 — Registro de aceite

**Resultado: ACEITA** no escopo de resolução de caminhos.

| Critério | Evidência |
|---|---|
| Mesmo conjunto após mover a raiz, com espaços/nomes especiais | `test_move_root_preserves_content_identity_and_legacy_bytes` |
| Bytes de prova legada inalterados | Mesmo teste |
| Travessia, colisões e aliases recusados | `test_bad_paths_are_rejected`, `test_symlink_*`, `test_hardlink_alias_is_rejected`, `test_invalid_ids_and_roots_are_rejected` |
| Caminhos físicos do produtor sem autoridade | Namespace fixo `blobs/sha256/<digest>` e ausência de leitura de caminhos legados |
| Arquivos especiais e metadata divergente recusados | `test_size_digest_and_regular_file_are_checked` |

Próxima wave: **W05 — fechamento das entradas realmente consumidas**.
