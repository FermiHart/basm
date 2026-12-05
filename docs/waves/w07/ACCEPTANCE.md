# W07 — Registro de aceite

**Resultado: ACEITA** no escopo de transporte e publicação.

| Critério | Evidência |
|---|---|
| Entrega somente de membros declarados e assinaturas válidas | `test_pack_is_deterministic_and_excludes_undeclared_files` |
| Tamanhos/hashes verificados antes da seleção | `pack_package` chama W06; `test_tampered_package_cannot_be_packed` |
| Escrita/transporte incompleto recusado sem promover parcial | `test_checksum_mismatch_and_missing_sidecar_are_rejected`, `test_traversal_and_symlink_archives_are_rejected` |
| Geração anterior preservada em falha | `test_existing_destination_is_not_touched`, `test_failed_publication_preserves_previous_archive_pair` |
| Transporte determinístico | `test_pack_is_deterministic_and_excludes_undeclared_files` |
| Round-trip preserva identidade e autorização | `test_unpack_roundtrip_preserves_identity_and_authorization` |

Próxima wave: **W08 — migração e reprodutibilidade da portabilidade**.
