# W26 — Registro de aceite

**Resultado: ACEITA** no escopo de contrato e fechamento da cápsula.

| Critério | Evidência |
|---|---|
| Executável, recursos, dependências e metadata definidos | `capsule-contract.md`, `test_dependencies_and_consumer_are_explicit` |
| Identidade e obrigações do consumidor explícitas | `consumer`, `metadata`, `dependencies` |
| Pacote verificável distinto de garantias de loader/ambiente | `execution_verified:false`, `confinement_verified:false` |
| Limites e resolução segura, sem formato/isolamento presumido | `verify_capsule`, `test_symlink_and_hardlink_aliases_are_rejected`, `test_manifest_mutations_are_rejected` |
| Remoção, adição e alteração de membros detectadas | `test_removed_altered_and_undeclared_files_are_rejected` |
| Segredos não declarados não entram | `test_build_verify_and_move` |

Próxima wave: **W27 — empacotamento e evidência da cápsula**.
