# W08 — Matriz de compatibilidade e reprodutibilidade

**Testes:** `tests/campaign/test_portable_migration.py`

## 1. Fluxos antigos preservados

| Fluxo antigo | Comportamento após W02–W07 | Evidência |
|---|---|---|
| Montagem comum sem evidência | Inalterado; nenhum manifesto/prova implícito | `test_ordinary_assembly_has_no_implicit_evidence` |
| Attestation v2/v3/v4 no Basm | Continua legível e verificável; bytes não são reescritos | `test_legacy_proofs_stay_readable_and_unmodified` |
| `elftool attest` v2/v3 | Continua verificando com ferramenta ancorada | Mesmo teste |
| Exec-proof `.note.TinaProof` | Formato v2 preservado; não é promovido a prova de execução/portabilidade | Suíte `exec-proof-commitment` |
| `basm-generation-v1` | Publicador existente preservado; não vira pacote portátil automaticamente | Suítes `publication`, `portable-*` |
| Recibos de contrato | Continuam exigindo reanálise; não viram autoridade | Suíte de contratos |
| Cache rel8 | Formato e identidade preservados; caches não entram no pacote | Suíte `attestation-trust` e W05 |
| Build/pacote/instalação | Recibos e manifestos existentes preservados | Suíte `packaging` |
| Pacote portátil v1 | Novo fluxo explícito via `portable_closure.py`, `portable_verify.py` e `portable_transport.py` | Suítes `portable-*` |

## 2. Regras de migração

- Provas v2/v3/v4 legadas nunca são modificadas para parecer portáteis.
- O fechamento portátil exige v4; v2/v3 continuam nos verificadores legados.
- Um pacote v1 pode transportar uma prova v4 como membro opaco, mas a
  verificação portátil usa os membros e relações novas.
- Nenhuma prova v2/v3 é convertida automaticamente em v4.
- As ferramentas novas só alteram fluxos explicitamente selecionados; o
  assembler não cria evidência por conta própria.

## 3. Reprodutibilidade entre raízes

### Raízes relativas idênticas

Duas árvores com os mesmos caminhos relativos (`src/main.basm`,
`inc/inc.inc`, `inc/blob.bin`, `-I inc`) produzem:

- bytes de objeto idênticos;
- bytes de prova v4 idênticos;
- `package_digest` idêntico.

Isso é verificado por `test_relative_roots_are_reproducible`.

### Caminhos absolutos

Quando `-I` e a configuração usam caminhos absolutos diferentes:

- o objeto permanece byte-idêntico no fixture;
- a prova muda porque os caminhos de dependência e o
  `configuration_sha256` mudam;
- o `package_digest` muda legitimamente.

Isso é verificado por `test_absolute_include_path_changes_metadata_not_object`.
A diferença é de metadata/configuração, não de conteúdo de código.

### Outras fontes legítimas de diferença de identidade

- Caminho do fonte usado no ELF `STT_FILE`.
- Versão/build da ferramenta.
- Ordem de includes e defines.
- Perfil, formato, modo exec-proof e chave pública exec-proof.
- `SOURCE_DATE_EPOCH` e metadata de attestation.
- Bytes de fonte/includes/incbin, objeto ou prova.

## 4. Limites

- `expanded_sha256` continua `recorded_not_rederived`.
- A reprodutibilidade de v2/v3 não implica portabilidade.
- O teste de caminhos absolutos cobre o fixture; outras combinações podem mudar
  o objeto e devem ser tratadas pela sua configuração declarada.
- As falhas legadas opcionais registradas na W01 continuam pendentes de
  triagem; esta wave não declara paridade NASM ampla.
