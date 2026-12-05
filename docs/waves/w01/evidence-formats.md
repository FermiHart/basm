# W01 — Formatos, ferramentas e contratos de evidência

Inventário do HEAD `9f999aeed57f14f4601acc0637eba5577a2f55d1`, versão
`0.1.0-dev.1`. Esta wave registra contratos existentes; não os promove a
propriedades novas.

## 1. Ferramentas e lanes

| Ferramenta/lane | Função | Fronteira |
|---|---|---|
| `basm` | Assembler ELF64/binário plano e emissor de evidência | Perfil público fixo em 64 bits; montagem comum não exige Python |
| `basm-compat` | Mesmo código sem `BASM_PUBLIC_ONLY` | Necessário para v2 sem seletor e callers Beyond/bootstrap; não vai nos pacotes binários |
| `elftool` | Inspeção ELF, diff/digest/auditoria e verificação de attestation | Somente lane host; não vai nos pacotes binários |
| `tools/publish_generation.py` | Publicador/consumidor opcional de gerações | Não participa da montagem comum |
| `tools/contract_check.py` | Checker ABI independente para uma função folha | Python stdlib; não é vinculado ao assembler |
| `tools/build.py`, `package.py`, `install.py` | Build, pacote e instalação | Ferramentas auxiliares, não dependências de runtime do `basm` |
| Beyond: Bear, BearLinker, blibc, bootstrap | Lane soberana e consumidores externos | Ausentes neste checkout; fallback para host é proibido |

O pacote binário contém `bin/basm`, recibo de build, instalador e
documentação. Não contém `basm-compat`, `elftool`, o publicador ou o checker.

## 2. Interfaces de evidência do assembler

Opções existentes: `--emit-attestation`, `--emit-attestation-v4`, `--sign`,
`--verify-attestation`, `--verify-attestation-strict`, `--trusted-key`,
`--emit-exec-proof`, `--sign-exec-proof`, `--rel8-escrow`, `--rel8-key`.

Comportamentos a preservar:

- Sem seletor no binário compatível: attestation v2.
- Perfis explícitos `public`/`beyond`: attestation v3.
- `--emit-attestation-v4`: attestation v4.
- Attestation aceita `elf64` e `bin`; exec-proof exige `elf64`.
- `--sign` exige attestation; `--sign-exec-proof` exige `--emit-exec-proof`;
  `--trusted-key` exige verificação.
- Batch recusa attestation, exec-proof, cache e opções relacionadas.
- Objeto e prova são publicados por temporários irmãos, mas não formam um par
  atômico; o publicador de gerações é o protocolo de seleção conjunta.
- Caminhos de saída, prova, dependências e chaves não podem ser aliases.
- A identidade do cache rel8 inclui ferramenta, fonte, dependências, política,
  formato, modo exec-proof e chave pública do signatário.
- Diretivas de preprocessor deferred são recusadas no modo cache.

## 3. `elftool`

| Comando | Contrato observável |
|---|---|
| `secs` | Nome, offset e tamanho das seções |
| `sec` | Bytes crus de uma seção; ausência/NOBITS/NULL produzem extração vazia |
| `syms` | Visão normalizada de símbolos |
| `relocs` | Visão normalizada de relocations e símbolos referenciados |
| `diff` | Comparação estrutural normalizada; não prova equivalência comportamental |
| `digest` | `elftool-structural-digest-v2` |
| `audit` | A1 ET_REL, A2 sem loader/dynamic, A3 W^X, A4 limites, A5 símbolos, A6 relocations |
| `notes` | Registros ELF note; não valida semântica de TinaProof |
| `attest` | Verificação de até 32 provas e elos de custódia ordenados |

`load()` aceita arquivo regular de até 64 MiB, segue symlink para arquivo
regular, rejeita tabelas malformadas e aplica orçamento cumulativo de 512 MiB
para os dois operandos de `diff`.

### `elftool attest`

- Reconhece `basm attestation v2/v3/v4` e o alias legado
  `bear attestation v2`.
- Sem `--trusted-key`, assinatura fornece integridade sob a chave embutida;
  com `--trusted-key`, exige o signatário externo escolhido.
- `--strict` recusa prova sem assinatura; `--trusted-key` implica modo estrito.
- v3/v4 têm schema fechado, campos únicos e trailer de assinatura como fronteira
  final; v2 mantém leitor legado permissivo.
- Recomputa merkle, fonte e saída. Fonte/saída ausente, ilegível, não regular ou
  grande demais falha mesmo no modo padrão.
- `--tool` ancora somente a primeira prova; múltiplas provas verificam
  `output[i] == tool[i+1]` na ordem dos argumentos.
- Usa SHA-256 próprio, mas o mesmo provider Ed25519 do assembler; não é uma
  implementação criptográfica independente.

### Diferenças Basm × `elftool` a registrar

| Tema | Basm | `elftool` |
|---|---|---|
| Alias `bear attestation v2` | Não reconhece | Reconhece |
| `output_format` em v2 | Obrigatório e validado | Não exigido para v2 |
| Âncora da ferramenta | Compara com o executável verificador em execução | Só ancora com `--tool` |
| Cadeia de múltiplas provas | Uma prova por invocação | Até 32, com custódia ordenada |
| Incbin por registro | 128 MiB | 64 MiB |
| Agregado de dependências | 128 MiB | 128 MiB |

A divergência de 64/128 MiB é uma lacuna real de compatibilidade: uma prova v4
com incbin de 65–128 MiB pode ser aceita pelo Basm e recusada pelo `elftool`.

## 4. Attestation v2/v3/v4

Formato texto com linhas `chave: valor`, terminado por um trailer de assinatura.
Campos comuns incluem ferramenta, fonte, saída, formato, merkle, epoch e
trailer; v3/v4 acrescentam política.

### v2

- Sem campos de política/perfil/bootstrap.
- Merkle: `SHA256(tool || source || output)`.
- Leitor legado permissivo; não possui domínio de versão no merkle.
- Adequado para compatibilidade histórica, não para política resistente a
  downgrade.

### v3

- Acrescenta `policy: basm-profile-v1`, `target_profile` e `bootstrap`.
- Schema fechado e campos obrigatórios.
- Merkle com domínio `basm-attestation-v3\0`, hashes e strings de política.
- `ap-trampoline-v1` só é válido com `beyond`.

### v4

- Acrescenta `dependency_count`, `dependency_root`, `expanded_sha256`,
  `configuration_sha256` e registros `dependency`.
- Dependências têm tipo 1 (fonte raiz), 2 (include) ou 3 (incbin), tamanho,
  SHA-256 e caminho em hexadecimal.
- O fechamento é canônico: primeira dependência é a fonte raiz, não há segundo
  registro raiz, contagem e caminhos são limitados e o agregado é 128 MiB.
- `expanded_sha256` e `configuration_sha256` são compromissos registrados e
  assinados; o verificador não reexecuta o preprocessador nem reconstrói a
  configuração a partir de uma declaração externa.
- A verificação reabre cada dependência no caminho gravado. Portanto, um
  diretório de geração isolado não é evidência portátil.

### Assinatura e downgrade

- Ed25519 assina o SHA-256 dos bytes anteriores ao trailer.
- O trailer deve ser exato e final; bytes posteriores são rejeitados.
- Versões desconhecidas são recusadas; não há upgrade automático.
- A separação de domínio de v3/v4 não impede um atacante de produzir uma prova
  v2 válida quando o consumidor aceita v2. Ausência de uma opção geral
  `--min-version` é uma lacuna; o publicador de gerações já exige v4 exato.

## 5. Exec-proof v2 (`.note.TinaProof`)

- Nota ELF `SHT_NOTE`, `SHF_ALLOC`, alinhamento 4, adicionada após as seções
  fonte.
- Cabeçalho: `namesz=12`, `descsz=2320`, tipo `0x54494E41`, nome
  `TinaLinux\0\0\0`.
- Descritor little-endian:

| Offset | Conteúdo |
|---:|---|
| 0 | magic `0x54494E50` |
| 4 | versão 2 |
| 8 | SHA-256 da fonte |
| 40 | SHA-256 da ferramenta |
| 72 | contagem de seções (máximo 24) |
| 80 | entradas de seção de 56 bytes |
| 1424 | hashes das seções |
| 2192 | SHA-256 do objeto completo normalizado |
| 2224 | chave pública (zero se não assinado) |
| 2256 | assinatura Ed25519 (zero se não assinado) |

- O objeto é primeiro emitido com o payload da nota zerado; esse byte-stream é
  hashado. Depois o descritor é preenchido e a assinatura cobre os bytes
  `[0,2256)` do descritor.
- O compromisso cobre cabeçalho ELF, section headers, símbolos, relocations e
  payload, exceto o payload da própria nota.
- Não há verificador de produção nem seleção externa de âncora; a validação
  completa existe apenas em testes.
- Não é prova de execução, confinamento, imagem final ligada ou segurança de
  memória.

## 6. Checker de contratos

Schemas: `bearbasm-contract-v1`, `bearbasm-contract-target-v1`,
`bearbasm-contract-result-v1`; modelo `x86-64-sysv-leaf-v1`.

- `--object`, `--contract`, `--target`, `--source`, `--expect`.
- `--describe` emite o modelo e seus limites; `--compare-contracts` não
  autoriza publicação e exige reverificação quando os bytes mudam.
- Resultado identifica checker, `FORMS`, objeto, contrato, target, fonte,
  função, propriedades, limites e `functional_result: NOT_CHECKED`.
- `--expect` compara identidades e reexecuta a análise; recibo armazenado não é
  autoridade.
- Escopo: uma função folha SysV AMD64, sem relocations, sob precondições de
  entrada, pilha, DF, target e link declaradas.
- Limites incluem objeto de 4 MiB, função de 4096 bytes, 512 instruções/estados,
  2048 passos, pilha privada de 512 bytes e JSON profundidade 12.
- O resultado não é assinado pela attestation v4.

## 7. Publicador de gerações

`current.json` usa `basm-generation-v1` e seleciona exatamente:

- `object` + `attestation`; ou
- `object` + `attestation` + `contract_result`.

Fluxo:

1. Criar staging privado.
2. Montar ELF64 com attestation v4.
3. Verificar prova, objeto e, opcionalmente, contrato.
4. Registrar caminhos/hashes/tamanhos, proteger membros como `0444`.
5. Escrever, fsync e renomear `current.json`.
6. Em falha pré-commit, remover apenas o staging e preservar a geração anterior.

Verificação exige v4 exato, reabre os membros, rejeita symlinks, verifica a
prova em snapshot privado e, quando solicitado, reexecuta o checker com
`--expect` e os artefatos escolhidos pelo consumidor.

Limites: manifesto 16 KiB, prova 16 MiB, membros até 1 GiB, verificação da prova
120 s e checker 15 s.

Trust boundaries:

- `trust` é recomputado, não é autoridade armazenada.
- A assinatura v4 não cobre `current.json` nem `contract-result.json`.
- Remover `contract_result` não satisfaz um consumidor que passa `--contract`.
- Não há lock entre publicadores; última substituição do ponteiro vence.
- A geração não empacota fonte/dependências, portanto não é portátil.
- Não há proteção contra rollback de uma geração antiga ainda válida.

## 8. Demais formatos e recibos

| Formato | Função | Limite de confiança |
|---|---|---|
| `bear-basm-build-v1` | Fontes, toolchain, comandos e artefatos de build | Não assinado; host não autentica compilador/libc |
| `bear-basm-package-v1` | Inventário de arquivos do pacote | Não assinado; identidade exige referência externa |
| `MANIFEST.json` / `SHA256SUMS` / sidecar `.sha256` | Inventário e integridade de pacote | Não assinado; substituição conjunta não é detectada sozinha |
| `bear-basm-install-v1` | Posse e hashes dos arquivos instalados | Não é identidade de release |
| `bear-basm-install-transaction-v1` | Journal de recuperação | Não promete atomicidade universal |
| `basm rel8 escrow v1` | Recibo HMAC de cache | Verificação exige a chave compartilhada |
| `basm-standalone-checks-v1` | Comandos, resultados e logs de qualificação | Evidência de execução, não de correção |
| `basm-distribution-validation-v1` | Validação histórica de distribuição | Refere commits anteriores; não assinado |
| Evidência de demo/lab/tamanho | Observações de apresentação e medição | Não prova proveniência, boot ou desempenho universal |

O helper legado `sign_core_sha256()` para `.note.soberania` não tem chamador no
árvore atual e não deve ser apresentado como formato verificado pelo Basm.

## 9. Mapa de consumidores

- Montagem comum: `basm`, sem evidência obrigatória.
- Attestation: `basm` e `elftool`.
- Demo: `elftool audit`, `elftool attest --trusted-key --tool`, tamper/restore e
  chave errada.
- Publicador de gerações: verificação Basm e checker opcional.
- Checker: testes de contrato, publicador e exemplo C host-only.
- Build/pacote/instalação/site: recibos e manifestos correspondentes.
- Cache rel8: somente o próprio assembler.
- Externos documentados, mas ausentes: Bear `.bearproof`, BearLinker `.ldproof`,
  TinaLinux/consumidor de exec-proof e callers Beyond/bootstrap.
- GNU `ld` e execução do demo não são cobertos pela prova do objeto.

## 10. Lacunas para as waves seguintes

1. Consumo portátil/offline: caminhos gravados continuam sendo exigidos.
2. Compromissos de expanded/config não são rederivados.
3. Assimetrias Basm/`elftool` em v2, âncora de ferramenta, cadeia e limites.
4. Ausência de piso de versão geral e de resistência a downgrade em v2.
5. Ausência de manifesto persistido para cadeia de ferramentas/artefatos.
6. Ausência de verificador de produção e especificação estável para exec-proof.
7. Nomes de seção longos podem colidir após truncamento para 31 bytes.
8. Attestation não assina recibos do checker ou manifestos de geração.
9. Não há política de frescor, revogação ou rollback.
10. Pacotes binários omitem ferramentas necessárias aos fluxos completos.
11. Recibos atuais de build não alimentam diretamente o formato retido de
    `perf_campaign.py`.
12. Gates Beyond/sanitizers dependem de árvores externas ausentes; timeout e
    reprovação histórica de tamanho devem permanecer registrados.
