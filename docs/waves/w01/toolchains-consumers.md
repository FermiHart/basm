# W01 — Toolchains, lanes e consumidores

Baseline: HEAD `9f999aeed57f14f4601acc0637eba5577a2f55d1`, versão
`0.1.0-dev.1`. O checkout `/tmp/opencode/Beyond_BDM` foi inspecionado como
fonte de integrações externas; ele não é substituído por outra árvore.

## 1. Matriz de lanes

| Lane | Comando | Artefatos | Dependências e fronteira |
|---|---|---|---|
| Host diagnostic | `make PYTHON=/usr/bin/python3.11 host` | `basm`, `basm-compat`, `elftool`, `test-sha`, `test-sign` | Compilador host, headers/libc, Python 3.10+, Perl e Make; sistema não autenticado |
| Host qualification | `make PYTHON=/usr/bin/python3.11 check` | Recibo, snapshots e evidências | NASM, Git, linker ELF e execução Linux x86-64 |
| Sovereign | `make BEYOND_ROOT=...` | `basm` público | Bear, BearLinker, blibc e bootstrap Basm explícitos; sem fallback host |
| Sovereign compat | `make sovereign-compat` | `basm-compat` | Mesmos insumos soberanos; callers Beyond/legado |
| Pacote fonte | `make package-source` | `bear-basm-...-source.tar.gz` | Somente arquivos rastreados pelo Git |
| Pacote binário | `make package` / `package-host` | Um `bin/basm`, recibo, instalador e docs | Recibo de build compatível e fontes inalteradas |
| Instalação | `install.py` | `basm`, docs e manifesto de posse | Somente lane soberana; host diagnostic roda no lugar |

Pontos de compatibilidade:

- `basm` e `basm-compat` usam as mesmas fontes; o primeiro define
  `BASM_PUBLIC_ONLY`.
- O binário público é 64-bit, sem perfil `beyond` e sem AP bootstrap.
- O compatível preserva BITS 16/32/64, seleção de perfil e callers sem seletor.
- `--bootstrap ap-trampoline-v1` exige perfil `beyond`, recusa `-D`, `-I`,
  batch/capabilities e exige o hash exato da fonte AP.
- `--profile` é telemetria; `--target-profile` é política.
- Attestation, explicação, assinatura, cache e instalação são opcionais.
- `basm-compat` e `elftool` não são distribuídos nos pacotes binários.
- O recibo de build não cobre o repositório inteiro nem headers/libc do host.

## 2. Dependências Beyond exigidas

`tools/build.py` exige, sob `BEYOND_ROOT`:

- `toolchain/bear/bear`
- `BearLinker/bear-ld-host`
- `toolchain/BearBasm/basm`
- `surfaces/blibc/build/libblibc.a`
- `BearLinker/userspace.ld`
- `BearLinker/sovereign-shims/posix_minimal.c`
- `surfaces/blibc/osif/linux/start_main.c`
- headers blibc

No checkout descoberto `/tmp/opencode/Beyond_BDM`:

| Insumo | Estado |
|---|---|
| Bear, BearLinker, bootstrap Basm e `libblibc.a` | **Ausentes** |
| `userspace.ld`, shim POSIX e `start_main.c` | Presentes |
| `build/sovereign` local | **Ausente** |

Existe outra árvore em `/tmp/opencode/Minix/third_party/beyond` com alguns
arquivos, mas ela tem commit diferente, binário incompatível com a glibc local,
carece da fonte AP e **não pode ser substituída silenciosamente**.

### AP bootstrap

- Pin exigido: `f0f6ba9d486c1ee1620ccbd6bfaff9f95584a90cb60a3df35fc98aed473cf02e`.
- `Beyond_BDM/ring0/arch/amd64/ap_trampoline.basm` existe, mas tem SHA-256
  `456be5cc80fa6984d5de1a40eb9d7a3395dfae97c4683773cbdd5634db2ded65`.
- Nenhuma árvore descoberta satisfaz o pin. Os testes AP ficam indisponíveis;
  o pin não deve ser atualizado apenas para obter verde.

### Corpus de laboratório

`lab/inventory-v1.json` aponta para uma árvore Beyond com stage3, BearBasm
construído e corpus específico. No checkout atual faltam stage3 e artefatos de
build, e dois arquivos inventariados divergem dos hashes esperados. O coletor e
o benchmark completos ficam indisponíveis.

## 3. Consumidores Beyond identificados

1. **Caminho fixado do assembler**
   - `Makefile:24-27`, `Makefile.sovereign:22-39`, `Makefile.jash:27-30`.
   - Usam `toolchain/BearBasm/basm`; sem substituição por PATH.

2. **Montagem `--target-profile beyond`**
   - Regras de `Makefile`, `Makefile.jash` e `surfaces/procnu/Makefile`.
   - O contrato local está em `tests/build_profile_callers_test.sh`.

3. **Fluxos que produzem provas**
   - UEFI, objetos gerais, AP bootstrap e provas assinadas em
     `Makefile.sovereign`.
   - Perfis explícitos produzem v3; AP registra `bootstrap:
     ap-trampoline-v1`.

4. **Callers compat sem seletor**
   - Bear self-host, stage2 e bear-ar usam `-f elf64` sem perfil.
   - Esses callers exigem `basm-compat`, não o binário público.

5. **Consumidores de cadeia de provas**
   - `bear-ld` localiza `X.o.bearproof`, `X.o.basmproof` e sidecars legados.
   - `bearverify` segue irmãos `.basmproof`/`.bearproof` e `.ldproof`.
   - O `elftool attest` usa outra convenção explícita:
     `output[i] == tool[i+1]` na ordem dos argumentos.
   - Isso é custódia de toolchain, não derivação semântica
     objeto→executável.

6. **Limite externo de v4**
   - O `bearverify` externo extrai hashes e verifica assinatura/ledger, mas não
     recalcula independentemente o fechamento v4 ou seu merkle.
   - Não se deve alegar que ele valida as mesmas propriedades que Basm ou
     `elftool`.

## 4. Consumidores locais

| Consumidor | Uso |
|---|---|
| `publish_generation.py` | Monta com v4, verifica com Basm e opcionalmente executa o checker |
| `check_standalone.py` | Congela public/compat/elftool e executa as suítes por lane |
| `demo/demo.py` | Monta, audita, assina, verifica, adultera/restaura e testa chave errada |
| `package.py` | Consome `build/<lane>/basm` somente após conferir recibo e hashes |
| `install.py` | Consome build soberano e recibo; recusa host diagnostic |
| `build.py` | Usa o seed externo para startup objects e valida `--capabilities`/`--version` |
| Lab | Mede assemblers explicitamente fornecidos sobre corpus Beyond fixado |
| `elftool` | Demo, diferenciais, trust, parity e campanhas de ELF/attestation |
| Checker | Testes, publicador e exemplo C host-only |
| Publicador | Testes de publicação, versão, revisão e consumidores externos eventuais |

## 5. Contratos de compatibilidade a congelar

### CLI e formatos

- Montagem: `-f elf64|bin`, `-o`, `-I`, `-D`, `--`.
- Inspeção: `--capabilities`, `--list-instructions`, `--list-forms`,
  `--explain`, `--diagnostics-json`, `--profile`.
- Evidência: opções listadas em `evidence-formats.md`.
- Batch/cache: `--batch`, `--jobs 1..32`, `--rel8-escrow` + `--rel8-key`.
- `--explain` e v4 exigem perfil explícito.
- Perfis: público recusa `beyond`; compat aceita.
- `elf64` é ET_REL; `bin` recusa relocations não resolvidas.
- Batch faz preflight completo e recusa aliases de entrada/saída/manifesto.
- Cache e evidências mantêm seus formatos e identidades atuais.

### Publicação

- Temporário irmão + rename; falha preserva a saída anterior.
- Aliases de entrada, chaves e saídas são recusados.
- Objeto e prova não são uma transação única.
- Cache objeto/recibo tem recuperação de entrada parcial como miss.
- Exec-proof é `.note.TinaProof` opcional, magic `0x54494E50`, versão 2.
- Attestation: v2 compat sem seletor, v3 por perfil, v4 com fechamento de
  entradas.

### Consumidores e schemas

- Preservar `bearbasm-contract-v1`, `bearbasm-contract-target-v1`,
  `bearbasm-contract-result-v1`, `basm-generation-v1`,
  `bear-basm-build-v1`, `bear-basm-package-v1` e
  `bear-basm-install-v1`.
- O publicador continua exigindo v4, embora Basm e `elftool` leiam v2/v3.
- `--expect` e a reanálise do checker não podem virar confiança cega em recibo.
- A assinatura v4 não autentica `current.json` ou `contract-result.json`.
- Não há serialização entre publicadores nem prevenção de rollback.

## 6. Gates e testes

### Gate standalone atual

O runner registra 24 suítes PASS no baseline host existente. Ele cobre:

- CLI, dados, nomes, admissão e preprocessor.
- Encoder modes, writer, publicação e atomicidade.
- Attestation/trust, exec-proof v2, CFG e intent.
- Diferenciais NASM com 250 casos por seed.
- Exemplos planos/ELF, link e execução.
- Empacotamento e instalação.

Os snapshots e hashes do runner devem ser preservados com o resultado.

### Gates focais fora do `make check`

```sh
BASM_CANDIDATE="$PWD/build/host/basm" \
  /usr/bin/python3.11 tests/campaign/test_contracts.py

/usr/bin/python3.11 tests/campaign/test_main.py \
  --basm "$PWD/build/host/basm"

/usr/bin/python3.11 tests/campaign/test_generation_version.py \
  --basm "$PWD/build/host/basm-compat"

/usr/bin/python3.11 tests/campaign/test_review_regressions.py \
  --basm "$PWD/build/host/basm"
```

`test_contracts.py` sem `BASM_CANDIDATE` pula o teste real com Basm; esse skip
não é PASS. O exemplo CPUID é analisado, não executado.

### Suites complementares

- ISA/schema: `tests/isa_schema_test.sh`, `tests/subset_spec_test.sh`.
- Encoder/preprocessor/recursos: `test_encoder_modes.py`, `test_inputs.py`,
  `test_preprocessor.py`, limites de expressão/linha/include.
- ELF/evidência: `test_elf.py`, `elftool_diff_test.sh`,
  `elftool_attest_test.sh`, `test_trust.py`, `test_exec_proof.py`,
  `rel8_escrow_test.sh`, `reproducibility_test.sh`.
- Batch/profile: `batch_test.sh`, `test_batch.py`, `profile_test.sh`.
- NASM/layout: `test_differential.py`, `fuzz_differential.sh`,
  `layout_stability_test.sh`, `layout_torture.sh`.
- Extensões: `newfunctionsizegate.sh`, `newcopypagegate.py`,
  `notype_extent_test.py`, `uaccess_isa_test.py`, `csum_copy_isa_test.py`.
- Crescimento: `branch_growth_test.py`, `relocation_growth_test.py`.
- Tina26/tamanho: suítes `tina26_*` e `size_*`.
- Site: `test_site.py` via workflow de Pages.

Scripts com defaults antigos precisam receber binários/caminhos explícitos.

## 7. Gates indisponíveis ou não standalone

| Gate | Estado e motivo |
|---|---|
| Sovereign | **UNAVAILABLE**: toolchain Bear/BearLinker/blibc/seed ausente |
| Beyond integração/AP | **UNAVAILABLE**: árvore incompleta e pin AP divergente |
| Lab | **UNAVAILABLE**: stage3, builds e corpus fixado ausentes |
| Sanitizers/fault/legacy com `../../crypto` | **UNAVAILABLE/NOT_RUN** neste checkout |
| `encoding_coverage.sh` | Pode varrer zero arquivos; não é evidência sem conferir o corpus |
| Performance/retained receipts | Interface antiga incompatível com `bear-basm-build-v1` |
| Publicação fault com `bear_ed25519.c/h` local | **UNAVAILABLE**: arquivos esperados ausentes |
| `build_profile_callers_test.sh` | Depende do checkout Beyond externo |
| `runtime_io_test.sh` | Depende de blibc/BearLinker/Bear externos |

`ATOMIC-PUBLICATION.md` já registra timeout do gate Beyond e reprovação
histórica de orçamento de tamanho. Esses estados permanecem como estão.

## 8. O que não pode ser alegado

- Build soberano atual ou qualificação Beyond/guest/hardware.
- Fechamento do bootstrap ou prova independente do compilador.
- Compatibilidade completa com NASM ou x86.
- Prova de executável final, cápsula, confinamento ou correção funcional.
- Segurança de memória ou tempo constante a partir de assinatura, trace, CFG,
  exec-proof ou recibo de contrato.
- Verificação de hardware/OS a partir do target declarado.
- Identidade de publicador a partir de checksums, chaves de demo ou chave
  embutida na prova.
- Segurança pós-quântica: o trailer PQC é placeholder.
- Prevenção de rollback, serialização de publicadores ou atomicidade universal.
- Verificação v4 offline/portátil.
- PASS histórico como se fosse qualificação da árvore atual.
- W01 aceita antes de todos os critérios estarem documentados e verificados.

## 9. Pendências de reconciliação

- `isa/README.md` está desatualizado: 108 formas/39 SSE/202 mnemônicos, contra
  109 formas/40 SSE/203 mnemônicos em `isa/INVENTORY.md`,
  `SUPPORTED-SUBSET.md` e testes.
- Os quatro arquivos de evidência da W01 precisam existir; o índice já os
  referencia.
- Comandos históricos de `ATOMIC-PUBLICATION.md` apontam para
  `toolchain/BearBasm` e scripts ausentes.
- Vários testes legados usam defaults embutidos (`../../crypto`, `../../ring0`,
  `../stage0`, paths de usuário) e precisam de parâmetros explícitos.
- Ferramentas de performance antigas usam recibos retidos, não
  `bear-basm-build-v1`.
- `docs/waves/` precisa ser rastreado pelo Git para entrar em pacote fonte.
