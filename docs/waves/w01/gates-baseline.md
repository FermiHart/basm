# W01 — Gates e baseline de compatibilidade

## Identidade da execução

- HEAD: `9f999aeed57f14f4601acc0637eba5577a2f55d1`
- Branch: `wave/w01-evolution-contract`
- Versão: `0.1.0-dev.1`
- Plataforma: Linux x86-64, GCC 11.5, Python 3.11.18, NASM 2.15.05,
  Perl 5.32.1, Make 4.3
- Ambiente completo: `environment.txt`
- Comando principal: `make PYTHON=/usr/bin/python3.11 check`
- Resultado: **24 suítes PASS, 0 FAIL**
- Evidência: `evidence/make-check.log`, `evidence/checks.json`,
  `evidence/build-receipt.json`

O uso explícito de Python 3.11 é necessário porque o `python3` padrão do host é
3.9, enquanto as ferramentas usam APIs de Python 3.10+.

## Hashes dos binários testados

| Artefato | SHA-256 |
|---|---|
| `basm` | `07433aa2d514d211abcd23024f152045164969a2e6a3d70e29fe35b6b0b619a0` |
| `basm-compat` | `6eef35124656c5718e317d3481f17d0c2e893283dea679e9e85105f1242fa4c9` |
| `elftool` | `67ee768a5deea7b7a3e06325162a73c1c6100ec3106623ce09d3448d6ff68467` |
| `test-sha` | `1ad2f63df623335d324703ed9803dfda989de34ab9c70e84fea1484e9bfebe0b` |
| `test-sign` | `8a6ddbf58d2169c2511c99bdeb770c93d6e24351b72809d7bdc04a35033a1c57` |

## Resultado por suíte

| Suíte | Estado |
|---|---|
| `isa-generated` | PASS |
| `subset-contract` | PASS |
| `cli` | PASS |
| `data-sections` | PASS |
| `name-boundaries` | PASS |
| `input-admission` | PASS |
| `encoder-modes` | PASS |
| `preprocessor` | PASS |
| `elf-writer` | PASS |
| `publication` | PASS |
| `atomic-publication` | PASS |
| `attestation-trust` | PASS |
| `exec-proof-commitment` | PASS |
| `layout-stability` | PASS |
| `intent-encoding` | PASS |
| `intent-trace` | PASS |
| `intent-cfg` | PASS |
| `differential-1` | PASS |
| `differential-11` | PASS |
| `flat-example` | PASS |
| `hello-assemble` | PASS |
| `hello-link` | PASS |
| `hello-run` | PASS |
| `packaging` | PASS |

## Gates focais fora do runner

Executados separadamente e preservados em `evidence/`:

| Gate | Comando/resultado |
|---|---|
| Checker de contratos | `BASM_CANDIDATE=... python3.11 tests/campaign/test_contracts.py` — **32 testes PASS** |
| Política de versão do publicador | `python3.11 tests/campaign/test_generation_version.py --basm build/host/basm-compat` — **6 casos PASS** |
| Regressões de revisão | `python3.11 tests/campaign/test_review_regressions.py --basm build/host/basm` — **7 testes / 38 execuções PASS** |
| `elftool attest` | `BASM=... ELFTOOL=... sh tests/elftool_attest_test.sh` — **PASS** |

Logs: `contracts.log`, `generation-version.log`, `review-regressions.log`,
`elftool-attest.log`.

## Matriz de lanes e estados

| Lane/gate | Estado | Motivo/evidência |
|---|---|---|
| Host diagnostic | **PASS** | Recibo e 24 suítes acima |
| Contratos/publicador | **PASS** | Gates focais acima |
| Sovereign | **UNAVAILABLE** | Bear, BearLinker, blibc e seed ausentes em `Beyond_BDM` |
| Beyond integração | **UNAVAILABLE** | Toolchain incompleta; consumidores identificados, não executados |
| AP bootstrap | **UNAVAILABLE** | Pin `f0f6ba9d...` não satisfeito; AP atual tem `456be5cc...` |
| Lab | **UNAVAILABLE** | Stage3/builds ausentes e corpus divergente |
| Sanitizers | **NOT_RUN** | O gate canônico exige `../../crypto/ed25519.c`, ausente neste checkout |
| Publication fault | **UNAVAILABLE** | Nem o caminho canônico nem os arquivos diagnósticos esperados existem |
| Performance/retained receipts | **NOT_RUN** | Interface de recibos antiga difere de `bear-basm-build-v1` |
| Legacy corpus/gates | **NOT_RUN** | Dependem de layouts/checkouts externos e defaults antigos |
| Beyond boot/guest/hardware | **NOT_CLAIMED** | Fora do escopo do host standalone |

## Regras de leitura desta baseline

- O resultado host não substitui qualificação soberana, Beyond ou hardware.
- Um PASS de compatibilidade não substitui uma recusa exigida do perfil público.
- Skips não contam como execução; `test_contracts.py` foi executado com
  `BASM_CANDIDATE` para não omitir o teste real Basm/C.
- O exemplo CPUID é analisado, não executado.
- Gates indisponíveis permanecem indisponíveis; nenhum foi convertido em PASS.
- `.github/basm-validation.json` é histórico e não qualifica este HEAD.
- A baseline de W01 é somente inventário/contrato; nenhuma mudança de engine foi
  misturada a estes resultados.

## Gates suplementares aprovados

A análise independente da W01 também executou e registrou:

- `test_site.py`: 4 testes PASS.
- `sha_modes_test.py`: 68 casos PASS, SHA-NI exercitado.
- `demo/demo.py` com Python 3.11: `COMPLETE`, 14 eventos, seed sintético
  removido.
- `test-sha` e `test-sign`: PASS.
- `elftool_diff`, `elftool_attest`, `reproducibility`, `batch`, `rel8`,
  `preprocessor_limits`, fuzzing diferencial (250 casos), layout torture
  (100 fazendas) e `profile_test.sh`: PASS.

Esses resultados são complementares; não ampliam o escopo do runner de 24
suítes.

## Falhas e bloqueios fora do gate principal

Estes testes legados/opcionais **não** fazem parte do `make check`. Eles foram
executados pela análise da W01 e precisam permanecer visíveis para triagem nas
waves de compatibilidade/endurecimento:

| Gate | Resultado | Evidência/observação |
|---|---|---|
| `critical_regression_test.sh` | **FAIL** | Primeira fixture `prefixes`: ordem `66 f3` vs NASM `f3 66` em `rep insw/outsw`; `invpcid` sem REX.W. Casos posteriores não executados. |
| `bethos_compat_waves.sh` | **FAIL na wave08** | Waves 1–7 PASS; wave08 `.bss` alinhamento 4 vs NASM 1; waves 9–10 não executadas. |
| `notype_extent_test.py` | **FAIL** | 12 paridades e 228/236 recusas; 8 falhas `binding-40/41`. |
| `newfunctionsizegate.sh` | **FAIL** | 12 paridades; diagnóstico `wrt ..sym` diferente do esperado em ELF64 e bin. |
| `diff_test.sh` | **FAIL** | 9/12 testes binários; diferenças em `test_addressing`, `test_basic`, `test_bug08_lea`. |
| `isa_schema_test.sh` | **BLOCKED** | `Test::More` ausente; nenhum caso executado. |
| `target_profiles_test.sh` / `target_profile_proof_test.sh` | **BLOCKED no AP** | Prefixo executado; fixture `ring0/.../ap_trampoline.basm` ausente. |
| `encoding_coverage.sh` | **NÃO É EVIDÊNCIA** | Pode terminar rc 0 com zero arquivos varridos. |
| `run_tests.sh` | **NÃO É PARIDADE COMPLETA** | 4 PASS e 15 SKIP; NASM recusa as formas ELF/`org` dos fixtures. |
| `uaccess_isa_test.py` / `newcopypagegate.py` | **BLOCKED** | Esperam `$ROOT/elftool`, ausente na raiz do repositório. |
| `branch_growth_test.py` / `relocation_growth_test.py` | **NOT_RUN** | Defaults fixos em `$ROOT/basm`. |
| `size_*` / `tina26_*` / `layout_parity.py` | **NOT_RUN** | Exigem baseline/binário de integração separado. |
| `performance_gate.sh` / `perf_campaign.py` | **NOT_RUN** | Exigem recibos de integração antigos e/ou baselines. |

Classificação técnica das diferenças de `diff_test.sh`:

- `test_addressing` e `test_bug08_lea` incluem o prefixo de endereço `0x67`
  em BITS 32, onde ele é desnecessário. Isso é defeito real de encoding e
  candidato a correção antes da wave de compatibilidade integrada.
- `test_basic` também difere porque o Basm usa `89 05 disp32` para
  `mov [disp32],eax`, enquanto o NASM escolhe a forma curta `A3`. É encoding
  válido, mas não byte-idêntico; deve ser tratado como lacuna de paridade/
  otimização, não como corrupção de endereço.

Essas falhas não alteram o resultado do runner de 24 suítes, mas **impedem
qualquer alegação de paridade NASM ampla**. Elas ficam como itens de triagem
obrigatória para W08/W31/W38 e não foram reclassificadas como sucesso.
