# W39 — Revisão independente do candidato

**Resultado:** PASS — READY_WITH_LIMITATIONS
**Commit:** `067419a67f3f0597cffa38a9456cf24f09c0fd8c`
**Digest da fonte:** `d7c4a4f1410d6cba09f47b8f9a584218f8598d2699fced19fc9fa932bc31147a`

## Identidades

| Item | SHA-256 |
|---|---|
| `basm` | `9ce1fc2933d9ca17bdebc3ae53dc7665241caca9cb34dc23102dee226e16c954` |
| `basm_compat` | `03cf11487ead64f4f71e1b5447c2a19ce78cc2db3f4995d7a85ebe368b0020de` |
| `elftool` | `67ee768a5deea7b7a3e06325162a73c1c6100ec3106623ce09d3448d6ff68467` |

## Resultados reproduzidos

| Caso | Resultado | Comando |
|---|---|---|
| `review-standalone-gate` | PASS | `check_standalone.py` |
| `review-product-flow` | PASS | `/usr/bin/python3.11 tests/campaign/test_product_flow.py` |
| `review-trust-negative` | PASS | `/usr/bin/python3.11 tests/campaign/test_trust_negative.py` |
| `review-portable-negative` | PASS | `/usr/bin/python3.11 tests/campaign/test_portable_negative.py` |
| `review-portable-migration` | PASS | `/usr/bin/python3.11 tests/campaign/test_portable_migration.py` |
| `review-chain-checkpoint` | PASS | `/usr/bin/python3.11 tests/campaign/test_chain_checkpoint.py` |
| `review-capsule-consume` | PASS | `/usr/bin/python3.11 tests/campaign/test_capsule_consume.py` |
| `review-io-recovery` | PASS | `/usr/bin/python3.11 tests/campaign/test_io_recovery.py` |
| `review-review-regressions` | PASS | `/usr/bin/python3.11 tests/campaign/test_review_regressions.py --basm /home/ec2-user/work/basm/build/host/basm --json /home/ec2-user/work/recovery-tmp/w39-review/review-regressions.json` |
| `review-contracts` | PASS | `/usr/bin/python3.11 tests/campaign/test_contracts.py` |
| `review-relocation-nasm` | PASS | `/usr/bin/python3.11 tests/campaign/relocation_nasm_test.py --basm /home/ec2-user/work/basm/build/host/basm --nasm /usr/bin/nasm --wave 4 --output-dir /home/ec2-user/work/recovery-tmp/w39-review/relocations` |
| `review-cli` | PASS | `/usr/bin/python3.11 tests/standalone/test_cli.py --basm /home/ec2-user/work/basm/build/host/basm --compat /home/ec2-user/work/basm/build/host/basm-compat` |
| `review-batch` | PASS | `/usr/bin/python3.11 tests/campaign/test_batch.py --basm /home/ec2-user/work/basm/build/host/basm-compat` |
| `review-generation-version` | PASS | `/usr/bin/python3.11 tests/campaign/test_generation_version.py --basm /home/ec2-user/work/basm/build/host/basm-compat` |
| `review-packaging` | PASS | `/usr/bin/python3.11 tests/standalone/test_packaging.py` |
| `review-package-reproduction` | PASS | `/usr/bin/python3.11 tests/campaign/test_reproduce_package.py` |

## Bloqueios

Nenhum bloqueio de código incorreto aceito, admissão forjada, perda de dados ou quebra de compatibilidade foi observado nos casos reproduzidos.

## Limitações não bloqueantes

- N05/N07 legacy parity divergences (12 cases) remain optional and documented in W38
- W01 optional diagnostics: newfunctionsize, notype-extent and related parity gates
- diff_test.sh has a hardcoded /Users/admin path and is not qualified here
- sovereign, BearLinker, Beyond/guest and AP/lab lanes are UNAVAILABLE
- LeakSanitizer was not run (detect_leaks=0)
- host memfd execution is a reviewed fixture only; sandbox:none
- source packages exclude raw wave evidence; wave contracts remain included

## Decisão

O candidato está pronto para o checkpoint local W40 com as limitações acima. Nenhuma aprovação de release ou execução segura é inferida.
