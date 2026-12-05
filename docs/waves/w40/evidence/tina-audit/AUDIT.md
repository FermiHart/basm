# Auditoria TinaLinux × Basm — pré-push

Data: 2026-12-05
TinaLinux: `work/sovereign-factory-20261124` @ `79b2cc6bdf1160f248d1fbf30ac40051b641930a`
Basm auditado: binários host de `/home/ec2-user/work/basm` (60/60 suítes no momento da auditoria).

## Escopo e método

O TinaLinux **não foi bootado**. A auditoria foi estática e host-side, com as
fontes e os consumidores reais do checkout. O `build/kernel` do Tina foi
configurado apenas para fornecer headers e objtool aos testes host; não houve
link de kernel, execução convidada ou ativação de Kbuild.

O Makefile principal do Tina não usa o `toolchain/BearBasm` vendorizado (snapshot
antigo, sem `--target-profile`). Ele espera um Basm canônico em
`../Beyond/toolchain/BearBasm/basm`. Para o Tina, o substituto adequado é o
binário **`basm-compat`**, pois ele preserva as chamadas sem perfil (BITS
16/32/64) e também aceita `--target-profile public|beyond`. O binário público
`basm` não é substituto drop-in para chamadas legadas sem perfil.

## Resultados executados

| Consumidor | Resultado |
|---|---|
| `test_hweight_basm.py` (6 configs, compat) | PASS |
| `test_irqflags_basm.py` (6 configs) | PASS |
| `test_cmpxchg16b_basm.py` (12 configs + negativos) | PASS |
| `test_copy_page_basm.py` (6 configs + negativos) | PASS |
| `batch10_A_test.py` (15 diferenciais/ABI) | PASS com a asserção de diagnóstico ajustada |
| `batch10_B_validate.py blockers` (`sbb`, `notype`) | PASS |
| `check-basm-batch.py` (9 units) | PASS |
| `copy_user_basm_test.py` (5 configs + objtool/mutantes) | PASS |
| `test_basm_kbuild_failure.py` | PASS |
| `test_basm_batch_contract.py` | PASS |
| Suíte legada `toolchain/BearBasm/tests/run_tests.sh` com `basm-compat` | PASS (7 PASS, 11 SKIP por NASM rejeitar extensão) |
| `elftool_diff_test.sh` | PASS (diff/digest/audit/notes) |
| `blibc_basm_gate.py` | Oráculo funcional PASS; paridade de metadados bloqueada pela fonte nativa |

A varredura de 100 fontes `.basm` montou 63/100 em cada perfil moderno e 76/100
no modo compatível. As falhas da varredura são majoritariamente macros/defines
ausentes (`CONFIG_*`, `X86_FEATURE_*`, `LINUX_VERSION_CODE`, `INITRAMFS_INCBIN`)
e foram cobertas separadamente pelos consumidores reais. `elf_boot.basm` é um
bootloader flat para NASM (`-f bin`) e não é montado pelo Basm no build atual.

## Correção feita no Basm

Foi corrigido o encoder legado de `pusha`, `pushad`, `popa` e `popad` no modo
compatível:

- BITS 16: `pusha/popa` = `60/61`; `pushad/popad` = `66 60/66 61`;
- BITS 32: ambas as formas = `60/61`;
- BITS 64: recusa explícita, sem publicação de objeto.

O bug foi encontrado porque `pusha` constava no inventário mas não tinha case no
encoder. A regressão foi adicionada a `tests/standalone/test_cli.py`; os 60
gates continuam PASS.

## Ressalvas e ações fora do Basm

1. **`batch10_A_test.py` — asserção de diagnóstico desatualizada.** O teste só
   aceita `unknown instruction '%error'` ou `does not support CONFIG_CFI_CLANG`.
   O Basm novo implementa `%error` e falha corretamente com
   `%error 'batch10_A does not support 1'`, sem publicar objeto. A asserção deve
   aceitar a recusa `%error`; a cópia ajustada usada na auditoria passou nos 15
   casos. Isso é correção de teste do Tina, não regressão funcional do Basm.

2. **`elftool_attest_test.sh` vendorizado — semântica antiga.** O teste antigo
   espera que uma assinatura inválida ainda siga o `source_path` e reporte o
   hash da fonte. O verificador atual rejeita a assinatura antes de abrir
   caminhos (comportamento coberto pelos testes do Basm). O teste vendorizado
   precisa ser atualizado; a verificação continua fail-closed.

3. **Exec-proof v1 × v2 — lacuna real, atualmente inativa.** O parser
   `kernel/lib/crypto/tina-exec-proof.c` exige descritor v1 (2288 bytes), sem
   `object_sha256`. O Basm novo emite v2 (2320 bytes, com compromisso do ELF
   completo). Nenhum Makefile/script ativo do Tina invoca
   `--emit-exec-proof`; portanto o build atual não quebra. Antes de ativar
   exec-proof, é necessário alinhar o parser do kernel para v2 ou oferecer um
   emissor v1 compatível. Não se deve misturar os dois formatos.

4. **AP trampoline.** O bootstrap `--bootstrap ap-trampoline-v1` aceita a fonte
   canônica fixada (SHA-256 `f0f6ba9d…`, também presente no SecureBox) e recusa
   a cópia do Tina (`f6d441ab…`). O build deve continuar usando a fonte
   canônica do checkout `Beyond` irmão; a cópia local do Tina não é a identidade
   fixada.

5. **Metadados blibc.** O oráculo funcional de `setjmp`/`scoped_ref` passou. A
   paridade de metadados falha porque as fontes nativas não declaram
   `.type/.hidden` como os controles hosted; é a lacuna de fonte já registrada
   pelo Tina, não uma regressão do novo Basm.

## Evidências

Logs e a varredura de fontes estão em `logs/`. `audit.json` contém o resumo
legível por máquina. O pacote fonte do Basm continua excluindo evidência bruta
de waves; estes arquivos ficam apenas no repositório de desenvolvimento.