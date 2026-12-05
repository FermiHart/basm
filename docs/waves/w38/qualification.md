# W38 — Qualificação integrada do candidato

**Implementação:** `tools/qualify_candidate.py`  
**Testes:** `tests/campaign/test_qualification.py`

## Gates obrigatórios

A qualificação executa:

- gate standalone completo (`check_standalone.py`) quando invocada com
  `include_gate=True`;
- contratos (`test_contracts.py` com `BASM_CANDIDATE`);
- `elftool` nativo e harness ELF independente;
- comparação de relocations com NASM;
- versão de gerações e regressões de revisão;
- falhas de leitura (`io-snapshot`, `io-paths`);
- ASan/UBSan no assembler e nos testes de inputs, writer, batch e profile;
- reprodução isolada W37 e demais suítes W31–W37.

O relatório registra identidade da fonte (commit, arquivos e digest), hashes
dos binários antes/depois, comandos, tempos, códigos e diagnósticos de
sanitizer. Mudança de binário durante a qualificação ou diagnóstico de
sanitizer reprova o candidato.

## Sanitizers

`basm.c`, `sign.c` e `crypto/ed25519.c` são compilados com ASan/UBSan e
executados com:

```
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:abort_on_error=1
UBSAN_OPTIONS=halt_on_error=1
```

`leak_detection` é `NOT_RUN (detect_leaks=0)`; não se declara ausência de
vazamentos. O harness ELF independente também é compilado com ASan/UBSan.

## Comparações independentes

- `relocation_nasm_test.py --wave 4`: PASS.
- `n2_encoding_regressions.py --through 8`: 193 verificações PASS e 12
  divergências conhecidas de N05/N07 (string mode, invpcid, movx e
  transições de dispatch). Essas divergências ficam registradas como
  `legacy_optional`, não como sucesso.
- `test_contracts.py`: PASS.

## Legacy opcional

| Caso | Resultado | Tratamento |
|---|---|---|
| `encoding-regressions` | FAIL (12 divergências) | Registrado; não promovido |
| `critical-regression` | FAIL | Registrado para triagem W39 |
| `newfunctionsize` | FAIL (diagnóstico `wrt ..sym`) | Registrado; conhecido da W01 |
| `notype-extent` | FAIL (8 recusas) | Registrado; conhecido da W01 |
| `diff-test` | FAIL (caminho hardcoded `/Users/admin/...`) | Ambiente inadequado; não é PASS |
| `bethos-compat` | FAIL | Registrado para triagem W39 |

Esses casos não são gates obrigatórios do subconjunto comum atual. Eles não
são omitidos nem convertidos em sucesso; a W39 deve decidir quais são
bloqueantes para o candidato.

## Lanes

| Lane | Estado |
|---|---|
| host | PASS |
| soberana | UNAVAILABLE |
| Beyond/guest | UNAVAILABLE |
| BearLinker | UNAVAILABLE |
| AP/lab | UNAVAILABLE |

## Evidência

`evidence/qualification.json` contém identidade da fonte, hashes,
resultados, sanitizers e legacy opcional. O gate completo é executado na
forma `include_gate=True` para a evidência; o teste unitário da W38 usa
`include_gate=False` para não recursar no gate.
