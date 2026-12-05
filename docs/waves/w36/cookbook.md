# W36 — UX de inspeção e decisão

**Implementação:** `tools/ux_check.py`  
**Testes:** `tests/campaign/test_ux_check.py`

## Cookbook curto

### Montagem e inspeção

```sh
build/host/basm --help
build/host/basm --version
build/host/basm --capabilities
build/host/basm --list-forms
build/host/basm --target-profile public --explain \
  -f elf64 -o /tmp/out.o /tmp/fonte.basm
```

`--explain` declara `semantic_verification: unimplemented`; não transforma a
trilha em prova semântica. `--capabilities` informa o modelo parcial.

### Evidência e admissão

```sh
python3.11 tools/portable_policy.py evaluate \
  --package '/tmp/consumer/evidence [offline]' \
  --policy '/tmp/consumer/policy.json' \
  --anchors '/tmp/consumer/anchors.json' --format text

python3.11 tools/portable_policy.py evaluate \
  --package '/tmp/consumer/evidence [offline]' \
  --policy '/tmp/consumer/policy.json' \
  --anchors '/tmp/consumer/anchors.json'
```

O texto mostra separadamente `PASS integrity`, `PASS signature:producer`,
`PASS tool:basm` e `decision: admit`. O JSON traz `checks`, `reasons`,
`policy.digest`, `anchors_digest` e `decision_digest`.

### Recibo

```sh
python3.11 tools/portable_policy.py receipt-verify \
  --receipt '/tmp/consumer/receipt.json' \
  --anchors '/tmp/consumer/anchors.json' --role admission
```

O resultado inclui `admission_revalidated:false`, `scope` e `unverified`
(`execution`, `runtime-confinement`, `expanded_source_rederivation`).

### Contrato e imagem final

```sh
python3.11 tools/contract_check.py --describe
python3.11 tools/contract_check.py --object max.o \
  --contract contracts/max_u64.json \
  --source contracts/examples/max_u64.basm
python3.11 tools/post_link.py verify --image hello
```

O recibo de contrato mantém `functional_result: NOT_CHECKED`. O verificador
pós-link mantém `execution_verified:false` e
`functional_result: NOT_CHECKED`.

## Automação

- Saída estruturada vai para stdout; erros estruturados vão para stderr.
- Códigos: 0 sucesso/admit, 1 recusa, 2 erro de uso/ferramenta nos
  verificadores que definem essa separação.
- Nenhum caso de falha pode conter traceback.
- Caminhos com espaços são testados como valores de argumentos.
- Nomes iniciados por hífen são testados com `./-leading.basm` e
  `./-leading.o`; arquivos `-policy.json` e `-anchors.json` são passados por
  caminho absoluto.

## Distinções obrigatórias

| Pergunta | Onde aparece |
|---|---|
| Os bytes são íntegros? | `integrity` |
| Quem assinou? | `signature:<role>` e `signer` |
| A política foi satisfeita? | `decision`, `checks`, `reasons` |
| O que foi modelado? | `scope`, `properties`, `analysis` |
| O que não foi verificado? | `unverified`, `functional_result: NOT_CHECKED` |
| Houve execução? | `execution_verified:false`, `payload_execution:false`, `sandbox:"none"` |

As novidades continuam opcionais; a montagem comum não depende delas.
