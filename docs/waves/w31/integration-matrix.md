# W31 — Matriz integrada de interfaces e toolchains

**Implementação:** `tools/integration_matrix.py`  
**Testes:** `tests/campaign/test_integration_matrix.py`

## Matriz host

A matriz executa e registra argv, hashes de stdout/stderr, duração e código de
saída para:

- CLI e formatos;
- perfis `public`, `beyond` e `compatibility`;
- batch e cache rel8;
- versão de gerações e regressões de revisão;
- contratos;
- `elftool diff`/`attest`;
- exec-proof e attestation/trust;
- explicações, intent trace e CFG;
- montagem comum com `env -i` e `PATH=/nonexistent`.

O caso `no-auxiliary-tools` confirma que a montagem comum não depende de
Python, Perl, NASM ou ferramentas auxiliares e preserva os bytes esperados.

## Lanes

| Lane | Estado |
|---|---|
| host | PASS |
| soberana | UNAVAILABLE |
| BearLinker | UNAVAILABLE |
| Beyond/guest | UNAVAILABLE |
| AP/lab | UNAVAILABLE |

A ausência de toolchain/corpus Beyond, Bear, soberano ou AP não é convertida
em sucesso. Os testes de perfil exercitam a seleção e as recusas no host; não
qualificam o guest.

## Evidência

`evidence/matrix.json` contém os casos, hashes dos binários, resultados e
lanes. Logs stdout/stderr de cada caso ficam no diretório de execução da
matriz; os relatórios consolidados são copiados para `evidence/` no aceite.

## Preservação

- Os testes existentes verificam bytes, recusas e saídas estruturadas.
- `no-auxiliary-tools` prova que a montagem simples continua independente.
- As novidades W20–W30 permanecem opcionais.
