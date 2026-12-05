# W32 — Entradas hostis e fronteiras de leitura

**Implementação:** `tools/hostile_boundaries.py`  
**Testes:** `tests/campaign/test_hostile_boundaries.py`

## Corpus integrado

A campanha mede cada recusa com mecanismo, duração, código/sinal, timeout,
tamanho/hash de stdout/stderr e preservação da saída. Casos novos:

| Categoria | Casos |
|---|---|
| Fonte | NUL, UTF-8 inválido, truncamento, vírgula sem operando, diretório, `/dev/zero`, FIFO, socket Unix, arquivo esparso acima do limite |
| Archive | hardlink, dispositivo de caractere e FIFO em tar |
| Portátil | manifesto truncado |
| Política | JSON profundo e política vazia |
| ELF | imagem truncada |
| Link | FIFO como linker |
| Cápsula | symlink, hardlink e socket Unix |

As suítes legadas `portable-negative`, `portable-paths`, `inputs`, `elf` e
`review-regressions` também são executadas e registradas.

## Correção de fronteira

A campanha expôs um `SIGSEGV` real em `mov eax`/`mov eax,` sem segundo
operando. `enc_mov_dispatch` chamava `seg_reg(NULL)`. A correção exige
`g_ntok >= 3` antes de acessar operandos; os casos viraram recusa com
mensagem e código 1. O teste W32 mantém esses casos para impedir regressão.

## Critérios de recusa

Uma recusa só conta quando:

- retorna código 1/2 ou exceção esperada;
- não há sinal, timeout ou traceback;
- a saída preexistente permanece inalterada;
- nenhum payload é executado.

Crash, timeout ou divergência não contam como recusa correta. O relatório
marca `generated_code_executed:false` e `payload_execution:false`.

## Evidência

`evidence/hostile-corpus.json` contém casos, resultados, tempos, hashes e
suítes legadas. Logs stdout/stderr ficam no diretório da campanha.

## Limites

- O corpus não prova ausência de todas as falhas do assembler.
- O assembler não é uma sandbox para projetos hostis; a política de caminhos
  e os limites devem ser aplicados pelo chamador.
- Casos de symlinks/hardlinks variam por fluxo e são registrados
  separadamente, sem presumir rejeição universal.
