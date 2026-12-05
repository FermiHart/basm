# W34 — Falhas de I/O e recuperação transacional

**Implementação:** `tools/io_recovery.py`  
**Testes:** `tests/campaign/test_io_recovery.py`

## Cobertura

| Fluxo | Casos |
|---|---|
| Montagem/publicação | `publication_fault_test.sh` com injeção de short write, EINTR, ENOSPC, fclose, rename, interloper e fopen |
| Fechamento portátil | falha injetada no segundo blob; staging removido e retry bem-sucedido |
| Assinatura de pacote | falha de escrita; assinaturas anteriores preservadas |
| Recibo/cápsula | escrita atômica; bytes anteriores preservados |
| Permissão | EACCES em diretório somente leitura; bytes anteriores preservados |
| Leitura | `test_io_snapshot.py` e `test_io_paths.py` com GCC host |
| Transporte | `test_portable_transport.py` |
| Frescor/geração | `test_portable_freshness.py`, `test_publisher_policy.py` |
| Publicação atômica | `atomic_publish_test.py` |
| Instalação | `test_packaging.py` |

O harness do assembler usa a lane host com a crypto do repositório, com o
caminho canônico `../../crypto` fornecido temporariamente. O script
`publication_fault_test.sh` passou a incluir `version.h`, necessário para
compilar a árvore modular isolada.

## Mudanças transacionais

- `portable_closure.build_package` constrói em diretório temporário irmão e
  promove com `rename` somente após validar o pacote. Falha remove o staging.
- `atomic_write_bytes` grava, sincroniza e renomeia arquivos de assinatura,
  recibo e manifesto, preservando a entrada anterior em falha.
- Assinaturas de pacote/cápsula e recibos usam essa escrita atômica.
- Blobs e manifesto de cápsula usam a mesma primitiva.

## Antes/depois da publicação

- Falha antes do `rename`: bytes anteriores intactos e staging removido.
- Falha depois do `rename` em fluxos com dois arquivos: o estado pode ficar
  incompatível e a verificação recusa até a próxima invocação recuperar.
- O publicador de gerações escreve estado antes do ponteiro; a W18 já
  demonstra fail-closed e recuperação.
- O transporte publica archive+checksum como par recuperável.
- A instalação usa journal, backups e recuperação.

## Limites

- Não há promessa de atomicidade universal, filesystem de rede ou perda de
  energia.
- O teste de EACCES é executado como usuário não root; sob root é marcado
  `SKIP_ROOT` no detalhe.
- Injeções de ENOSPC/short write usam wrappers de linker; não simulam todos
  os modos de falha de hardware.
- Nenhum payload hostil é executado.
