# W01 — Contrato da CLI e compatibilidade

Baseline: HEAD `9f999aeed57f14f4601acc0637eba5577a2f55d1`, versão
`0.1.0-dev.1`. A CLI ainda é de desenvolvimento; este documento congela o
comportamento atual para as waves seguintes, sem declarar estabilidade.

## 1. Regras de parsing

- Opções podem aparecer antes ou depois do fonte.
- Não existe `--opcao=valor`; opções longas são exatas.
- `-f` e `-o` exigem valores separados.
- Valores podem começar com `-` e continuam sendo valores.
- Exatamente um fonte posicional é aceito.
- `--` encerra opções e permite nomes iniciados por `-`.
- Múltiplos fontes são recusados.
- Opções singleton recusam até repetição idêntica; `-I`, `-D` e warnings são
  repetíveis.
- Grupos singleton: attestation v2/v4, verify/verify-strict,
  list-forms/list-instructions, help `-h`/`--help`.

## 2. Matriz de opções

| Opção | Contrato atual |
|---|---|
| `-f elf64\|bin` | Singleton; padrão `elf64`; case-sensitive |
| `-o FILE` | Singleton; padrão `a.out.o`, inclusive para `bin` |
| `-I PATH`, `-IPATH` | Repetível, máximo 16; fonte, CWD, depois `-I` |
| `-D NAME[=VALUE]`, `-DNAME[=VALUE]` | Repetível; valor padrão `1`; orçamento de 256 definições |
| `--target-profile public` | Singleton; política moderna 64-bit |
| `--target-profile beyond` | Somente no binário compatível |
| `--bootstrap ap-trampoline-v1` | Único valor; exige `beyond`, hash exato da fonte AP, sem `-D`/`-I`/batch/inventários |
| `--capabilities` | JSON `basm-capabilities-v1` em stdout |
| `--list-instructions` | JSON `basm-instructions-v1`; vocabulário, não cobertura de operandos |
| `--list-forms` | JSON `basm-forms-v1`; modo 64 fixo; 109 formas |
| `--explain` | Grava objeto e emite `basm-intent-trace-v1` em stdout |
| `--diagnostics-json` | Seleciona `basm-diagnostic-v1` em stderr e ativa proveniência |
| `--profile` | Telemetria `BASM_PROFILE key=value...` em stderr após sucesso |
| `--emit-attestation FILE` | v2 no compat sem seletor; v3 quando há perfil moderno interno |
| `--emit-attestation-v4 FILE` | v4 com fechamento de entradas; exige `g_target_profile != 0` |
| `--sign KEY` | Assina attestation; exige saída de attestation |
| `--verify-attestation FILE` | Verifica v2/v3/v4; sucesso silencioso com rc 0 |
| `--verify-attestation-strict FILE` | Igual, mas recusa prova sem assinatura |
| `--trusted-key KEY` | Somente verificação; fixa chave externa e exige assinatura |
| `--emit-exec-proof` | Adiciona `.note.TinaProof`; somente ELF64 |
| `--sign-exec-proof KEY` | Assina a nota; exige `--emit-exec-proof`; separado de `--sign` |
| `--batch JOBS.tsv` | Linhas `formato<TAB>saída<TAB>entrada`; limite 8 MiB/4096 jobs/2047 bytes por linha |
| `--jobs N` | Concorrência 1–32, padrão 8; exige `--batch` |
| `--rel8-escrow DIR --rel8-key KEY` | Par obrigatório; cache autenticado com verificações de posse, modo e symlink |
| `-g*`, `-F VALUE` | No-ops singleton; não emitem debug |
| `-Wall`, `-w*` | No-ops repetíveis de warnings |
| `-h`, `--help` | Ajuda completa em stdout; aceita apenas perfil opcional |
| `--version` | `BearBasm <versão> (<build-profile>)`; aceita apenas perfil opcional |

Chaves de assinatura/cache são arquivos regulares de até 128 bytes contendo 32
bytes brutos ou 64 hexdigits com whitespace final limitado.

## 3. Formatos de saída

| Formato | Contrato |
|---|---|
| `elf64` | ELF64 little-endian `ET_REL` x86-64, seções, símbolos, RELA e nota exec-proof opcional; sem debug |
| `bin` | Seções com conteúdo na ordem de aparição; sem cabeçalhos, símbolos ou relocations; recusa relocations não resolvidas e exec-proof |

- `org` pertence ao formato plano.
- Alguns construtos exigem ELF64, como `dq NAME wrt ..sym`, campos relativos e
  saltos near entre seções.
- `-f bin` não libera BITS 16/32 em perfis modernos.
- ELF32, PE/COFF, Mach-O e a.out estão fora do contrato.

## 4. Perfis, BITS e inventários

| Invocação | Comportamento |
|---|---|
| Público sem seletor | Perfil interno `public`; 64-bit fixo; sem bootstrap |
| Público `--target-profile public` | Mesmo comportamento |
| Público `--target-profile beyond` | Recusado no parser |
| Compat sem seletor | Reporta `compatibility`; BITS 16/32/64 e instruções legadas |
| Compat `--target-profile public` | Política moderna 64-bit |
| Compat `--target-profile beyond` | Política moderna 64-bit, exceto AP exato |
| Compat `beyond --bootstrap ap-trampoline-v1` | Somente a fonte AP fixada pode transicionar 16/32/64 |

Consequências:

- `compatibility` não é valor aceito por `--target-profile`.
- Perfis modernos recusam `pusha`, `pushad`, `popa`, `popad`, formas de pilha
  excluídas e saltos far imediatos legados.
- Compat sem seletor não pode usar `--explain`, v4 ou montagem com
  `--diagnostics-json`.
- O binário público satisfaz as exigências de perfil interno sem o argumento
  explícito.
- `--emit-attestation` só produz v2 no compat sem seletor; o público padrão
  produz v3.
- `--list-forms`: 109 formas em modo 64.
- `--list-instructions`: 203 mnemônicos nos perfis modernos e 207 no compat sem
  seletor.
- A ordem das entradas de `--list-instructions` não é contrato; consumidores
  devem parsear o JSON como conjunto/mapa.

## 5. Batch

- Linhas: `elf64|bin<TAB>saída<TAB>entrada`.
- Entradas e saídas existentes devem ser arquivos regulares; pais devem existir.
- Entradas iniciadas por `-` exigem prefixo `./`.
- Todo o manifesto é validado antes do primeiro fork.
- Saídas não podem aliasar manifesto, entradas ou outras saídas.
- Sucesso: `basm: batch complete jobs=N concurrency=M` em stderr.
- Falha de qualquer filho resulta em rc 1 no pai; o código exato do filho não é
  preservado.
- Batch recusa `-D`, `-I`, `-f`, `-o`, fonte posicional, attestation,
  assinatura, verificação, exec-proof, cache, diagnostics-json e profile.
- Não há protocolo de stdin; `-` é nome literal após `--`.

## 6. Cache rel8

- `--rel8-escrow` e `--rel8-key` são obrigatórios em conjunto.
- Diretório deve pertencer ao chamador, ter modo `0700` e não ser symlink.
- Identidade inclui ferramenta, chave, política/perfil, bootstrap, formato,
  caminho/conteúdo da fonte, dependências incbin, escolhas de prova e
  fechamento de dependências.
- Hit imprime `basm: rel8 escrow hit <id>` em stderr.
- `--explain` ignora restore para regenerar o trace.
- Entradas parciais são tratadas como miss; pares autenticados completos são
  restaurados.

## 7. stdin/stdout e comandos de informação

- Não há entrada por stdin nem saída de objeto por stdout.
- `-o -` cria um arquivo chamado `-`.
- Montagem comum bem-sucedida é silenciosa.
- `--explain` escreve JSON em stdout e ainda grava o objeto.
- Cache hit, batch e `--profile` usam stderr.
- Help, version, capabilities e inventários usam stdout e não criam `a.out.o`.
- Falha de escrita em comandos de informação retorna 1, muitas vezes sem
  mensagem em stderr.

Restrições de opções ao redor de comandos de informação são implementadas por
ramos específicos; a mensagem de erro diz “only”, mas o código aceita alguns
no-ops de debug/warning. Esse comportamento deve ser preservado ou reconciliado
explicitamente, não presumido.

## 8. Exit status e diagnósticos

- Sucesso: 0.
- Recusa controlada, erro de CLI, falha de verificação ou I/O: normalmente 1.
- Não há exit 2 específico para uso incorreto do assembler.
- Batch colapsa falhas dos filhos em rc 1.
- Wrappers Python podem usar seus próprios códigos argparse.

Formato humano:

```text
file:line: error: message
file:line: error: message 'detail'
```

Formato JSON (`basm-diagnostic-v1`) em stderr:

```text
schema, severity=error, message, detail, file, line,
expanded_line, origin, expansion_chain
```

Ressalvas:

- `--diagnostics-json` não é universal: batch, cache, algumas falhas de chave e
  verificação podem emitir texto direto.
- Ele também ativa proveniência e seus limites, podendo mudar a aceitação.
- Compat sem seletor é recusado quando diagnostics-json ativa `g_explain`.
- Verificação bem-sucedida é silenciosa; falhas de verificação são texto.
- Sem fonte, o programa imprime usage curta e retorna 1, não a ajuda completa.

## 9. Publicação e identidade de caminhos

- Saída usa temporário irmão exclusivo e rename após sucesso; a saída anterior
  sobrevive a falhas.
- Saída, prova, dependências e chaves não podem aliasar por string, hardlink ou
  diretório pai.
- Objeto e prova **não** formam um par atômico.
- O caminho do fonte entra no símbolo ELF `STT_FILE`; mudar o caminho pode mudar
  os bytes do ELF.
- Verificação Basm usa o hash do executável verificador atual; prova de outro
  build normalmente falha com `tool hash mismatch`.
- `elftool attest --tool BIN` permite fornecer a identidade esperada da
  ferramenta.

## 10. Divergências documentais registradas

1. `isa/README.md` está desatualizado: 108 formas/39 SSE/202/206, contra
   109/40/203/207 reais.
2. A ajuda diz que `--explain` e v4 exigem perfil explícito, mas o binário
   público satisfaz a exigência internamente; só o compat sem seletor precisa do
   argumento.
3. A ajuda de `--diagnostics-json` não menciona exceções de batch, cache,
   verificação e compat sem seletor.
4. O texto “only” de comandos de informação não corresponde exatamente à
   aceitação de alguns no-ops.
5. `PUBLISHER.md` menciona `beyond`, mas o publicador só funciona com
   `basm-compat` nesse perfil.
6. `make check` não cobre completamente batch, AP/target profiles, rel8,
   telemetria, attestation standalone do `elftool` ou versão do publicador.
7. O CHANGELOG declara que CLI e formatos de evidência ainda podem evoluir
   durante o desenvolvimento.

## 11. Evidência mínima para aceitar esta baseline

- Capturar `git rev-parse HEAD`, status, `VERSION`, hashes e `--version`.
- Preservar `--capabilities` e inventários JSON dos dois binários.
- Executar gates host e focais descritos em `gates-baseline.md`.
- Testar explicitamente: default `a.out.o`, ausência de stdin/objeto-stdout,
  perfis/BITS, rejeição de `--target-profile compatibility`, contagens
  109/203/207 e os cinco schemas JSON.
- Exercitar separação stdout/stderr de `--explain`, `--profile` e falhas com
  `/dev/full`.
- Exercitar diagnósticos JSON e as exceções em texto.
- Verificar seleção v2/v3/v4, strict/trusted-key e vínculo com a ferramenta.
- Verificar preservação de saída anterior em falhas de parse, escrita,
  attestation, explicação e rename.
- Verificar aliases por string, hardlink e diretório pai.
- Testar batch preflight, cache rel8 por perfil e a fronteira não atômica
  objeto+prova.
- Recusas públicas são testadas diretamente; PASS de compat não substitui
  recusa pública exigida.
