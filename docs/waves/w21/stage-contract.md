# W21 — Contrato de estágios e derivação

**Contrato legível por máquina:** `chain-contract-v1.json`  
**Escopo:** objeto → executável → cápsula, sem promover o objeto a prova de
execução.

## Estágios

| Estágio | Entradas | Saídas | Lane local |
|---|---|---|---|
| `assembly` | fonte, includes, incbin, configuração e montador | objeto ET_REL e attestation v4 | `basm-host` |
| `link` | objetos, bibliotecas/membros, scripts, configuração e linker | executável ELF64 e fechamento de ligação | `host-ld` |
| `capsule` | executável, recursos, configuração e evidências da cadeia | cápsula e manifesto | `basm-capsule-v1` |

Nenhum estágio executa payload durante a construção ou verificação.

## Duas relações diferentes

1. **Custódia da toolchain (`toolchain-custody`)**: é o elo que o
   `elftool attest` já verifica, `proof[i].output_sha256 ==
   proof[i+1].tool_sha256`. Isso mostra que o artefato de um estágio foi usado
   como ferramenta do seguinte. Não prova que uma imagem final derivou dos
   objetos certos.
2. **Derivação de artefatos (`artifact-derivation`)**: a evidência do
   executável nomeia explicitamente os digests dos objetos/evidências de
   entrada e o digest da imagem final. É uma relação sobre artefatos, não sobre
   o binário da ferramenta. As waves W22–W24 implementam essa relação.

Além disso, `final-analysis` liga a análise ao executável e aos bytes finais da
função, e `capsule-content` liga a cápsula aos membros declarados. Uma relação
não implica a outra.

## Identidade e confiança

- Objeto e imagem final: SHA-256 e tamanho dos bytes.
- Fechamento de ligação, evidência de executável e manifesto de cápsula:
  JSON canônico com separação de domínio e digest próprio.
- Assinaturas: papéis explícitos, verificados somente contra âncoras externas.
- Campos desconhecidos, versões não suportadas e downgrade: recusa.
- Uma assinatura válida não implica análise, frescor, execução ou
  confinamento.

## Significado de cápsula

Uma cápsula é um contêiner determinístico de um executável verificado,
recursos e configuração declarados. O manifesto lista todos os membros. A
cápsula não é, por si só, um loader, sandbox ou prova de que o ambiente
hospedeiro/guest é seguro. O consumidor precisa admitir a cadeia antes de
qualquer carregamento.

## Notas e provas existentes

- `basm-attestation-v4`: compromissos de montagem e do objeto ET_REL; não
  autentica `current.json`, recibo de contrato, executável final ou cápsula.
- Notas `elftool`/`elftool attest`: inspeção e custódia da toolchain; não são
  evidência da transformação de link.
- `.note.TinaProof` (exec-proof v2): compromisso associado ao objeto para o
  consumidor Tina; não prova execução, confinamento ou os bytes pós-link.
- Recibo `bearbasm-contract-result-v1`: análise local sobre uma função ET_REL;
  a revalidação pós-link exige W25 e não é herdada automaticamente.

## Lanes indisponíveis

`BearLinker`, ligação soberana, guest Beyond e loader de cápsula não estão
disponíveis neste workspace. A lane implementada é `host-ld`, com o linker
explícito e suas entradas capturadas. Não há fallback silencioso para outra
lane. Esses limites não são convertidos em sucesso.
