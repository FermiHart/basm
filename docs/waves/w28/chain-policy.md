# W28 — Verificação da cadeia completa

**Implementação:** `tools/chain_verify.py`  
**Testes:** `tests/campaign/test_chain_verify.py`

## Política

`basm-chain-policy-v1` é canônica e separada da política W13. Ela seleciona:

- lane `host-ld`;
- papéis de objeto, executável e cápsula;
- exigência de script explícito, contrato final e preservação dos bytes do
  objeto;
- papéis com chaves disjuntas, stack não executável e proibição de W+X;
- digests esperados de pacotes de objeto, executável e cápsula.

Campos desconhecidos e digests malformados são recusados.

## Verificação

1. Valida o fechamento e a assinatura da cápsula W27.
2. Reconstrói, em diretório temporário, os arquivos declarados pela cápsula.
3. Reexecuta `verify_closure` e confere o digest do fechamento W22.
4. Verifica a evidência W23, seu papel e o executável final.
5. Verifica cada pacote de objeto W20 com o papel `object` e reexecuta o
   mapeamento objeto→pacote dos objetos diretos e membros de arquivo.
6. Reexecuta a W24 e compara com o resultado pós-link armazenado.
7. Aplica as regras de W+X e stack executável.
8. Reexecuta a W25 com contrato/target/fonte/recibo de objeto fornecidos e
   compara com o resultado final armazenado.
9. Confere as identidades esperadas e a disjunção dos papéis.
10. Constrói o grafo de derivação e rejeita identidades duplicadas, arestas
    quebradas e ciclos.

O resultado `basm-artifact-chain-verification-v1` contém identidades de cada
estágio, elos, checks, razões, `execution: NOT_PERFORMED` e
`decision_digest` determinístico.

## Cadeia de artefatos ≠ custódia de ferramentas

O grafo usa:

- `object:<digest>` → `link:<closure>` (`derives-from`);
- `link:<closure>` → `image:<digest>` (`derives-from`);
- `image:<digest>` → `capsule:<digest>` (`contains`);
- `analysis:<digest>` → `image:<digest>` (`checked-by`).

`elftool attest` e sua relação `output[i] == tool[i+1]` não são usados como
prova de derivação de artefatos. O campo `toolchain_custody` deixa isso
explícito.

## Recusas

- Pacote de objeto substituído ou não usado: recusa.
- Fechamento, mapa, script, arquivo ou membro alterado: recusa.
- Evidência de executável com papel errado: recusa.
- Resultado W24/W25 divergente: recusa.
- Contrato final ausente quando exigido: recusa.
- Assinatura de cápsula removida ou papel errado: recusa.
- Chave compartilhada entre papéis quando `disjoint_role_keys` é exigido:
  recusa.
- Ciclo, identidade duplicada ou aresta quebrada: recusa.

## Limites

- A verificação não executa payload e não prova correção funcional,
  segurança de memória ou confinamento.
- O perfil de cápsula exige caminhos de fechamento relocáveis; entradas
  absolutas do linker devem existir no consumidor com a identidade esperada.
- O resultado é uma decisão sob a política e as âncoras fornecidas; não é
  autoridade implícita para outro consumidor.
