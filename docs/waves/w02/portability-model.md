# W02 — Modelo de portabilidade e escopo da evidência

**Estado:** em definição para aceite  
**Dependência:** W01 aceita  
**Escopo:** decisão de projeto. Nenhum formato wire novo é implementado nesta wave.

## 1. Problema

A evidência atual é verificável no workspace que a produziu, mas não é
portátil: os caminhos gravados de fonte, saída e dependências precisam existir
no consumidor. Mover um objeto ou uma geração para outro diretório não basta.

A W02 define o modelo que permitirá consumo offline em outra raiz sem depender
do diretório original do produtor, separando quatro perguntas que hoje aparecem
 misturadas:

1. **Integridade:** os bytes recebidos correspondem aos bytes declarados?
2. **Confiança:** quem declara esses bytes e qual autoridade externa aceita essa
   declaração?
3. **Análise:** quais propriedades foram realmente reavaliadas pelo consumidor?
4. **Execução:** o que o ambiente fará com o artefato depois da admissão?

## 2. Identidade de conteúdo

A unidade de identidade não é o caminho absoluto nem o nome do arquivo. É o
par `(algoritmo, digest)` sobre os bytes canônicos de um membro do pacote.

O pacote portátil terá uma identidade composta derivada de um manifesto
canônico que declara, para cada membro:

- identificador lógico estável (`object`, `source`, `include`, `incbin`,
  `proof`, `contract`, `target`, `receipt`, `tool-identity`, etc.);
- papel e obrigatoriedade;
- tamanho em bytes;
- SHA-256 dos bytes;
- localização relativa segura dentro do pacote;
- relações de derivação com outros membros, quando aplicáveis.

Regras:

- A identidade composta muda quando qualquer membro coberto muda.
- Nomes de exibição e caminhos do produtor são metadata não autoritativa.
- Renomear ou mover a raiz do pacote não muda sua identidade.
- Um membro não declarado não participa da identidade e não recebe autoridade
  do pacote.
- Symlinks, hardlinks, FIFOs, devices e caminhos absolutos ou com `..` não são
  membros portáteis válidos.
- Colisões de identificador lógico, de caminho relativo ou de digest com bytes
  diferentes invalidam o pacote.

A canonicalização exata e o domínio de hash serão especificados na W03.

## 3. Separação dos quatro planos

### 3.1 Integridade

Pergunta: **“Os bytes recebidos são os bytes declarados?”**

O consumidor verifica manifesto, tamanhos, hashes, relações de derivação e
fechamento. Sucesso aqui não diz quem assinou, nem se o programa é correto.

### 3.2 Confiança

Pergunta: **“Quem assina esta declaração e essa identidade é aceita para este
papel?”**

A resposta vem de âncoras externas escolhidas pelo consumidor. Uma chave
embutida na prova não se autopromove a autoridade. Política, versão mínima,
papel do signatário, checker e target também são escolhas externas.

### 3.3 Análise

Pergunta: **“O que o consumidor realmente reavaliou?”**

Propriedades de contrato, CFG, traces ou outras análises só contam quando o
checker correspondente é executado sobre os bytes admitidos, com
contrato/target/checker selecionados pelo consumidor. Um recibo assinado ou
armazenado não substitui reanálise.

### 3.4 Execução

Pergunta: **“O artefato foi admitido para qual uso e por qual ambiente?”**

Admissão não implica execução. O consumidor pode verificar sem executar, pode
admitir para publicação e pode, separadamente, entregar o artefato a um loader.
O pacote não promete confinamento, configuração de hardware ou segurança de
memória.

## 4. Conteúdo mínimo do pacote portátil

O modelo define papéis lógicos; a serialização fica para a W03.

| Papel | Obrigatoriedade | Finalidade |
|---|---|---|
| Manifesto | Obrigatório | Identidade composta, papéis, hashes e relações |
| Objeto/artefato | Obrigatório | Bytes cuja admissão será decidida |
| Prova legada ou nova | Obrigatório para fluxos com evidência | Declaração de procedência a verificar |
| Fonte raiz | Obrigatório quando exigido pela prova | Recomputar hash e, quando aplicável, expansão |
| Includes/incbin | Obrigatório quando consumidos | Fechar entradas reais |
| Configuração efetiva | Obrigatório para perfis que a exigem | Reproduzir a interpretação do fonte |
| Identidade da ferramenta | Obrigatório | Saber qual ferramenta o consumidor deve ancorar |
| Contrato/target/checker | Condicional | Análise de propriedades escolhida pelo consumidor |
| Recibo de análise | Opcional | Cache/comparação; nunca substitui reanálise |

Regras de ausência:

- Papel obrigatório ausente: **recusa**.
- Papel condicional exigido pela política e ausente: **recusa**.
- Papel opcional ausente: reportar como ausente, sem converter em propriedade
  verificada.
- Ferramenta exigida e ausente: **recusa de análise**, não aprovação por
  timeout/fallback.
- Membro extra: preservado como não coberto ou recusado conforme a política;
  nunca recebe autoridade implícita.

## 5. Cenário de consumo offline

O cenário normativo para as waves seguintes é:

```text
produtor:  /workspace/projeto  ->  pacote portátil
transporte: cópia do pacote
consumidor: /media/offline/pacote
```

O consumidor deve conseguir:

1. Ler o manifesto sem acessar `/workspace/projeto`.
2. Resolver todos os membros exigidos dentro da nova raiz.
3. Recomputar hashes e relações sobre os bytes fornecidos.
4. Aplicar uma chave confiável externa, se houver.
5. Reexecutar as análises exigidas pela política.
6. Emitir um resultado que separe:
   - integridade;
   - identidade do signatário;
   - autoridade do signatário;
   - propriedades de análise verificadas;
   - propriedades não verificadas;
   - decisão de admissão.

O resultado deve ser determinístico para o mesmo pacote, política, âncoras e
ferramentas. Ausência, adulteração, alias ou travessia deve produzir recusa
limitada, sem executar payload.

## 6. Compatibilidade com evidência legada

- Provas v2/v3/v4 existentes continuam legíveis pelos verificadores atuais.
- Nenhuma prova antiga será reescrita para parecer portátil.
- Um pacote novo pode transportar uma prova legada como membro opaco e incluir
  os bytes que o consumidor precisa para recomputar as propriedades exigidas.
- Se a política exigir portabilidade completa, a prova legada sozinha não
  satisfaz a exigência; os membros e relações novas são necessários.
- Se a política exigir v4, v2/v3 continuam aceitos apenas onde o contrato
  antigo os aceita, sem downgrade silencioso.
- A montagem comum continua sem exigir pacote, prova ou ferramentas auxiliares.

## 7. Matriz de consumidores

| Consumidor | Precisa de | Não pode inferir |
|---|---|---|
| Assembler comum | Nada do pacote | Evidência/política não é pré-requisito de montagem |
| Verificador de attestation | Prova, bytes exigidos, ferramenta/âncora conforme política | Confiança a partir da chave embutida |
| Publicador de gerações | Objeto, prova, membros e política externa | Portabilidade a partir de `current.json` |
| Checker de contratos | Objeto, contrato, target, checker e fonte se exigida | Correção funcional ou configuração real de hardware |
| Demo | Pacote ou workspace explicitamente fornecido | Que a demonstração qualifica Beyond/guest |
| Futuro verificador de cadeia | Objeto, executável, cápsula e relações | Execução ou confinamento a partir de assinatura |

## 8. Não objetivos da W02

- Definir o wire format versionado (W03).
- Implementar resolução de caminhos (W04).
- Implementar fechamento de includes/incbin (W05).
- Implementar o verificador offline (W06) ou transporte (W07).
- Provar equivalência comportamental, segurança de memória ou confinamento.
- Empacotar toolchain/seed ou chaves privadas.
- Alterar as provas v2/v3/v4 existentes.

## 9. Critérios de aceite da W02

1. O modelo separa explicitamente integridade, confiança, análise e execução.
2. A identidade composta independe da raiz e do caminho do produtor.
3. Os papéis e as regras de ausência estão definidos para cada consumidor.
4. O cenário offline em outra raiz está especificado sem execução de payload.
5. A compatibilidade com v2/v3/v4 preserva os bytes antigos e proíbe downgrade
   silencioso.
6. A montagem comum permanece independente das novidades.
