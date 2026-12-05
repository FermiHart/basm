# W11 — Modelo de confiança e responsabilidades

**Escopo:** contrato de decisão para as waves W12–W20. Nenhuma política nova é
ativada por padrão.

## 1. Princípio

Integridade, identidade, autoridade, análise e execução são fatos diferentes.
Nenhum campo dentro do pacote pode promover a si mesmo a autoridade.

A decisão de admissão é uma função de:

```text
(pacote, âncoras externas, política externa, ferramentas/checker/contrato/target
 escolhidos pelo consumidor, estado externo de frescor quando exigido)
```

## 2. Papéis e responsabilidades

| Papel | Escolhe/fornece | Não pode presumir |
|---|---|---|
| Produtor | Bytes, evidência e assinatura | Que sua chave será aceita |
| Consumidor | Raiz do pacote e modo de verificação | Que bytes íntegros são autorizados |
| Autor da política | Requisitos de versão, papéis, ferramentas, contratos, targets e frescor | Que o produtor conhece sua política |
| Custodiante de chaves | Chaves públicas/âncoras e seu ciclo de vida | Que uma chave embutida é confiável |
| Autor do checker | Checker e modelo de análise | Que o checker é adequado a todo programa |
| Autoridade de target | Declaração de CPU/OS/ambiente | Que o target declarado corresponde ao hardware real |
| Controlador de admissão | Política, âncoras e decisão | Que admissão implica execução segura |
| Ambiente de execução | Loader, isolamento e configuração | Que a admissão substitui controles de runtime |

## 3. Entradas externas obrigatórias

Uma política de admissão deve identificar, fora do pacote:

- versão mínima do formato portátil;
- papéis de assinatura exigidos e chaves autorizadas por papel;
- hashes/versões de ferramentas aceitas;
- checker, contrato e target aceitos;
- exigências de análise por propriedade;
- estado de frescor/rollback, quando aplicável;
- comportamento para membros opcionais e requisitos desconhecidos.

Uma chave, contrato, target ou checker só tem autoridade se vier dessa seleção
externa. O pacote pode transportá-los como membros, mas não pode nomeá-los como
confiáveis por conta própria.

## 4. Estados separados

O resultado de verificação deve manter estes campos independentes:

| Campo | Pergunta |
|---|---|
| `integrity.valid` | Os bytes correspondem ao manifesto e às relações? |
| `signature.cryptographically_valid` | A assinatura é válida para a chave do envelope? |
| `signature.authorized` | Essa chave é aceita para o papel exigido? |
| `tool.authorized` | A ferramenta usada é aceita pela política? |
| `checker.authorized` | O checker usado é aceito? |
| `contract.authorized` | O contrato/target é aceito? |
| `analysis.verified` | A propriedade foi reavaliada sobre os bytes admitidos? |
| `freshness.valid` | O estado externo de frescor/rollback permite esta geração? |
| `decision.admit` | Todos os requisitos obrigatórios foram satisfeitos? |

Regras:

- `cryptographically_valid` não implica `authorized`.
- `authorized` não implica `analysis.verified`.
- `integrity.valid` não implica `decision.admit`.
- Uma assinatura válida de chave inesperada não satisfaz a política.
- Um recibo não autenticado não satisfaz exigência de análise.
- Um recibo autenticado também não substitui reanálise quando a política a
  exige.
- A assinatura v4 de uma prova não assina o manifesto de geração nem o recibo
  do checker.

## 5. Comportamento compatível existente

- Basm/elftool sem `--trusted-key`: integridade sob a chave embutida; sem
  autoridade externa.
- Basm/elftool com `--trusted-key`: signatário fixado externamente.
- `publish_generation.py`: campo `trust` é recomputado; não é autoridade
  armazenada.
- `contract_check.py --expect`: compara identidades e reexecuta análise; o
  recibo anterior não é prova por si só.
- `--rel8-key`: autoridade de cache compartilhada, não identidade pública de
  release.

## 6. Falhas fechadas

- Requisito desconhecido em política exigida: recusa.
- Política ausente quando admissão é solicitada: recusa.
- Chave/checker/contrato/target ausente: recusa do requisito correspondente.
- Evidência contraditória: recusa, não fallback para modo menos estrito.
- Timeout ou falha de ferramenta: requisito não comprovado, não aprovação.

## 7. Critérios de aceite da W11

1. Integridade, identidade aprovada, política e propriedades estão separadas.
2. Cada entrada de confiança tem um responsável externo explícito.
3. Prova válida de chave inesperada e recibo não autenticado não satisfazem
   requisitos.
4. A distinção entre assinatura v4, manifesto de geração e recibo do checker
   está explícita.
5. A montagem comum e os modos antigos permanecem inalterados.
