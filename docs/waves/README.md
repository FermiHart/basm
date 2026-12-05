# Basm — execução das waves

Índice local gerado a partir de `.github/basm-roadmap.json`.
O roadmap permanece a fonte normativa; esta página não altera estados.

Baseline: **0.1.0-dev.1** · Planejadas: **40** · Aceitas: **40** · Próxima: **—**

| Wave | Bloco | Entrega | Estado | Dependências |
|---|---|---|---|---|
| W01 | B1 | Contrato de evolução e consumidores | ACCEPTED | — |
| W02 | B1 | Modelo de portabilidade e escopo da evidência | ACCEPTED | W01 |
| W03 | B1 | Contrato versionado da evidência portátil | ACCEPTED | W01, W02 |
| W04 | B1 | Identidades e resolução de caminhos portáveis | ACCEPTED | W03 |
| W05 | B1 | Fechamento das entradas realmente consumidas | ACCEPTED | W03, W04 |
| W06 | B1 | Verificador portátil independente e offline | ACCEPTED | W04, W05 |
| W07 | B1 | Transporte e publicação consistentes da evidência | ACCEPTED | W05, W06 |
| W08 | B1 | Migração e reprodutibilidade da portabilidade | ACCEPTED | W01, W06, W07 |
| W09 | B1 | Negativos da atestação portátil | ACCEPTED | W06, W07, W08 |
| W10 | B1 | Checkpoint local de atestação portátil | ACCEPTED | W09 |
| W11 | B2 | Modelo de confiança e responsabilidades | ACCEPTED | W10 |
| W12 | B2 | Âncoras externas e identidades permitidas | ACCEPTED | W11 |
| W13 | B2 | Contrato da política de admissão | ACCEPTED | W11, W12 |
| W14 | B2 | Identidade da política e ciclo de vida das chaves | ACCEPTED | W12, W13 |
| W15 | B2 | Avaliador e decisões determinísticas | ACCEPTED | W13, W14 |
| W16 | B2 | Admissão no publicador existente | ACCEPTED | W10, W15 |
| W17 | B2 | Recibos auditáveis de decisão | ACCEPTED | W15, W16 |
| W18 | B2 | Frescor, rollback e concorrência da admissão | ACCEPTED | W14, W16, W17 |
| W19 | B2 | Negativos de confiança e política | ACCEPTED | W12, W15, W17, W18 |
| W20 | B2 | Marco local: primeiro produto útil | ACCEPTED | W10, W19 |
| W21 | B3 | Contrato de estágios e derivação | ACCEPTED | W20 |
| W22 | B3 | Fechamento das entradas da ligação | ACCEPTED | W21 |
| W23 | B3 | Evidência do executável final | ACCEPTED | W20, W22 |
| W24 | B3 | Verificação independente pós-link | ACCEPTED | W21, W23 |
| W25 | B3 | Contratos sobre os bytes finais | ACCEPTED | W24 |
| W26 | B3 | Contrato e fechamento da cápsula | ACCEPTED | W21, W24, W25 |
| W27 | B3 | Empacotamento e evidência da cápsula | ACCEPTED | W23, W26 |
| W28 | B3 | Verificação da cadeia completa | ACCEPTED | W20, W23, W25, W27 |
| W29 | B3 | Consumo local e controlado da cápsula | ACCEPTED | W28 |
| W30 | B3 | Checkpoint local da cadeia de artefatos | ACCEPTED | W20, W29 |
| W31 | B4 | Integração de interfaces e toolchains | ACCEPTED | W01, W30 |
| W32 | B4 | Entradas hostis e fronteiras de leitura | ACCEPTED | W31 |
| W33 | B4 | Limites de recursos e custo observado | ACCEPTED | W31, W32 |
| W34 | B4 | Falhas de I/O e recuperação transacional | ACCEPTED | W18, W27, W31, W32 |
| W35 | B4 | Segredos e privacidade da proveniência | ACCEPTED | W31, W32, W34 |
| W36 | B4 | UX de inspeção e decisão | ACCEPTED | W20, W30, W31 |
| W37 | B4 | Empacotamento e reprodução por terceiros | ACCEPTED | W33, W34, W35, W36 |
| W38 | B4 | Qualificação integrada do candidato | ACCEPTED | W31, W32, W33, W34, W35, W36, W37 |
| W39 | B4 | Revisão independente e prontidão operacional | ACCEPTED | W38 |
| W40 | B4 | Marco local: candidato integrado | ACCEPTED | W10, W20, W30, W39 |

## Regras de execução local

- Uma wave só é aceita com evidência reproduzível dos critérios do roadmap.
- Dependências são respeitadas; trabalho preparatório não conta como wave.
- Falhas e gates não executados permanecem registrados como tais.
- Checkpoints W10/W20/W30/W40 consolidam evidências, não autorizam publicação remota.
- A montagem comum permanece independente de ferramentas auxiliares.
