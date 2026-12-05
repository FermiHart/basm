# W33 — Limites de recursos e custo observado

**Implementação:** `tools/resource_profile.py`  
**Testes:** `tests/campaign/test_resource_profile.py`

## Medição

Cada workload é executado por `fork`/`execve` e coletado com `wait4`:

- tempo de parede;
- `ru_maxrss` do filho;
- código de saída, timeout e stdout/stderr limitados;
- hash/tamanho do artefato e verificação funcional antes da comparação.

Workloads medidos separadamente:

1. montagem comum;
2. montagem com attestation v4 e assinatura;
3. fechamento portátil;
4. verificação portátil;
5. avaliação de política;
6. empacotamento de transporte;
7. desem pacotamento e verificação.

O relatório contém amostras, mediana/min/max e custo observado. Não há metas
inventadas nem comparação com thresholds antigos. O custo das análises
opcionais não é atribuído à montagem comum.

## Orçamentos verificados

| Recurso | Limite |
|---|---:|
| Fonte | 16 MiB |
| Manifesto portátil | 1 MiB |
| Membro portátil | 1 GiB |
| Total portátil | 4 GiB |
| Imagem ELF | 64 MiB |
| Membros de cápsula | 4096 |
| Função de contrato | 4096 bytes |
| Instruções/estados/passos do contrato | 512/512/2048 |

## Excesso controlado

- Tar com membro declarado acima de 1 GiB: recusa antes de extrair.
- Tar com cinco membros de 1 GiB: recusa pelo total de 4 GiB sem escrever o
  payload.
- Manifesto de cápsula com 4097 membros: recusa.
- ELF com ranges declarados inválidos: recusa.
- Fonte esparsa de 16 MiB + 1: recusa controlada, sem criar saída.

## Suítes legadas

`preprocessor-limits`, `text-capacity`, `expression-cache`,
`atomic-publication` e `performance-infrastructure` são executadas e
registradas. `atomic-publication` mantém a distinção entre limpeza
controlada e morte por sinal; esta última não é apresentada como sucesso.

## Limites

- `max_rss_kib` é o high-water mark do filho, não uma média.
- Os números são específicos do host/snapshot e não uma promessa de
  desempenho.
- Não há teste de OOM do kernel; recusas controladas usam limites declarados
  pelas ferramentas.
