# W13 — Contrato da política de admissão

**Implementação:** `tools/portable_policy.py`  
**Testes:** `tests/campaign/test_portable_policy.py`

## Formato

`basm-admission-policy-v1`, composição `all`, requisitos explícitos:

```json
{
  "schema": "basm-admission-policy-v1",
  "version": 1,
  "name": "baseline-admission",
  "composition": "all",
  "requirements": {
    "portable_version": 1,
    "attestation_version": 4,
    "signatures": [{"role": "producer"}],
    "tools": ["basm"],
    "contracts": [],
    "targets": [],
    "checkers": [],
    "analyses": [],
    "allow_unlisted_members": false,
    "expected_digest": "<opcional>"
  }
}
```

- Campos desconhecidos são recusados.
- `portable_version` é obrigatório e deve ser 1.
- Listas têm no máximo 64 entradas.
- Propriedades de análise aceitas: `contract`, `expanded_source`, `execution`,
  `capsule`. As três últimas são reconhecidas como requisitos, mas não são
  implementadas.
- `expected_digest` fixa a identidade composta do pacote.
- A política é ativada somente por comando explícito; não existe política
  padrão para montagem ou verificação comum.

## Avaliação

1. Verifica integridade e fechamento com W06.
2. Para cada papel de assinatura exigido, usa somente âncoras ativas do cofre.
3. Confere ferramentas contra `tool_sha256` da prova.
4. Confere contratos/targets/checkers contra os membros declarados em
   `analysis`.
5. Recusa propriedades de análise não implementadas em vez de fingir sucesso.
6. Recusa membros não listados quando `allow_unlisted_members` é falso.
7. Recusa digest divergente quando `expected_digest` é fornecido.

O resultado `basm-admission-decision-v1` contém a identidade da política,
checks individuais e motivos. `decision:admit` só ocorre quando todos os
requisitos passam.

## Limites

- Composição apenas `all`.
- Nenhuma execução de código da política.
- Análise de contrato ainda não é executada; a exigência correspondente
  permanece falha até a W15.
- A política não escolhe chaves por conta própria; o cofre W12 fornece as
  âncoras.
