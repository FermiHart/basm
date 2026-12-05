# W06 — Verificador portátil independente e offline

**Implementação:** `tools/portable_verify.py`  
**Testes:** `tests/campaign/test_portable_verify.py`

O verificador consome apenas o pacote, a política e, opcionalmente, uma chave
pública externa. Ele não usa os caminhos do produtor e não executa payload.

## Comandos

```sh
python3.11 tools/portable_verify.py verify --package /pacote
python3.11 tools/portable_verify.py verify --package /pacote \
  --trusted-key chave-publica --role producer

python3.11 tools/portable_verify.py sign --package /pacote \
  --key seed-do-produtor --role producer
```

`verify` retorna JSON com `decision`, `integrity`, `package_digest`,
`signatures`, `analysis` e `reasons`. Sem `--trusted-key`, o resultado é
integridade apenas; a chave embutida no envelope não se torna autoridade.

## Verificações realizadas

- Manifesto canônico, schema/versão e limites.
- Membros, papéis, relações e grafo acíclico.
- Resolução W04 de todos os membros e seus bytes.
- Relação entre objeto, prova, fonte, includes, incbin, configuração e
  ferramenta.
- Recomputação de `dependency_root` via parser v4.
- Recomputação de `configuration_sha256` da declaração canônica.
- Correspondência entre objeto e `output_sha256`.
- Correspondência entre ferramenta e `tool_sha256`.
- Correspondência de cada dependência com os registros v4 e suas relações
  `consumes`.
- Assinaturas Ed25519 sobre o `package_digest`, com papel e `key_id`.
- RFC 8032 é coberto por teste independente.

## Resultado e limites

- `expanded_sha256` é reportado como `recorded_not_rederived`.
- `analysis.status` é `not_checked`: a W06 não executa checker nem payload.
- Uma assinatura inválida é recusada mesmo sem âncora externa.
- Sem chave externa, uma assinatura válida aparece como
  `cryptographically_valid:true` e `authorized:false`.
- Com `--trusted-key`, exatamente uma assinatura do papel exigido precisa ser
  válida e corresponder à chave.
- O verificador não promete atomicidade contra modificação concorrente do
  pacote após a leitura.
- Não há política de revogação/frescor; ela pertence às waves W11–W19.

## Independência

A verificação não invoca o binário Basm para decidir integridade. Ela usa uma
implementação Python de SHA-256/Ed25519 e os parsers/recomputações do pacote.
O parser de configuração e o formato canônico são compartilhados com o
construtor para evitar divergência de serialização, mas as verificações são
reexecutadas sobre os bytes recebidos.
