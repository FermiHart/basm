# W12 — Âncoras externas e identidades permitidas

**Implementação:** `tools/portable_policy.py`  
**Testes:** `tests/campaign/test_portable_anchors.py`

## Cofre de âncoras

O consumidor fornece um arquivo externo `basm-trust-anchors-v1` com:

- `keys`: papel, `key_id`, chave pública, status;
- `tools`, `contracts`, `targets`, `checkers`: IDs, SHA-256, versão e status;
- campos opcionais de ciclo de vida `not_before`, `not_after`, `revoked`
  (usados na W14).

O arquivo é canônico e validado. Chaves com `key_id` divergente, duplicatas e
status inválidos são recusados. Não há descoberta por rede nem identidade
oficial embutida.

## Autorização

- `authorize_package` tenta somente chaves ativas do papel exigido.
- Uma assinatura válida de chave não listada não é aceita.
- Uma chave revogada não é tentada.
- O resultado carrega `authorized_anchor` somente quando uma âncora realmente
  autorizou a admissão.
- `find_artifact` seleciona ferramentas/checkers/contratos/targets ativos por
  ID e, opcionalmente, SHA-256.

## Compatibilidade

- `--trusted-key` do Basm/elftool e `verify_package(..., trusted_key=...)`
  permanecem inalterados.
- O cofre é uma camada opcional; sem ele, o comportamento antigo de integridade
  e chave explícita continua valendo.
- Nenhuma seed ou chave privada é armazenada no cofre.
