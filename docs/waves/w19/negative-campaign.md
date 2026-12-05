# W19 — Negativos de confiança e política

**Implementação:** `tests/campaign/test_trust_negative.py`  
**Evidência:** `evidence/negative-campaign.json`, `evidence/make-check.log`

A campanha exercita o fluxo completo com dados sintéticos e sem executar
payload. Cada caso negativo exige recusa; os dois controles positivos exigem o
comportamento antigo sem política.

| Caso | Resultado esperado |
|---|---|
| `unanchored-signer` | Integridade válida, autoridade ausente |
| `unanchored-signer-policy` | Política recusa signatário não ancorado |
| `revoked-signer` | Assinatura válida não satisfaz âncora revogada |
| `missing-signature` | Política recusa pacote sem assinatura |
| `downgrade-v3-closure` | Fechamento portátil exige attestation v4 |
| `downgrade-policy-version` | Política não aceita attestation v3 |
| `removed-admission-receipt` | Recibo ausente não fornece prova |
| `removed-contract-result` | Remover resultado de contrato não contorna exigência |
| `policy-swap-decision` | Digest de política fixado externamente recusa troca |
| `policy-swap-receipt` | Recibo não satisfaz política esperada diferente |
| `coherent-manifest-no-authority` | Manifesto/assinatura coerentes não criam autoridade |
| `revoked-receipt-signer` | Recibo de signatário revogado é recusado |
| `wrong-receipt-role` | Papel do recibo precisa corresponder ao esperado |
| `rollback-generation-only` | Estado externo recusa geração antiga |
| `rollback-state-and-generation` | Piso de sequência recusa estado antigo |
| `state-substitution-cas` | Digest fixado recusa estado substituído |
| `normal-publisher-flow` | Publicação/verificação comum continua válida |
| `normal-assembly` | Montagem comum não depende de política |

O relatório JSON registra casos, resultados e `payload_execution: false`.
