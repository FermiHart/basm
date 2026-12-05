# W20 — Guia curto do consumidor

## Demonstração reproduzível

```sh
cd /tmp/opencode/basm
rm -rf /tmp/basm-product-demo
/usr/bin/python3.11 tools/product_flow.py \
  --basm build/host/basm \
  --work /tmp/basm-product-demo \
  --output /tmp/basm-product-report.json
cat /tmp/basm-product-report.json
```

O resultado deve ter `status: PASS`, `decision: admit`,
`receipt_valid: true`, `payload_execution: false` e três recusas:
`wrong-role`, `tampered-package` e `tampered-transport`.

O diretório de trabalho contém apenas dados sintéticos:

- `producer/`: fonte, includes, objeto, prova, pacote e chaves de teste;
- `transport/`: archive determinístico e checksum;
- `consumer/`: pacote extraído, âncoras, política, decisão e recibo.

## Fluxo real resumido

1. Montar com `--emit-attestation-v4` e, se desejado, `--sign`.
2. Fechar as entradas com `portable_closure.py build`.
3. Assinar o pacote com `portable_verify.py sign`.
4. Transportar com `portable_transport.py pack`.
5. Em outra raiz, extrair com `portable_transport.py unpack --trusted-key`.
6. Fornecer suas próprias âncoras e política e executar
   `portable_policy.py evaluate --package ... --policy ... --anchors ...`.
7. Se necessário, emitir e verificar recibo com `receipt-create` e
   `receipt-verify`, fixando os digests esperados.

O consumidor não precisa do workspace do produtor. A confiança vem das chaves
escolhidas por ele, não de rótulos do pacote. A política é opcional e não faz
parte da montagem comum.

## O que o resultado significa

- `admit`: integridade, signatário e requisitos da política conferidos.
- Recibo válido: a decisão foi assinada por uma autoridade de admissão
  aceita; `admission_revalidated:false` lembra que o pacote atual precisa ser
  reavaliado quando o consumidor exigir estado atual.
- Recusa de pacote/transporte adulterado: os bytes ou o conjunto não
  correspondem à evidência.
- Nenhum resultado afirma execução segura, confinamento ou correção
  funcional.

## Falhas esperadas

- Política exige `auditor`: recusa por papel não autorizado.
- Objeto alterado após o fechamento: recusa de integridade.
- Archive alterado: recusa de checksum/transporte.
- Recibo ou política trocados: recusa por identidade.
