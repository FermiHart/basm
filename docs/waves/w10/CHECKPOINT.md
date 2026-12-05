# W10 — Checkpoint local de atestação portátil

**Resultado:** ACEITO  
**Evidência principal:** `evidence/checkpoint.json`

O checkpoint reproduz o fluxo completo B1 em raízes separadas:

1. Produz duas árvores idênticas com caminhos relativos.
2. Monta fonte/include/incbin com attestation v4.
3. Constrói pacotes portáteis e verifica a configuração contra a prova.
4. Assina os pacotes com uma seed sintética de teste.
5. Empacota deterministicamente e transporta para uma raiz offline com espaços
   e Unicode.
6. Verifica integridade e autorização na raiz de destino.
7. Repete a produção e compara os bytes dos arquivos de transporte.
8. Verifica que v2/v3 continuam legíveis e inalterados.
9. Executa o corpus negativo de 46 casos.

## Resultado registrado

- `status`: PASS
- `reproducible`: true
- `offline_admit`: true
- `signature_authorized`: true
- `legacy_unchanged`: true
- `negative_corpus`: true

## Limites preservados

- Sovereign e Beyond permanecem indisponíveis neste workspace.
- `expanded_sha256` continua registrado, não rederivado.
- A análise de propriedades não é executada pelo verificador W06.
- Falhas legadas opcionais da W01 continuam registradas para triagem.
- Nenhum push, tag, release ou publicação remota foi realizado.

## Comando de reprodução

```sh
python3.11 tools/portable_checkpoint.py \
  --output /tmp/basm-checkpoint.json
```

O runner standalone também executa `test_portable_checkpoint.py`.
