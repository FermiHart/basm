# W25 — Registro de aceite

**Resultado: ACEITA** no escopo de contratos sobre os bytes finais.

| Critério | Evidência |
|---|---|
| Função e bytes finais identificados e reanalisados | `test_final_bytes_are_reanalyzed_and_preserved` |
| Análise suportada reexecutada ou preservação comprovada | `properties.final_image_bytes: REANALYZED`, `preservation.verified` |
| Relocations/transformações não modeladas não herdam aprovação | Imagem dinâmica e relocation de runtime fora do recorte; `test_changed_final_function_does_not_inherit_object_approval` |
| Remoção de símbolos não usa fallback | `test_removed_symbol_table_is_rejected` |
| Recibo ET_REL preservado por bytes, não por rótulo | `test_object_receipt_must_preserve_function_bytes` |
| Piloto e CLI anteriores preservados | `test_contracts.py` 32/32 PASS, `test_contract_check_cli_image_mode` |

Próxima wave: **W26 — contrato e fechamento da cápsula**.
