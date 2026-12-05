# W22 — Registro de aceite

**Resultado: ACEITA** no escopo de fechamento das entradas da ligação.

| Critério | Evidência |
|---|---|
| Objetos, bibliotecas/membros, scripts, configuração e linker identificados | `test_real_link_closure_and_order` |
| Ordem significativa preservada | `arguments`, `inputs[].order`, `test_real_link_closure_and_order` |
| Entrada não resolvida/ausente não produz evidência | `test_unresolved_and_missing_inputs_preserve_previous_output` |
| Entrada/script/saída alterados são detectados | `test_altered_input_script_and_output_are_detected` |
| BearLinker/lane host separados, sem fallback | `test_no_linker_fallback_and_spaces` |
| Caminhos com espaços cobertos | `test_no_linker_fallback_and_spaces` |

Próxima wave: **W23 — evidência do executável final**.
