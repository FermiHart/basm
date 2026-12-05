# W29 — Registro de aceite

**Resultado: ACEITA** no escopo de consumo local e controlado da cápsula.

| Critério | Evidência |
|---|---|
| Admissão separada de execução | `test_admission_does_not_execute` |
| Consumidor usa a identidade efetivamente admitida | `test_exact_admitted_bytes_are_executed_on_host`, `test_other_valid_capsule_does_not_inherit_admission` |
| Conteúdo hostil não é executado para teste | `test_tampered_capsule_is_rejected_before_execution`, `execute.assert_not_called()` |
| Admissão não substitui revalidação | `chain_revalidated:true`, `admission_revalidated:true` |
| Papel/assinatura de admissão verificados | `test_wrong_signer_and_expected_identity_are_rejected` |
| Host distinto de Beyond/guest | `beyond_guest:"NOT_RUN"`, `sandbox:"none"` |
| Fixture benigna revisada | `hello_linux_x86_64.basm`, stdout exato |

Próxima wave: **W30 — checkpoint local da cadeia de artefatos**.
