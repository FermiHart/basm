# W37 — Registro de aceite

**Resultado: ACEITA** no escopo de empacotamento e reprodução por terceiros.

| Critério | Evidência |
|---|---|
| Pacote fonte isolado reproduz a lane host sem checkout Git | `test_isolated_source_and_binary_reproduction`, `isolated_gate` |
| Allowlists, manifestos e hashes conferidos | `_manifest_checks`, `SHA256SUMS` |
| Instalação/remoção preservam arquivos alheios | `test_packaging.py`, `install_tests: PASS` |
| Plataformas declaradas não são ampliadas | `linux-x86_64`, `sovereign_install: UNAVAILABLE` |
| Evidências brutas e caminhos privados não entram no fonte | `excluded_wave_evidence`, `_manifest_checks` |
| Pacotes fonte e binário reproduzíveis | Comparação de archives/checksums |

Próxima wave: **W38 — qualificação integrada do candidato**.
