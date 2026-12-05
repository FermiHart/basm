# W29 — Consumo local e controlado da cápsula

**Implementação:** `tools/capsule_consume.py`  
**Testes:** `tests/campaign/test_capsule_consume.py`

## Admissão

`create_admission` executa a W28 e produz `basm-capsule-admission-v1` com:

- decisão, política e âncoras;
- digest da cápsula, do executável e da decisão da cadeia;
- escopo e propriedades não verificadas;
- assinatura do papel `consumer`, com papel e chave vinculados.

A admissão **não cria um executável e não inicia processo**. O teste injeta um
`subprocess.run` que falha se qualquer execução for tentada durante a
admissão.

## Execução

`run_admission`:

1. verifica a assinatura da admissão;
2. reexecuta a W28 e compara a decisão com a admissão;
3. exige os digests explícitos de cápsula e executável;
4. resolve novamente o blob executável por `PackagePaths`;
5. confere os bytes com o digest admitido;
6. cria um `memfd`, escreve os bytes exatos e executa
   `/proc/self/fd/<fd>` com `pass_fds`, `shell=False`, ambiente mínimo, cwd
   privado, timeout e limites de saída/CPU/arquivos.

Não há fallback para execução por caminho. Se `memfd_create` ou o handoff não
estiver disponível, a execução falha fechada. O resultado distingue
`PERFORMED_HOST`, `sandbox:"none"`, `beyond_guest:"NOT_RUN"` e
`execution:"NOT_PERFORMED"` em recusas.

## Demonstração

O fixture usa `examples/hello_linux_x86_64.basm`, ligado com script explícito,
evidência W23, pós-link W24, cápsula W27 e cadeia W28. A execução host
produz exatamente `Hello from BearBasm!\n` e status 0. Nenhuma outra
plataforma/guest é qualificada.

## Recusas

- Cápsula adulterada: recusa antes de `_run_memfd`.
- Outra cápsula válida: a admissão antiga não se aplica.
- Assinatura de admissão inválida ou papel errado: recusa.
- Digest esperado diferente: recusa antes de executar.
- Payload hostil não é executado para fins de teste.

## Limites

- A execução é uma demonstração host Linux x86-64, não confinamento.
- `sandbox:"none"`; loader, kernel e ambiente real são responsabilidade do
  consumidor.
- A W29 não implementa a propriedade genérica `execution` da W13.
- A admissão e a execução são etapas separadas; a segunda sempre revalida a
  cadeia.
