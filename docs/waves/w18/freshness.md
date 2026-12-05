# W18 — Frescor, rollback e concorrência da admissão

**Implementação:** `tools/portable_freshness.py` e extensões de
`tools/publish_generation.py`  
**Testes:** `tests/campaign/test_portable_freshness.py`

## Estado externo

O frescor é opcional e não muda o schema de `current.json`. O estado
`basm-generation-freshness-v1` fica em um arquivo separado, fornecido pelo
consumidor, e contém:

- sequência monotônica;
- nome da geração e SHA-256 do manifesto canônico de `current.json`;
- digest do estado anterior;
- assinatura Ed25519 do papel `freshness`, autorizada por um cofre de âncoras
  externo.

A assinatura do estado não é a assinatura da prova. Ela é verificada com
`--freshness-anchors`, e a validade temporal do signatário usa `--freshness-now`
explícito, como na W14.

## Publicação e recuperação

Com `--freshness-state`, `--freshness-anchors` e `--freshness-signing-key`:

1. O publicador cria o staging e valida prova, objeto, contrato e política.
2. Sob lock exclusivo do arquivo de estado, lê e valida o estado anterior.
3. Incrementa a sequência e vincula o manifesto completo da nova geração.
4. Grava e sincroniza o **estado primeiro**, depois `current.json`.
5. Em falha, remove somente o staging próprio.

Como estado e ponteiro são arquivos distintos, não há atomicidade universal
entre eles. A ordem escolhida é fail-closed: se houver interrupção entre as
duas escritas, o estado nomeia uma geração e o ponteiro ainda nomeia outra (ou
nenhuma), e a verificação recusa. Uma invocação posterior pode avançar a partir
do estado válido e recuperar o fluxo.

Publicadores concorrentes que usam o mesmo arquivo de estado são serializados
pelo lock; o estado final contém uma sequência por publicação e o ponteiro
corresponde ao último estado.

## Regras de frescor do consumidor

- `--freshness-state` + `--freshness-anchors`: exige estado autêntico e
  correspondência exata com a geração/manifesto atual.
- `--freshness-min-sequence N`: recusa estado com sequência menor que N.
- `--freshness-state-digest HEX`: fixa o estado exato (CAS), detectando troca ou
  rollback do próprio arquivo de estado.

Se um atacante puder substituir também o arquivo de estado por uma versão
antiga corretamente assinada, o consumidor precisa fornecer uma sequência
mínima ou digest do estado obtido por um canal confiável. Sem essa âncora
external, não existe detecção de rollback entre dois estados válidos. Para
publicação, o piso deve ser a última sequência confiável + 1 quando se deseja
proibir reuso de sequência.

## CLI

```sh
python3.11 tools/publish_generation.py publish \
  --basm build/host/basm --root /geracoes --source fonte.basm \
  --sign producer.seed --trusted-key producer.pub \
  --freshness-state /estado/freshness.json \
  --freshness-anchors anchors.json \
  --freshness-signing-key freshness.seed \
  --freshness-min-sequence 8 \
  --freshness-state-digest <estado-anterior>

python3.11 tools/publish_generation.py verify \
  --basm build/host/basm --root /geracoes \
  --trusted-key producer.pub \
  --freshness-state /estado/freshness.json \
  --freshness-anchors anchors.json \
  --freshness-min-sequence 8
```

`verify` retorna `freshness.sequence`, `state_digest`, geração, manifesto e
signatário. O resultado não afirma execução ou confinamento.

## Limites

- O lock usa `flock` local; não coordena hosts ou filesystems de rede.
- O arquivo de estado precisa de proteção contra rollback; sequência/digest
  externos são a âncora quando o armazenamento não é confiável.
- A chave antiga precisa permanecer válida durante a sobreposição de rotação
  para o publicador conseguir validar o estado anterior.
- O fluxo antigo sem `--freshness-*` permanece sem lock e sem estado.
