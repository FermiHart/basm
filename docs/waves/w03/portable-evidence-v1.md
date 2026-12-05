# W03 — Contrato versionado da evidência portátil v1

**Estado:** proposto para aceite  
**Dependências:** W01, W02  
**Escopo:** especificação normativa. A implementação pertence a W04–W07.

## 1. Identificadores e domínio

- Schema: `basm-portable-evidence-v1`
- Versão do schema: `1`
- Algoritmo de hash: SHA-256
- Domínio da identidade do pacote:
  `"basm-portable-evidence-v1\0"`
- Domínio da assinatura:
  `"basm-portable-signature-v1\0"`

Um pacote é um diretório com esta forma lógica:

```text
manifest.json
blobs/sha256/<64-hex>
signatures/<role>-<key-id>.json   (opcional)
```

W07 poderá transportar a mesma árvore em um arquivo; o formato lógico não muda.

## 2. Bytes canônicos do manifesto

`manifest.json` é a única fonte da identidade composta. Seus bytes:

- são UTF-8 sem BOM;
- não possuem whitespace fora de strings;
- terminam exatamente com um byte LF;
- usam apenas objetos, arrays, strings, inteiros, booleanos e `null`;
- usam chaves de objeto ordenadas lexicograficamente por bytes UTF-8;
- usam `,` e `:` sem espaços;
- usam escape JSON mínimo e rejeitam surrogate inválido;
- não contêm floats, `NaN`, `Infinity`, inteiros fora de signed 64-bit ou chaves
  duplicadas.

A reserialização canônica dos dados parseados, mais o LF final, deve ser
byte-idêntica ao arquivo. A verificação falha se houver diferença.

### Identidade composta

```text
package_digest = SHA256(
  "basm-portable-evidence-v1\0" ||
  bytes_do_manifesto_com_LF
)
```

O digest é representado por 64 hexdigits minúsculos. Assinaturas não participam
do digest do pacote; elas o cobrem.

## 3. Campos do manifesto

Campos top-level permitidos, todos obrigatórios salvo indicação:

| Campo | Tipo | Regra |
|---|---|---|
| `schema` | string | Exatamente `basm-portable-evidence-v1` |
| `version` | inteiro | Exatamente `1` |
| `members` | array | 1..4096 membros, ordenados por `id` |
| `relations` | array | 0..16384 relações, ordenadas por `(from,to,kind)` |
| `producer` | objeto | Opcional; metadata não autoritativa |
| `analysis` | objeto | Opcional; referências para análise |

Qualquer campo top-level desconhecido é recusado.

### 3.1 `producer`

Objeto opcional com exatamente:

- `name`: string 1..64 bytes;
- `version`: string 1..64 bytes;
- `build`: 64 hexdigits minúsculos, quando presente.

Não concede confiança. A ferramenta usada deve ser ancorada externamente.

### 3.2 `members`

Cada membro é um objeto com estes campos:

| Campo | Tipo | Regra |
|---|---|---|
| `id` | string | `[a-z0-9][a-z0-9._-]{0,63}`, único |
| `role` | string | Um dos papéis da seção 4 |
| `path` | string | Exatamente `blobs/sha256/<sha256>` |
| `sha256` | string | 64 hexdigits minúsculos |
| `size` | inteiro | 0..1073741824 |
| `required` | booleano | Obrigatoriedade declarada |
| `format` | string | Opcional; identificador de formato |
| `version` | inteiro | Opcional; versão do formato |

Regras adicionais:

- O arquivo em `path` deve existir, ser regular, ter exatamente `size` bytes e
  SHA-256 igual ao declarado.
- `id` é único mesmo quando dois membros têm o mesmo conteúdo.
- O mesmo blob pode ser referenciado por mais de um `id`.
- `format` e `version`, quando presentes, descrevem o membro; não alteram a
  identidade do manifesto além dos próprios bytes declarados.
- Membros com papel `attestation` devem declarar `format` e `version`.
- Membros com papel `artifact`, `contract`, `target`, `checker`,
  `configuration` ou `tool-identity` devem declarar `format`.
- `required:false` não permite que a política externa ignore um membro que ela
  exige.

### 3.3 `relations`

Cada relação é um objeto com exatamente:

- `from`: `id` de membro;
- `to`: `id` de membro;
- `kind`: um dos tipos da seção 5.

Não pode haver relação duplicada, autorrelação ou referência a `id` ausente.

### 3.4 `analysis`

Objeto opcional com exatamente:

- `contract`: `id` de membro com papel `contract`;
- `target`: `id` com papel `target`;
- `checker`: `id` com papel `checker`;
- `receipt`: `id` com papel `receipt`, opcional.

Todos os membros referenciados por `analysis` são tratados como exigidos quando
a análise é solicitada, mesmo que `required:false`.

## 4. Papéis de membro

| Papel | Significado |
|---|---|
| `artifact` | Objeto ou artefato cuja admissão será decidida |
| `attestation` | Prova de procedência/integridade |
| `source` | Fonte raiz |
| `include` | Arquivo consumido por `%include` |
| `incbin` | Arquivo consumido por `incbin` |
| `configuration` | Declaração canônica da configuração efetiva |
| `tool-identity` | Identidade e/ou bytes da ferramenta |
| `contract` | Contrato de análise |
| `target` | Declaração de target |
| `checker` | Checker de análise |
| `receipt` | Resultado de análise previamente produzido |
| `executable` | Imagem ligada, para waves futuras |
| `capsule` | Cápsula, para waves futuras |

IDs reservados:

- `object`: artefato principal; no máximo um;
- `proof`: attestation principal; no máximo uma;
- `source`: fonte raiz; no máximo uma;
- `configuration`: configuração principal; no máximo uma.

`object`, `proof` e `source` são obrigatórios no perfil base v1. `source`
deve ter papel `source`; `proof` deve ter papel `attestation`; `object` deve ter
papel `artifact`.

## 5. Relações

| `kind` | Origem permitida | Destino permitido | Significado |
|---|---|---|---|
| `attests` | `attestation` | `artifact` | A prova atesta o artefato |
| `consumes` | `artifact` | `source`/`include`/`incbin` | O artefato consumiu a entrada |
| `configured-by` | `artifact` | `configuration` | A configuração governa a interpretação |
| `produced-by` | `artifact` | `tool-identity` | A ferramenta declarada produziu o artefato |
| `checked-by` | `artifact` | `receipt` | O recibo declara análise do artefato |
| `derived-from` | `executable`/`capsule` | `artifact`/`executable` | Derivação de estágio |
| `links` | `executable` | `artifact` | O executável incorpora o artefato |
| `contains` | `capsule` | `executable`/`artifact` | A cápsula contém o membro |

O grafo formado por `consumes`, `derived-from`, `links` e `contains` deve ser
acíclico. Relações de outros tipos podem coexistir, mas não criam autoridade.

## 6. Assinaturas

Uma assinatura é um arquivo separado em `signatures/` e não altera o
`package_digest`.

Envelope `basm-signature-v1`, canônico como o manifesto:

| Campo | Regra |
|---|---|
| `schema` | `basm-signature-v1` |
| `version` | `1` |
| `algorithm` | `ed25519-over-sha256` |
| `role` | Papel assinado, por exemplo `producer` ou `approver` |
| `key_id` | SHA-256 da chave pública, 64 hexdigits |
| `public_key` | 32 bytes em 64 hexdigits |
| `signature` | 64 bytes em 128 hexdigits |

Digest assinado:

```text
signed_digest = SHA256(
  "basm-portable-signature-v1\0" ||
  bytes_do_package_digest ||
  bytes_UTF8(role) ||
  0x00
)
```

A assinatura Ed25519 é calculada sobre `signed_digest`.

Regras:

- `key_id` deve ser SHA-256 da `public_key` fornecida.
- A chave pública do envelope não é âncora de confiança; o consumidor deve
  fornecê-la/autorizá-la externamente.
- Uma assinatura com papel não exigido pela política não satisfaz a exigência.
- Envelope com campo desconhecido, algoritmo desconhecido ou assinatura
  inválida é recusado.
- Assinaturas duplicadas para o mesmo `(role,key_id)` são recusadas.
- O consumidor pode exigir papéis distintos para produtor, aprovador e
  registrador.

## 7. Campos desconhecidos, duplicados e críticos

- Chaves JSON duplicadas são recusadas em qualquer profundidade.
- Campos desconhecidos em qualquer objeto definido por este contrato são
  recusados; v1 não possui extensão silenciosa.
- Papéis ou relações desconhecidos são recusados.
- Strings com NUL, caminhos alternativos, separadores de outra plataforma ou
  codificações não canônicas são recusadas.
- Ausência de campo obrigatório é recusa, não default implícito.
- Um consumidor que não entende uma exigência deve recusá-la, não ignorá-la.

## 8. Limites

| Recurso | Limite v1 |
|---|---:|
| Manifesto | 1 MiB |
| Profundidade JSON | 16 |
| Membros | 4096 |
| Relações | 16384 |
| Tamanho de um membro | 1 GiB |
| Soma declarada dos membros | 4 GiB |
| Assinaturas | 64 |
| Comprimento de strings de formato/caminho lógico | 255 bytes |
| Tempo de verificação | Definido pela política do consumidor, não pelo pacote |

O verificador deve aplicar limites antes de alocar ou executar análise. Excesso
é recusa controlada.

## 9. Versionamento e downgrade

- `schema` e `version` são verificados antes de qualquer outro campo.
- Um consumidor v1 recusa versão/schema desconhecido; não reinterpreta o pacote
  como v2/v3/v4 legado.
- A política externa pode exigir `version >= N`; o verificador não escolhe um
  piso menor por conta própria.
- `attestation.version` deve coincidir com o cabeçalho real da prova e com
  `format`.
- Uma prova legada transportada como membro não satisfaz uma exigência de
  evidência portátil v1 sem os demais membros e relações.
- Não há conversão automática de prova antiga, nem promoção de prova v2 a v4.
- Um pacote v1 com attestation v2 só é aceito se a política permitir v2
  explicitamente; o resultado deve registrar a versão efetiva.

## 10. Resultado de verificação

O resultado estruturado, definido aqui para W06 implementar, separa:

```text
integrity: valid | invalid
signatures: [{role,key_id,cryptographically_valid,authorized}]
analysis: [{property,status,checker,contract,target}]
policy: {name,version,digest}
decision: admit | reject
reasons: [ ... ]
```

`decision` só pode ser `admit` quando integridade, assinaturas exigidas,
análises exigidas e relações obrigatórias passam. `cryptographically_valid`
não implica `authorized`; `authorized` não implica propriedades verificadas.

## 11. Critérios de aceite da W03

1. Canonicalização e identidade composta estão especificadas byte a byte.
2. Domínios de pacote e assinatura estão separados.
3. Campos, papéis, relações, limites e regras de ausência estão definidos.
4. Campos desconhecidos/duplicados e versões futuras falham fechado.
5. Downgrade de attestation e de pacote é explicitamente controlado.
6. O formato preserva v2/v3/v4 legados sem reescrevê-los.
7. A montagem comum não depende do formato.
