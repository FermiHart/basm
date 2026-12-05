# W22 — Fechamento das entradas da ligação

**Implementação:** `tools/link_closure.py`  
**Testes:** `tests/campaign/test_link_closure.py`  
**Lane:** `host-ld` (GNU ld), sem fallback para BearLinker.

## Uso

```sh
python3.11 tools/link_closure.py link \
  --linker /usr/bin/ld --base-dir /tmp/trabalho \
  --output programa --closure closure.json --map programa.map \
  -- -T layout.ld main.o libhelpers.a

python3.11 tools/link_closure.py verify \
  --closure /tmp/trabalho/closure.json --base-dir /tmp/trabalho
```

O wrapper controla `-o`, `-Map` e `-t`; esses três não podem ser redefinidos
nos argumentos do linker. O linker é executado com `cwd=base-dir`.

## Conteúdo capturado

- identidade SHA-256/tamanho do linker;
- argumentos e ordem da linha de link;
- arquivos abertos pelo linker (`ld -t`), na ordem observada;
- scripts `-T`/`--script`/`--default-script` explícitos;
- arquivos de objetos, bibliotecas e demais entradas;
- membros de arquivo (`archive.a(member.o)`) efetivamente selecionados no
  mapa;
- mapa e executável final, com hashes e tamanhos;
- `lane: host-ld` e `status: linked`.

O fechamento é JSON canônico `basm-link-closure-v1`. O verificador confere os
hashes atuais dos arquivos capturados e recusa ausência ou alteração. Ele não
reexecuta o linker nem prova, sozinho, que o mapa é honesto.

## Falhas

- Símbolo não resolvido, entrada ausente ou linker ausente: recusa, sem
  promover novo executável, mapa ou fechamento.
- Saída, mapa e fechamento são distintos e não podem substituir uma entrada.
- A saída anterior é preservada em falha de ligação.
- O membro não referenciado de um arquivo não entra no fechamento.

## Limites

- A captura depende do trace e do mapa do `ld` da lane `host-ld`; não é uma
  sandbox nem uma prova de hermeticidade para outros linkers.
- Bibliotecas do sistema são identificadas por caminho/hash, mas o ambiente
  completo de busca do linker é registrado apenas pelos argumentos/trace.
- O script default interno do `ld` não é extraído; scripts explícitos são
  registrados.
- BearLinker e a lane soberana permanecem `UNAVAILABLE`, sem fallback.
- Alterar uma entrada após o link invalida a verificação do fechamento; a
  ligação entre os objetos admitidos e a imagem final é definida na W23.
