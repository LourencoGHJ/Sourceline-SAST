# IceBreaker Rebuilt

SAST para Python, original e executável, com análise AST e *taint tracking*
básico mas real. Não tem dependências externas: usa apenas a biblioteca
padrão do Python 3.10+.

> **Atribuição do conceito:** projeto inspirado no conceito do
> [Cosm/IceBreaker](https://github.com/Cosm-gedenke/IceBreaker). Esta é uma
> implementação nova, escrita de raiz; não reutiliza código desse projeto.

## O que deteta

O analisador segue dados controlados pelo utilizador desde a fonte até ao
*sink*, através de atribuições, concatenação, f-strings e chamadas de função.

### Fontes reconhecidas

- `input()`
- `request.args`, `request.form`, `request.json`, `request.headers`,
  `request.cookies` (e também `values`, `files`, `data`, `get_json()`)
- `os.environ`
- `sys.argv`

### Sinks e regras

| Regra | Problema | Severidade | CWE |
|---|---|---|---|
| `IB-SQL-001` | SQL injection em `execute`/`executemany`/`raw` | high | CWE-89 |
| `IB-XSS-001` | XSS via `mark_safe`/`Markup`/`Response` | high | CWE-79 |
| `IB-CMD-001` | Command injection em `os.system`/`subprocess(..., shell=True)` | critical | CWE-78 |
| `IB-CODE-001` | `eval`/`exec` com dados do utilizador | critical | CWE-95 |
| `IB-DESER-001` | `pickle.loads`/`load` com dados do utilizador | critical | CWE-502 |
| `IB-DESER-002` | `yaml.load` sem `SafeLoader` / `yaml.unsafe_load` | critical | CWE-502 |
| `IB-PATH-001` | Path traversal em `open` | high | CWE-22 |

### Sanitizadores reconhecidos

A sanitização é contextual: escapar HTML não torna um valor seguro para SQL.

- XSS: `html.escape`, `markupsafe.escape`, `bleach.clean`
- Command injection: `shlex.quote`
- Path traversal: `os.path.basename`, `Path(...).name`
- Conversão numérica: `int`, `float`, `Decimal`
- SQL: queries parametrizadas, por exemplo
  `cursor.execute("... WHERE id = ?", (user_id,))`
- YAML: `yaml.safe_load` ou `Loader=SafeLoader`
- Subprocess sem shell: `subprocess.run(["echo", value])`

## Instalação

Não é preciso instalar dependências. Basta Python 3.10 ou superior.

```bash
cd icebreaker-rebuilt
python3 -m icebreaker_rebuilt --help
```

Opcionalmente, pode instalar em modo editável:

```bash
python3 -m pip install -e .
icebreaker-rebuilt --help
```

## Uso

Analisar um ficheiro:

```bash
python3 -m icebreaker_rebuilt examples/vulnerable.py
```

Analisar um diretório inteiro, recursivamente:

```bash
python3 -m icebreaker_rebuilt caminho/do/projeto
```

Saída JSON para integração com outras ferramentas:

```bash
python3 -m icebreaker_rebuilt caminho/do/projeto --format json
```

Controlar severidade e comportamento em CI:

```bash
python3 -m icebreaker_rebuilt . --min-severity high --fail-on high
```

### Exit codes

| Código | Significado |
|---|---|
| `0` | Sem findings na severidade de falha configurada |
| `1` | Findings encontrados na severidade de falha ou acima |
| `2` | Erro de leitura, caminho inexistente ou erro de sintaxe |

Por predefinição, `--fail-on high`: findings `high` ou `critical` fazem a
CLI terminar com código `1`, o que permite usá-la como gate em CI.

## Exemplos

- [`examples/vulnerable.py`](examples/vulnerable.py): exemplo deliberadamente
  vulnerável, com vários fluxos fonte -> sink.
- [`examples/safe.py`](examples/safe.py): versão segura correspondente, com
  parametrização SQL, escape HTML, `basename`, subprocess sem shell e
  `yaml.safe_load`.

```bash
python3 -m icebreaker_rebuilt examples/vulnerable.py
python3 -m icebreaker_rebuilt examples/safe.py
```

## Testes

```bash
python3 -m unittest discover -s tests -v
```

## Arquitetura

```text
icebreaker_rebuilt/
├── __init__.py      # API pública e versão
├── __main__.py      # python -m icebreaker_rebuilt
├── analyzer.py      # AST, taint tracking, regras e findings
└── cli.py           # argumentos, saída texto/JSON e exit codes
examples/            # código vulnerável e seguro para demonstração
tests/               # testes automatizados com unittest
```

O fluxo de análise é:

1. Parse do ficheiro com `ast.parse`.
2. Recolha de imports/aliases e funções locais.
3. Avaliação de expressões com um modelo de taint que guarda fontes, fluxo
   de propagação e categorias sanitizadas.
4. Processamento de atribuições e estruturas de controlo (`if`, ciclos,
   `with`, `try`, `match`), com fusão de ambientes nos ramos.
5. Verificação de sinks em cada chamada, com deduplicação de findings.
6. Análise simples de chamadas a funções locais: se um argumento contaminado
   entra numa função do mesmo ficheiro, o corpo é analisado com esse
   parâmetro contaminado.

Cada finding inclui regra, título, severidade, CWE, ficheiro, linha, coluna,
sink, fontes, fluxo fonte -> sink, explicação e recomendação de correção.

## Limitações honestas

Isto é um SAST educacional/de portfólio, não um substituto de ferramentas
maduras como CodeQL, Semgrep ou Bandit. Limitações conhecidas:

- Análise principalmente intraprocedural e dentro de um único ficheiro;
  não segue fluxos entre módulos.
- Não modela atributos de objetos, dicionários mutáveis, bases de dados,
  filas, ficheiros intermédios nem estado global entre pedidos.
- A propagação por chamadas desconhecidas é conservadora: assume que
  argumentos contaminados contaminam o retorno. Isto pode gerar falsos
  positivos.
- Sanitizadores personalizados não são reconhecidos automaticamente.
- Não faz análise de tipos, aliasing preciso, nem execução simbólica.
- Frameworks com convenções próprias podem exigir regras adicionais.
- Um resultado sem findings não prova que o código é seguro.

## Roadmap

- Regras configuráveis em YAML/JSON e sanitizadores personalizados.
- Supressões por comentário com justificação obrigatória.
- Saída SARIF para GitHub Code Scanning.
- Análise entre módulos e resumos de funções importadas.
- Mais sinks: SSRF, redirects abertos, templates inseguros, LDAP injection,
  NoSQL injection e segredos hardcoded.
- Benchmark com casos vulneráveis/seguros e medição de falsos positivos.
- Modo incremental para CI e cache por hash de ficheiro.

## Licença

MIT. Ver [`LICENSE`](LICENSE).
