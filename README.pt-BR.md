# vulntriage

> 🇺🇸 [English version](README.md)

**Triagem de vulnerabilidades com IA para CI/CD.** O vulntriage lê o relatório SARIF (ou JSON do Semgrep) que o seu
scanner já gera, busca no repositório o trecho de código relevante e pergunta a um LLM, usando **saída estruturada com
Pydantic**, se cada achado é de fato explorável no contexto real. O resultado vai direto para o Pull Request:
prioridade, explicação técnica curta e, quando faz sentido, **sugestão de patch aplicável com um clique**.

## O problema

Scanners como Semgrep, CodeQL e Trivy são calibrados para não deixar nada passar. Na prática isso vira dezenas de
alertas por PR, a maioria inalcançável, já sanitizada, em código de teste ou só um padrão que parece perigoso
(`subprocess.run(["uptime"])`). O time para de ler os alertas. O vulntriage faz a primeira passada que um engenheiro
de segurança faria e deixa só o que importa.

## Funcionalidades

- **Qualquer SARIF 2.1.0** (Semgrep, CodeQL, Trivy, Bandit, Checkov...) e JSON nativo do Semgrep.
- **Contexto de código real**: função envolvente (com decorators), imports, detecção de código de teste. Caminhos do
  relatório ficam confinados ao repositório (um SARIF malicioso com `../../etc/passwd` é recusado).
- **Veredito estruturado** validado por Pydantic: `exploitable`, `priority` (critical/high/medium/low/false_positive),
  `confidence`, `summary`, `reasoning` e `fix` opcional. `vulntriage schema` mostra o JSON Schema.
- **Patches que aplicam**: intervalo de linhas + substituição, descartado se sair do trecho que o modelo viu, se não
  mudar nada ou se o achado for falso positivo.
- **Integração com PR**: comentários inline com blocos ```` ```suggestion ```` nas linhas alteradas e um comentário de
  resumo atualizado a cada push (sem spam).
- **SARIF anotado**: mantém todos os resultados, adiciona o veredito em `properties.vulntriage` e marca falsos
  positivos com `suppressions`, então eles somem do code scanning do GitHub sem perder a evidência.
- **Provedores**: Anthropic (`claude-opus-5-5` por padrão), qualquer API compatível com OpenAI, **Ollama** para modelos
  locais, e um provedor heurístico offline (sem API, sem custo).
- **Controle de custo**: `--max-findings`, `--min-severity`, deduplicação e cache de vereditos por regra + código.
- **Resistente a prompt injection**: código e mensagens do scanner vão entre delimitadores aleatórios
  `UNTRUSTED_<hex>`. O app de demo tem um comentário tentando convencer a IA a marcar uma injeção de comando como
  segura.

## Começo rápido

```bash
pip install "vulntriage[anthropic] @ git+https://github.com/UrielRicardo/vulntriage"

# offline, sem chave de API: teste no app de demo (a partir de um clone deste repositório)
vulntriage triage examples/semgrep.sarif --repo examples/demo-app -p heuristic --markdown report.md

# com Claude
export ANTHROPIC_API_KEY=...
vulntriage triage semgrep.sarif --json out.json --sarif triaged.sarif --fail-on critical

# com modelo local via Ollama
ollama pull qwen2.5-coder:7b
vulntriage triage semgrep.sarif -p ollama -m qwen2.5-coder:7b
```

No app de demo (8 achados do Semgrep), o provedor heurístico mantém 4 críticos reais (SQLi, command injection, SSTI,
path traversal), 1 médio (`SECRET_KEY` fixo) e filtra 3 falsos positivos (query parametrizada, `subprocess` com lista
constante e senha falsa em teste). Com um LLM, cada achado ganha análise e patch.

## GitHub Actions

```yaml
permissions:
  contents: read
  pull-requests: write
  security-events: write

steps:
  - uses: actions/checkout@v5
  - run: pip install semgrep && semgrep scan --config auto --sarif --output semgrep.sarif || true
  - uses: UrielRicardo/vulntriage@v1
    env:
      ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
    with:
      report: semgrep.sarif
      fail-on: critical
  - uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: vulntriage.sarif
```

Exemplo completo em [`examples/workflow.yml`](examples/workflow.yml). As entradas da Action e as opções da CLI estão
documentadas no [README em inglês](README.md#github-actions).

## Como funciona

1. **Parse** do relatório, deduplicação, ordenação por severidade e orçamento.
2. **Contexto**: sobe da linha apontada até a função/classe envolvente (máx. 80 linhas), numera as linhas, marca as
   apontadas com `>>`, coleta imports e detecta caminhos de teste.
3. **Modelo**: prompt de sistema com as regras de prioridade e de patch; entrada não confiável entre delimitadores
   aleatórios; resposta validada contra o modelo Pydantic `Verdict` (Anthropic `messages.parse`, OpenAI/Ollama
   `response_format` JSON schema strict com uma rodada de reparo).
4. **Saídas**: JSON, Markdown (resumo do job), SARIF anotado e review no PR.

## Limitações

- Veredito de LLM é opinião, não prova. `false_positive` com `confidence: low` significa "olhe de novo".
- O contexto é uma função; fluxo de dados entre arquivos pode escapar (o modelo é instruído a responder `uncertain`).
- Sugestões inline só aparecem em linhas do diff do PR (regra da API do GitHub); o resto vai no comentário de resumo.

> ⚠️ `examples/demo-app` é vulnerável de propósito. Não faça deploy.

## Licença

MIT
