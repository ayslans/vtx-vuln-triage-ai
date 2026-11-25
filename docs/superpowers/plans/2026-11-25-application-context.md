# Contexto Aprofundado da Aplicação — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Criar `docs/context/application-context.md`, o contexto profundo com o inventário de lacunas, e um `CLAUDE.md` enxuto na raiz, ambos refletindo o comportamento real do código.

**Architecture:** Somente documentação. O documento profundo é escrito primeiro, porque o `CLAUDE.md` resume e aponta para ele. Cada afirmação sobre comportamento é conferida no código-fonte ou nos testes; o estado da suíte vem de uma execução real do `pytest`.

**Tech Stack:** Markdown (GitHub-flavored, Mermaid permitido), Python 3.11+, pytest e pytest-cov para a verificação.

**Spec:** `docs/superpowers/specs/2026-11-25-application-context-design.md`

## Global Constraints

- Idioma: pt-BR, mesmo tom do README.
- `CLAUDE.md`: ~80–120 linhas.
- Não alterar código de produto, README, `architecture.md` nem `compliance_mapping.md`. Remeter a eles, sem duplicar.
- Não corrigir lacunas: apenas registrá-las no inventário.
- Toda afirmação de comportamento cita o arquivo e, quando útil, a linha (`src/vtx_vuln_triage/...:N`).

## Review Focus

1. **Afirmação que o código não sustenta**: espera-se que cada caso de borda descrito seja rastreável a uma linha de código ou de teste. Verificado no Task 1, Step 6.
2. **`CLAUDE.md` acima do tamanho**: espera-se ≤ 120 linhas. Verificado no Task 2, Step 3.
3. **Links relativos quebrados** entre `CLAUDE.md`, `docs/context/` e os docs existentes: espera-se que todos resolvam. Verificado no Task 2, Step 4.
4. **Item do inventário sem módulo afetado ou sem impacto/esforço**: espera-se que toda linha da tabela tenha as 5 colunas preenchidas. Verificado no Task 1, Step 6.
5. **Comandos que só funcionam em um shell**: espera-se que os comandos do `CLAUDE.md` indiquem a variante para Linux/WSL e para Windows PowerShell quando diferirem (ativação da venv, `export`). Verificado no Task 2, Step 3.

---

### Task 1: Documento profundo `docs/context/application-context.md`

**Files:**
- Create: `docs/context/application-context.md`

**Interfaces:**
- Consumes: spec, seção "Design → docs/context/application-context.md" (8 seções).
- Produces: arquivo em `docs/context/application-context.md` com âncoras `#8-inventário-de-lacunas-e-oportunidades` e `#4-comportamento-por-módulo`, usadas pelo Task 2.

- [ ] **Step 1: Registrar o estado real da suíte**

Run: `pip install -e ".[dev]"` e depois `pytest -v --cov=vtx_vuln_triage --cov-report=term-missing`
Expected: anote o total de testes que passam e que falham, a cobertura por módulo e as linhas sem cobertura. Se o ambiente não permitir instalar ou rodar, registre o erro exato na seção 6.

- [ ] **Step 2: Ler cada teste em `tests/`** (`test_models.py`, `test_trivy_parser.py`, `test_enrichers.py`, `test_pci_engine.py`, `test_pipeline_e2e.py`) e listar o que cada arquivo cobre.

- [ ] **Step 3: Escrever as seções 1–5**

1. Propósito e domínio: PCI-DSS, CDE/CONNECTED/STANDARD, KEV, EPSS.
2. Fluxo de dados: diagrama Mermaid mais o formato dos dados em cada estágio (`dict` do Trivy → `RawVulnerability` → mapas KEV e EPSS → `EnrichedVulnerability` → `TriageDecision` → `ExecutiveSummary` → Markdown).
3. Contratos: campos e validações de `models.py`, formato `{cve: {date_added, due_date}}` e `{cve: {epss, percentile}}`, chaves obrigatórias do YAML (`sla_days`, `thresholds`; `compliance_references` é opcional), `ExecutiveSummary`.
4. Comportamento por módulo, cobrindo no mínimo: descarte de não-CVE, CVSS NVD → outras fontes → V3 → V2, chave de deduplicação, CVSS/EPSS ausente tratado como 0, ordem de desempate em `evaluate_batch`, degradação HTTP para `{}`, KEV em cache como bloco único, EPSS em cache por CVE, TTL de 86400 s, exceções capturadas no LLM, as 10 decisões enviadas ao LLM e as 3 ações do fallback, efeito de `--offline` sobre o LLM.
5. Configuração e ambiente: `OPENAI_API_KEY`, modelo `gpt-4o-mini` e URL fixos no código, timeouts (KEV/EPSS 15 s, LLM 20 s), caminhos relativos ao CWD (`data/cache`, `config/pci_policy.yaml`).

- [ ] **Step 4: Escrever as seções 6–7**

6. Testes: resultado do Step 1, cobertura por arquivo (Step 2) e lacunas de cobertura.
7. CI/CD: os jobs `quality-gate` (matriz 3.11/3.12), `appsec-scan` e `trivy-scan`, deixando claro que os passos de container nunca rodam sem `Dockerfile` e que Bandit e pip-audit gravam JSON com `|| true`, mas o segundo comando quebra o build.

- [ ] **Step 5: Escrever a seção 8, o inventário**

Tabela com as colunas `Item | Categoria | Impacto | Esforço | Módulos`, com Categoria ∈ {débito, robustez, funcionalidade, operação, IA} e Impacto/Esforço ∈ {baixo, médio, alto}. Deve conter pelo menos: `config.py` vazio com `pydantic-settings` não usado; `Makefile` vazio; ausência de `Dockerfile`; criticidade única por execução; cache relativo ao CWD; KEV como bloco único; provedor e modelo de LLM fixos (só OpenAI); falha silenciosa (sem log) quando KEV, EPSS ou LLM degradam; e as lacunas de cobertura encontradas no Step 1. Acrescente o que mais aparecer na leitura. Depois da tabela, um parágrafo curto agrupando os itens em 2–3 temas candidatos a próxima fase, sem escolher um.

- [ ] **Step 6: Verificação**

Para cada caso de borda da seção 4, confirme a linha citada abrindo o arquivo. Confirme que toda linha da tabela da seção 8 tem as 5 colunas preenchidas.
Expected: nenhuma afirmação sem referência e nenhuma célula vazia.

- [ ] **Step 7: Commit**

```powershell
git add docs/context/application-context.md
git commit -m "docs: add deep application context and gap inventory"
```

---

### Task 2: `CLAUDE.md` enxuto na raiz

**Files:**
- Create: `CLAUDE.md`

**Interfaces:**
- Consumes: `docs/context/application-context.md` e suas âncoras (Task 1).
- Produces: `CLAUDE.md`, lido automaticamente pelos agentes.

- [ ] **Step 1: Escrever as 7 seções da spec**: o que é; invariantes; comandos; mapa de módulos e fluxo; armadilhas; convenções; ponteiro.

Invariantes, com redação obrigatória no sentido: (a) prioridade e SLA são decididos só por `policy/pci_engine.py` mais `config/pci_policy.yaml`, nunca pelo LLM; (b) `--offline` roda sem nenhuma chamada de rede; (c) falha de KEV, EPSS ou LLM degrada sem interromper o pipeline; (d) a saída do LLM é JSON validado e tem fallback determinístico; (e) novo comportamento HTTP vem com teste usando mock (sem rede real nos testes).

- [ ] **Step 2: Remeter, sem copiar**: SLAs e thresholds ficam como link para `config/pci_policy.yaml`; ADRs como link para `docs/architecture.md`; detalhes como link para as âncoras do Task 1.

- [ ] **Step 3: Verificar o tamanho e os comandos**

Run: `(Get-Content CLAUDE.md | Measure-Object -Line).Lines`
Expected: ≤ 120. Os comandos de ativação da venv e de definição da chave aparecem nas variantes bash e PowerShell.

- [ ] **Step 4: Verificar os links**

Confira que cada caminho relativo citado em `CLAUDE.md` e em `docs/context/application-context.md` existe (`Test-Path`) e que as âncoras do Task 1 batem com os títulos.
Expected: todos existem.

- [ ] **Step 5: Commit**

```powershell
git add CLAUDE.md
git commit -m "docs: add CLAUDE.md with invariants, commands and pointers"
```
