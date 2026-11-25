# CLAUDE.md — vtx-vuln-triage-ai

Guia curto para agentes de IA. O contexto profundo (contratos, comportamento por módulo, testes, CI e inventário de lacunas) está em [docs/context/application-context.md](docs/context/application-context.md); aqui ficam só o essencial e os alertas.

## O que é

CLI em Python (`>=3.11`, Typer + Pydantic + httpx) que lê um relatório JSON do **Trivy**, enriquece cada CVE com **CISA KEV** e **FIRST EPSS**, aplica uma política determinística alinhada a **PCI-DSS** (prioridade `P0` a `P3`, cada uma com SLA em dias) e gera um boletim Markdown. Um resumo executivo por LLM (OpenAI) é opcional e tem fallback determinístico. Visão geral: [README](README.md).

## Invariantes (não quebre)

1. **Prioridade e SLA são decididos só por [policy/pci_engine.py](src/vtx_vuln_triage/policy/pci_engine.py) mais [config/pci_policy.yaml](config/pci_policy.yaml)**, nunca pelo LLM. SLAs e thresholds têm o YAML como fonte; não os copie para código (há cópias em docs e testes, veja Armadilhas).
2. **`--offline` roda sem nenhuma chamada de rede** (KEV, EPSS e LLM).
3. **Falha de KEV, EPSS ou LLM degrada sem interromper o pipeline.**
4. **A saída do LLM é JSON validado e tem fallback determinístico.**
5. **Novo comportamento HTTP vem com teste usando mock** (`httpx.MockTransport`); os testes nunca usam rede real.

## Comandos

Instalação (Python 3.11+):

```bash
# Linux/WSL/macOS
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

```powershell
# Windows PowerShell
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

Chave do LLM (opcional; **nada carrega `.env`**, tem de estar exportada no shell):

```bash
export OPENAI_API_KEY="sk-..."          # Linux/WSL/macOS
```

```powershell
$env:OPENAI_API_KEY = "sk-..."          # Windows PowerShell
```

Executar a triagem (sem `--offline`, consulta KEV/EPSS e, com chave, o LLM):

```bash
python -m vtx_vuln_triage.main --input tests/fixtures/sample_trivy.json --offline
python -m vtx_vuln_triage.main -i report.json -o data/reports/triage_report.md -c CDE -p config/pci_policy.yaml
```

Testes:

```bash
pytest -v --cov=vtx_vuln_triage --cov-report=term-missing
```

```powershell
# Windows: o tmp padrão do pytest pode dar PermissionError no teardown; use --basetemp e apague a pasta depois
.\.venv\Scripts\python.exe -m pytest -v --basetemp=.pytest_tmp --cov=vtx_vuln_triage --cov-report=term-missing
```

## Mapa de módulos e fluxo

`main.py` (CLI + `run_pipeline`) orquestra: **parser → enriquecedores → política → relatório**.

| Módulo | Papel |
| :--- | :--- |
| [parsers/trivy_parser.py](src/vtx_vuln_triage/parsers/trivy_parser.py) | Lê o JSON do Trivy, deduplica por CVE, escolhe o CVSS (NVD primeiro) |
| [enrichers/cisa_kev.py](src/vtx_vuln_triage/enrichers/cisa_kev.py), [enrichers/epss_client.py](src/vtx_vuln_triage/enrichers/epss_client.py) | KEV (catálogo único) e EPSS (em lotes) |
| [utils/cache.py](src/vtx_vuln_triage/utils/cache.py) | Cache em arquivo JSON, TTL de 24 h |
| [policy/pci_engine.py](src/vtx_vuln_triage/policy/pci_engine.py) | Regras `P0`-`P3` e ordenação do lote |
| [reporting/llm_advisor.py](src/vtx_vuln_triage/reporting/llm_advisor.py), [reporting/markdown_renderer.py](src/vtx_vuln_triage/reporting/markdown_renderer.py) | Resumo executivo (LLM ou fallback) e boletim Markdown |
| [models.py](src/vtx_vuln_triage/models.py) | Contratos Pydantic (`AssetCriticality`, `TriageDecision` etc.) |

Detalhe por módulo: [seção 4 do contexto](docs/context/application-context.md#4-comportamento-por-módulo). Decisões de arquitetura (ADRs): [docs/architecture.md](docs/architecture.md). Mapeamento PCI-DSS: [docs/compliance_mapping.md](docs/compliance_mapping.md).

## Armadilhas

- [config.py](src/vtx_vuln_triage/config.py) e [Makefile](Makefile) estão **vazios (0 bytes)**; `pydantic-settings` está no `pyproject.toml`, mas nada o importa.
- **Nada lê `.env`**: só `os.getenv("OPENAI_API_KEY")`. O `cp .env.example .env` do README não basta.
- Cache (`data/cache`) e política (`config/pci_policy.yaml`) são caminhos **relativos ao CWD**; rode da raiz do repositório.
- **Uma criticidade por execução** (`--criticality`), aplicada a todos os achados.
- O padrão da **CLI é `CDE`**, mas o padrão do **engine é `STANDARD`**: não confunda ao chamar `evaluate` direto.
- Sem `Dockerfile`, os passos de container do job `trivy-scan` da CI **nunca executam**.
- **KEV fora do ar sem cache rebaixa `P0` no máximo para `P1` em silêncio** (pode cair até `P2`/`P3`; sem log nem aviso no boletim); o mesmo vale para EPSS e LLM.
- **O invariante 3 ainda tem furos conhecidos**: `IndexError`/`TypeError` no LLM, JSON de KEV/EPSS que não é objeto, envelope de cache que não é `dict` e `OSError` em `FileCache.set` não são capturados. Veja a [seção 8](docs/context/application-context.md#8-inventário-de-lacunas-e-oportunidades).
- **KEV é cacheado como bloco único de 24 h** (chave `cisa_kev_catalog`): entrada nova no KEV só aparece após o TTL.
- **SLAs e thresholds estão copiados** em [README.md](README.md) (linhas 150-153), [docs/compliance_mapping.md](docs/compliance_mapping.md) (19-22), [docs/architecture.md](docs/architecture.md) (36) e assertados em [tests/test_pci_engine.py](tests/test_pci_engine.py) (`sla_days` 2/7/30/90; entradas 9.8, 0.75, 7.8). Ao mudar o YAML, atualize todos.
- O modelo do LLM (`gpt-4o-mini`) e o endpoint OpenAI são fixos no código.

Inventário completo (impacto, esforço, módulos): [seção 8 do contexto](docs/context/application-context.md#8-inventário-de-lacunas-e-oportunidades). Este inventário só registra; não corrija lacunas sem pedido explícito.

## Convenções

- Documentação e mensagens ao usuário em **pt-BR**, no tom do README.
- Modelos Pydantic v2 em [models.py](src/vtx_vuln_triage/models.py); `cve_id` passa por `strip().upper()` e deve começar com `CVE-` (não valida o formato; `CVE-foo` é aceito); GHSA é descartado.
- Cache só via `FileCache`; `CisaKevClient` e `EpssClient` aceitam `http_client` injetável para mock; o `LlmAdvisor` ainda não (cria `httpx.Client` inline), e adicionar isso é pré-requisito para testar o caminho do LLM.
- **Onde adicionar regras de política:** lógica em `PciPolicyEngine.evaluate` ([pci_engine.py](src/vtx_vuln_triage/policy/pci_engine.py)), valores em [config/pci_policy.yaml](config/pci_policy.yaml) e teste em [tests/test_pci_engine.py](tests/test_pci_engine.py).
- Testes em [tests/](tests/) com `pytest`; fixture em [tests/fixtures/sample_trivy.json](tests/fixtures/sample_trivy.json).
- CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)): `quality-gate` (3.11/3.12), `appsec-scan` (Bandit e pip-audit quebram o build) e `trivy-scan`. Detalhes: [seção 7 do contexto](docs/context/application-context.md#7-cicd).
- Relatórios reais de exemplo: [docs/evidence/](docs/evidence/legacy_nginx_1.23/triage_report.md).
