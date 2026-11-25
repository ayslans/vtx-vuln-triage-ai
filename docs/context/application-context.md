# Contexto Aprofundado da Aplicação — vtx-vuln-triage-ai

Documento de referência para quem (pessoa ou agente de IA) vai alterar o código. Ele descreve o comportamento **verificado** do código e da suíte de testes em 2026-11-25, não apenas o que o [README](../../README.md) e a [arquitetura](../architecture.md) afirmam. Onde há divergência ou lacuna, ela aparece na [seção 8](#8-inventário-de-lacunas-e-oportunidades).

Convenção de referências: `arquivo:linha` (links relativos a `docs/context/`). Os números de linha refletem o commit `9bb2d8b` (conteúdo do código inalterado desde então); se o código mudar, revalide-os.

## Sumário

1. [Propósito e domínio](#1-propósito-e-domínio)
2. [Fluxo de dados](#2-fluxo-de-dados)
3. [Contratos](#3-contratos)
4. [Comportamento por módulo](#4-comportamento-por-módulo)
5. [Configuração e ambiente](#5-configuração-e-ambiente)
6. [Testes](#6-testes)
7. [CI/CD](#7-cicd)
8. [Inventário de lacunas e oportunidades](#8-inventário-de-lacunas-e-oportunidades)

---

## 1. Propósito e domínio

A CLI recebe um relatório JSON do **Trivy**, cruza cada CVE com duas fontes públicas de inteligência de ameaças e classifica o achado de `P0` (mais urgente) a `P3` com um **SLA em dias**, aplicando uma política determinística alinhada a **PCI-DSS**. Ao final, gera um boletim Markdown com um resumo executivo (gerado por LLM opcional, com fallback determinístico). Visão geral e receitas de uso: [README](../../README.md).

Vocabulário do domínio:

| Termo | Significado no projeto |
| :--- | :--- |
| **PCI-DSS** | Padrão de segurança de dados de cartão. Aqui, só os requisitos 6.3.1/6.3.3 (identificar e remediar vulnerabilidades) orientam a política. Mapeamento completo: [compliance_mapping.md](../compliance_mapping.md). |
| **CDE** | *Cardholder Data Environment*: escopo crítico PCI-DSS (`AssetCriticality.CDE`, [models.py:26](../../src/vtx_vuln_triage/models.py)). |
| **CONNECTED** | Sistemas conectados ao CDE; também entram no escopo PCI ([models.py:27](../../src/vtx_vuln_triage/models.py), [pci_engine.py:43](../../src/vtx_vuln_triage/policy/pci_engine.py)). |
| **STANDARD** | Demais ambientes; fora do escopo PCI ([models.py:28](../../src/vtx_vuln_triage/models.py)). |
| **CISA KEV** | Catálogo da CISA de vulnerabilidades com exploração ativa confirmada. Estar no KEV é o sinal mais forte da política. |
| **EPSS** | Score FIRST (0 a 1) com a probabilidade de exploração nos próximos 30 dias, mais o *percentile*. |
| **P0–P3** | Prioridade de remediação; SLA vem de [`config/pci_policy.yaml`](../../config/pci_policy.yaml). |

A tabela de SLAs e os limiares **não** são repetidos aqui; o YAML é a fonte usada pelo código. Existem, porém, cópias manuais em [README.md:150-153](../../README.md), [compliance_mapping.md:19-22](../compliance_mapping.md), [architecture.md:36](../architecture.md) e asserções em [test_pci_engine.py](../../tests/test_pci_engine.py) (`sla_days` 2/7/30/90 nas linhas 28, 39, 60, 62; entradas 9.8, 0.75, 7.8): ao mudar o YAML, atualize todas. As decisões arquiteturais (ADRs) estão em [architecture.md](../architecture.md).

---

## 2. Fluxo de dados

Orquestração em `run_pipeline` ([main.py:20-68](../../src/vtx_vuln_triage/main.py)).

```mermaid
flowchart TD
    A["Arquivo JSON do Trivy"] -->|"json.load → dict"| B["parse_trivy_report<br/>trivy_parser.py"]
    B -->|"list[RawVulnerability]"| C{"offline?"}
    C -->|"sim"| D["kev_map = {}<br/>epss_map = {}"]
    C -->|"não"| E["CisaKevClient.lookup<br/>EpssClient.lookup"]
    E -->|"{cve: {date_added, due_date}}<br/>{cve: {epss, percentile}}"| F["Montagem de EnrichedVulnerability<br/>main.py:38-51"]
    D --> F
    F -->|"list[EnrichedVulnerability]"| G["PciPolicyEngine.evaluate_batch<br/>pci_engine.py"]
    G -->|"list[TriageDecision] ordenada"| H["LlmAdvisor.summarize"]
    H -->|"ExecutiveSummary"| I["render_markdown_report"]
    G -->|"decisions + compliance_references"| I
    I -->|"str Markdown"| J["Arquivo .md de saída"]
```

Formato dos dados em cada estágio:

| Estágio | Entrada | Saída | Onde |
| :--- | :--- | :--- | :--- |
| 1. Leitura | Caminho do JSON do Trivy | `dict` (`Results[].Vulnerabilities[]`) | [trivy_parser.py:44-51](../../src/vtx_vuln_triage/parsers/trivy_parser.py) |
| 2. Normalização | Itens do `dict` | `list[RawVulnerability]` (só CVEs válidos, sem duplicatas) | [trivy_parser.py:58-91](../../src/vtx_vuln_triage/parsers/trivy_parser.py) |
| 3. KEV | `list[str]` de CVE ids | `{cve: {"date_added": str, "due_date": str}}`, só para CVEs presentes no KEV | [cisa_kev.py:55-62](../../src/vtx_vuln_triage/enrichers/cisa_kev.py) |
| 4. EPSS | `list[str]` de CVE ids | `{cve: {"epss": float, "percentile": float}}`, só para CVEs devolvidos pela API | [epss_client.py:27-50](../../src/vtx_vuln_triage/enrichers/epss_client.py) |
| 5. Enriquecimento | `RawVulnerability` + mapas | `EnrichedVulnerability` (campos `in_cisa_kev`, `kev_*`, `epss_*`) | [main.py:38-51](../../src/vtx_vuln_triage/main.py) |
| 6. Política | `list[EnrichedVulnerability]` + `AssetCriticality` | `list[TriageDecision]` ordenada | [pci_engine.py:84-98](../../src/vtx_vuln_triage/policy/pci_engine.py) |
| 7. Síntese | `list[TriageDecision]` | `ExecutiveSummary` | [llm_advisor.py:34-47](../../src/vtx_vuln_triage/reporting/llm_advisor.py) |
| 8. Renderização | decisões + resumo + referências de compliance | `str` Markdown, gravado com `mkdir -p` do diretório pai | [main.py:59-67](../../src/vtx_vuln_triage/main.py), [markdown_renderer.py:9-78](../../src/vtx_vuln_triage/reporting/markdown_renderer.py) |

O boletim tem cinco blocos: cabeçalho, `## 1. Resumo Executivo` (com ações imediatas), `## 2. Distribuição por Prioridade`, `## 3. Achados Priorizados` e, **somente se** o YAML trouxer `compliance_references`, `## 4. Mapeamento de Governança e Compliance` ([markdown_renderer.py:66-75](../../src/vtx_vuln_triage/reporting/markdown_renderer.py)). Exemplos reais de saída: [`docs/evidence/`](../evidence/legacy_nginx_1.23/triage_report.md).

---

## 3. Contratos

### 3.1 Modelos Pydantic ([models.py](../../src/vtx_vuln_triage/models.py))

| Modelo | Campo | Tipo / validação |
| :--- | :--- | :--- |
| `Severity` | enum | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN` (linhas 10-15) |
| `Priority` | enum | `P0`..`P3` (18-22) |
| `AssetCriticality` | enum | `CDE`, `CONNECTED`, `STANDARD` (25-28) |
| `RawVulnerability` | `cve_id` | `str`; `strip().upper()` e **deve começar com `CVE-`**, senão `ValueError` (42-48) |
| | `package_name`, `installed_version`, `target` | `str` obrigatórios (33, 34, 40) |
| | `fixed_version`, `title`, `description` | `Optional[str]` (35, 38, 39) |
| | `severity` | `Severity`, padrão `UNKNOWN` (36) |
| | `cvss_score` | `Optional[float]`, `0.0 <= x <= 10.0` (37) |
| `EnrichedVulnerability` | herda `RawVulnerability` | (51) |
| | `in_cisa_kev` | `bool`, padrão `False` (52) |
| | `kev_date_added`, `kev_due_date` | `Optional[str]`, sem parse de data (53-54) |
| | `epss_score`, `epss_percentile` | `Optional[float]`, `0.0 <= x <= 1.0` (55-56) |
| `TriageDecision` | `vulnerability`, `asset_criticality`, `priority` | obrigatórios (60-62) |
| | `sla_days` | `int > 0` (63) |
| | `rationale` | `list[str]`, padrão vazio (64) |
| | `pci_dss_in_scope` | `bool`, padrão `False` (65) |
| | `triaged_at` | `datetime` UTC gerado na criação (66), logo **não determinístico** |

Detalhe: `severity` do Trivy é copiada como veio (normalizada para o enum); ela **não** é usada pela política, que decide por CVSS, EPSS e KEV ([pci_engine.py:44-73](../../src/vtx_vuln_triage/policy/pci_engine.py)).

### 3.2 Mapas de enriquecimento

- KEV: `{"CVE-2023-44487": {"date_added": "2023-10-10", "due_date": "2023-10-31"}}` ([cisa_kev.py:46-49](../../src/vtx_vuln_triage/enrichers/cisa_kev.py); exercitado em [test_enrichers.py:12-24](../../tests/test_enrichers.py)).
- EPSS: `{"CVE-2023-44487": {"epss": 0.9421, "percentile": 0.9912}}`; a API devolve strings e o cliente converte para `float` ([epss_client.py:71-74](../../src/vtx_vuln_triage/enrichers/epss_client.py); [test_enrichers.py:62, 79-80](../../tests/test_enrichers.py)).
- Em `run_pipeline`, a ausência do CVE no mapa vira `None` nos campos opcionais ([main.py:40-50](../../src/vtx_vuln_triage/main.py)).

### 3.3 YAML de política ([config/pci_policy.yaml](../../config/pci_policy.yaml))

Chaves lidas pelo motor ([pci_engine.py:34-36](../../src/vtx_vuln_triage/policy/pci_engine.py)):

| Chave | Obrigatória? | Conteúdo |
| :--- | :--- | :--- |
| `sla_days` | **Sim** (`self.policy["sla_days"]`, `KeyError` se faltar, no `__init__`) | `P0`..`P3` → dias; indexado por `priority.value` ([pci_engine.py:79](../../src/vtx_vuln_triage/policy/pci_engine.py)) |
| `thresholds` | **Sim** (`KeyError` no `__init__`) | `critical_cvss`, `high_cvss`, `high_epss`, `medium_epss`; cada chave só é lida em `evaluate`, então uma chave ausente falha **tarde**, na primeira avaliação que chega nela ([pci_engine.py:63-68](../../src/vtx_vuln_triage/policy/pci_engine.py)) |
| `compliance_references` | Não (`.get(..., {})`) | `{framework: texto}`; alimenta a seção 4 do boletim |
| `policy_name`, `version` | Não lidas pelo código | apenas metadados |

### 3.4 `ExecutiveSummary` ([llm_advisor.py:13-16](../../src/vtx_vuln_triage/reporting/llm_advisor.py))

`overview: str` (obrigatório), `immediate_actions: list[str]` (padrão `[]`), `generated_by: str` (padrão `"deterministic-fallback"`; com LLM vira `llm:<modelo>`, linha 95). O valor de `generated_by` aparece no boletim como "Motor de síntese" ([markdown_renderer.py:22](../../src/vtx_vuln_triage/reporting/markdown_renderer.py)).

---

## 4. Comportamento por módulo

Cada item abaixo cita o código que o sustenta e, quando existe, o teste que o exercita. Itens marcados **(sem teste)** não têm cobertura automatizada hoje.

### 4.1 `parsers/trivy_parser.py`

- **Descarte de não-CVE.** O `RawVulnerability(...)` é construído dentro de um `try`; qualquer `ValidationError` faz `continue` ([trivy_parser.py:68-82](../../src/vtx_vuln_triage/parsers/trivy_parser.py)). O que dispara a falha é o validador `cve_id` ([models.py:42-48](../../src/vtx_vuln_triage/models.py)). Teste: `GHSA-9999-xxxx-yyyy` some do resultado ([test_trivy_parser.py:14-18](../../tests/test_trivy_parser.py)). Efeito colateral: **qualquer** erro de validação também descarta o achado em silêncio, inclusive um CVSS fora de `0..10` ([models.py:37](../../src/vtx_vuln_triage/models.py)) **(sem teste)**.
- **Escolha do CVSS.** A ordem de fontes é `nvd` primeiro e depois as demais na ordem em que aparecem no JSON ([trivy_parser.py:19](../../src/vtx_vuln_triage/parsers/trivy_parser.py)); dentro de cada fonte, `V3Score` antes de `V2Score` ([trivy_parser.py:25-28](../../src/vtx_vuln_triage/parsers/trivy_parser.py)). A primeira pontuação numérica encontrada vence. Consequência não óbvia: um `nvd` que só tenha `V2Score` **vence** um `V3Score` de outra fonte. Testes: NVD 7.5 prevalece sobre RedHat 8.2 e, sem NVD, usa `ghsa` 10.0 ([test_trivy_parser.py:25-31](../../tests/test_trivy_parser.py)). O fallback para `V2Score` não tem teste dedicado **(sem teste)**.
- **Sem pontuação.** Se nenhuma fonte tem score numérico, `cvss_score` é `None` ([trivy_parser.py:30](../../src/vtx_vuln_triage/parsers/trivy_parser.py)). O achado **não** é descartado por isso, já que `cvss_score` é opcional ([models.py:37](../../src/vtx_vuln_triage/models.py)); o `return None` final (linha 30) não tem cobertura.
- **Chave de deduplicação.** `(cve_id, package_name, installed_version, target)` ([trivy_parser.py:56, 84](../../src/vtx_vuln_triage/parsers/trivy_parser.py)). **A primeira ocorrência vence**; as seguintes são ignoradas (85-86). O mesmo CVE em `target`s diferentes permanece como achados separados. Teste: duplicata de `CVE-2023-44487` colapsa ([test_trivy_parser.py:14-15](../../tests/test_trivy_parser.py); fixture em [sample_trivy.json](../../tests/fixtures/sample_trivy.json)).
- **Entradas ausentes.** `Results` ausente vira lista vazia ([trivy_parser.py:51](../../src/vtx_vuln_triage/parsers/trivy_parser.py)); `Results` que não é lista retorna `[]` (52-53) **(sem teste)**; `Vulnerabilities` nulo ou ausente é tratado como `[]` (60); `Target` cai para `ArtifactName` e depois para `"unknown-target"` (59).
- **Arquivo.** Caminho inexistente levanta `FileNotFoundError` ([trivy_parser.py:45-46](../../src/vtx_vuln_triage/parsers/trivy_parser.py); teste em [test_trivy_parser.py:34-36](../../tests/test_trivy_parser.py)). JSON malformado **não** é tratado: `json.load` propaga `JSONDecodeError` (48-49) **(sem teste)**.
- **Severidade.** Texto fora do enum ou vazio vira `UNKNOWN` ([trivy_parser.py:33-39](../../src/vtx_vuln_triage/parsers/trivy_parser.py)) **(ramos sem teste)**.

### 4.2 `utils/cache.py`

- **TTL padrão de 86400 s** (24 h), definido no construtor ([cache.py:12](../../src/vtx_vuln_triage/utils/cache.py)); expira quando `time.time() - saved_at > ttl` ([cache.py:32-35](../../src/vtx_vuln_triage/utils/cache.py)). A expiração **não** tem teste (linha 35 sem cobertura).
- **Diretório padrão `data/cache`**, relativo ao diretório de trabalho (CWD), criado no construtor com `mkdir(parents=True, exist_ok=True)` (12, 15).
- **Chave → arquivo:** caracteres que não são alfanuméricos, `-` ou `_` viram `_` ([cache.py:17-19](../../src/vtx_vuln_triage/utils/cache.py)); o arquivo é `<chave>.json` com envelope `{"saved_at", "payload"}` (41-46).
- **Cache corrompido ou ilegível** retorna `None` (como se fosse um *miss*) ([cache.py:26-30](../../src/vtx_vuln_triage/utils/cache.py)) **(sem teste)**. Um JSON válido que não seja objeto (por exemplo uma lista) estouraria `AttributeError` em `envelope.get` (32) **(sem teste)**.
- Escrita (`set`) não captura `OSError` e não é atômica (45-46).

### 4.3 `enrichers/cisa_kev.py`

- **KEV é cacheado como bloco único.** O catálogo inteiro (`{cve: {date_added, due_date}}`) é gravado sob a chave `cisa_kev_catalog` ([cisa_kev.py:26, 52](../../src/vtx_vuln_triage/enrichers/cisa_kev.py)); uma consulta de `lookup` filtra o dicionário em memória ([cisa_kev.py:55-62](../../src/vtx_vuln_triage/enrichers/cisa_kev.py)). Teste: a segunda chamada não vai à rede (`calls["count"] == 1`) ([test_enrichers.py:35](../../tests/test_enrichers.py)).
- **Degradação.** `httpx.HTTPError` ou `ValueError` (inclui JSON inválido) retornam `{}` sem log ([cisa_kev.py:38-40](../../src/vtx_vuln_triage/enrichers/cisa_kev.py)); HTTP 503 é coberto ([test_enrichers.py:41-52](../../tests/test_enrichers.py)). O caminho com `http_client=None` (cria `httpx.Client` próprio, linhas 34-35) **(sem teste)**; é o caminho usado em produção.
- **Falha não é cacheada**, e catálogo vazio também não (`if catalog:`, linha 51); a próxima execução tenta a rede de novo.
- Itens sem `cveID` são ignorados (45); `dateAdded`/`dueDate` são copiados como `str`, sem validação (47-48). Se o JSON recebido não for um objeto, `data.get` levantaria `AttributeError`, que não é capturado (43) **(sem teste)**.
- Efeito prático: quando o KEV está fora do ar e não há cache, **todos** os achados ficam com `in_cisa_kev=False` sem qualquer aviso, o que rebaixa os achados que dependiam do KEV (um P0 vira, no máximo, P1).

### 4.4 `enrichers/epss_client.py`

- **Cache por CVE**, chave `epss_<CVE>` ([epss_client.py:34, 48](../../src/vtx_vuln_triage/enrichers/epss_client.py)); só vale se o payload for `dict` com `"epss"` (35). Teste: segunda chamada não consulta a rede ([test_enrichers.py:77-80](../../tests/test_enrichers.py)).
- **Lotes:** `batch_size=50` por padrão, com os CVEs deduplicados e ordenados ([epss_client.py:19, 29, 43-45](../../src/vtx_vuln_triage/enrichers/epss_client.py)). Teste com `batch_size=1` gera 2 chamadas ([test_enrichers.py:77-78](../../tests/test_enrichers.py)).
- **Degradação.** Falha HTTP ou JSON inválido em um lote retorna `{}` daquele lote, sem log e sem interromper os demais ([epss_client.py:62-63](../../src/vtx_vuln_triage/enrichers/epss_client.py)) **(sem teste)**. Itens com `epss`/`percentile` ausentes ou não numéricos são pulados individualmente (75-76) **(sem teste)**. Se o payload ou um item de `data` não for um objeto, `payload.get` / `item.get` levantam `AttributeError`, não capturado (66-67) **(sem teste)**.
- CVEs que a API **não devolve** não são cacheados (46-48), então são reconsultados a cada execução.
- Timeout de 15 s ([epss_client.py:20](../../src/vtx_vuln_triage/enrichers/epss_client.py)).

### 4.5 `policy/pci_engine.py`

- **Ausência de score vira 0.** `cvss = vuln.cvss_score or 0.0` e `epss = vuln.epss_score or 0.0` ([pci_engine.py:44-45](../../src/vtx_vuln_triage/policy/pci_engine.py)). Um achado sem CVSS e sem EPSS cai em `P3` (a menos que esteja no KEV). O `rationale` só cita CVSS/EPSS quando não são `None` (52-55), então a falta do dado fica visível no texto e como `N/A` no boletim ([markdown_renderer.py:56-57](../../src/vtx_vuln_triage/reporting/markdown_renderer.py)).
- **Regras (ordem de avaliação):** (1) KEV **e** escopo PCI → `P0` (58-60); (2) KEV, ou CVSS ≥ `critical_cvss`, ou EPSS ≥ `high_epss` → `P1` (61-66); (3) CVSS ≥ `high_cvss` ou EPSS ≥ `medium_epss` → `P2` (68-70); (4) senão `P3` (71-73). Os limiares ficam no YAML. Testes: [test_pci_engine.py:21-62](../../tests/test_pci_engine.py).
- **`pci_in_scope`** é verdadeiro para `CDE` e `CONNECTED` ([pci_engine.py:43](../../src/vtx_vuln_triage/policy/pci_engine.py)); `CONNECTED` **não** tem teste próprio.
- **Padrões divergentes:** o motor assume `STANDARD` quando `asset_criticality` não é informado ([pci_engine.py:41, 87](../../src/vtx_vuln_triage/policy/pci_engine.py)), enquanto a CLI e `run_pipeline` assumem `CDE` ([main.py:23, 82-83](../../src/vtx_vuln_triage/main.py)).
- **Ordem em `evaluate_batch`** (chave do `sorted`, [pci_engine.py:90-97](../../src/vtx_vuln_triage/policy/pci_engine.py)): prioridade (P0 primeiro) → KEV antes de não-KEV → EPSS decrescente → CVSS decrescente. Empates totais preservam a ordem de entrada (o `sorted` do Python é estável). O teste cobre apenas a ordenação por prioridade ([test_pci_engine.py:65-79](../../tests/test_pci_engine.py)); os critérios de desempate **não têm teste**.
- **Política inexistente:** `FileNotFoundError` ([pci_engine.py:28-29](../../src/vtx_vuln_triage/policy/pci_engine.py)) **(sem teste)**. YAML vazio faria `self.policy["sla_days"]` falhar com `TypeError` (34) **(sem teste)**.
- O caminho relativo `config/pci_policy.yaml` depende do CWD ([pci_engine.py:26](../../src/vtx_vuln_triage/policy/pci_engine.py), [main.py:24, 87](../../src/vtx_vuln_triage/main.py)); os testes de política também ([test_pci_engine.py:22](../../tests/test_pci_engine.py)).

### 4.6 `reporting/llm_advisor.py`

- **Quando o LLM é chamado:** só se `use_llm` e houver `api_key` ([llm_advisor.py:42](../../src/vtx_vuln_triage/reporting/llm_advisor.py)); chave vazia (`""`) é falsa e cai no fallback. `api_key` vem do argumento ou de `OPENAI_API_KEY` ([llm_advisor.py:29](../../src/vtx_vuln_triage/reporting/llm_advisor.py)).
- **Efeito de `--offline`:** `run_pipeline` chama `summarize(..., use_llm=(use_llm and not offline))` ([main.py:57](../../src/vtx_vuln_triage/main.py)), então com `--offline` o LLM **nunca** é chamado, mesmo com a chave definida. A CLI não expõe `use_llm` (a chamada em [main.py:98-104](../../src/vtx_vuln_triage/main.py) não o passa): hoje o único jeito de evitar o LLM na CLI é `--offline` (que também desliga KEV e EPSS) ou não definir a chave.
- **As 10 decisões enviadas:** `decisions[:10]` ([llm_advisor.py:62](../../src/vtx_vuln_triage/reporting/llm_advisor.py)); como a lista chega ordenada pelo motor, são as 10 mais urgentes. Campos enviados: `cve_id`, `package`, `priority`, `sla_days`, `in_cisa_kev`, `cvss`, `epss`, `fixed_version`, `pci_in_scope` (52-60). `title` e `description` **não** são enviados.
- **Exceções capturadas:** `(httpx.HTTPError, KeyError, ValueError, ValidationError)` → `None` → fallback ([llm_advisor.py:97-98](../../src/vtx_vuln_triage/reporting/llm_advisor.py)). `json.JSONDecodeError` e `ValidationError` são subclasses de `ValueError`, então JSON inválido e campos fora do contrato são cobertos. **Não** são capturados `IndexError` (lista `choices` vazia) nem `TypeError` (resposta `parsed` que não é objeto, por exemplo uma lista) (90-93). Todo o ramo do LLM (linhas 43-45 e 50-98) **não tem teste**. Além disso, `LlmAdvisor` **não** tem parâmetro `http_client`: `_call_llm` cria `httpx.Client` inline ([llm_advisor.py:22-28, 87](../../src/vtx_vuln_triage/reporting/llm_advisor.py)), ao contrário de `CisaKevClient` e `EpssClient`; injetar um cliente (ou `MockTransport`) é pré-requisito para testar esse caminho sem rede.
- **Sem retry, sem log** e sem distinção entre erro de rede e de formato; o chamador só vê que `generated_by` ficou `deterministic-fallback`.
- **As 3 ações do fallback:** `decisions[:3]`, no formato `[Pn | SLA Xd] Tratar CVE no pacote ... (versão corrigida: ...)`, com "aplicar mitigação/controle compensatório" quando não há `fixed_version` ([llm_advisor.py:115-121](../../src/vtx_vuln_triage/reporting/llm_advisor.py)). O `overview` conta P0..P3 e quantos estão no KEV (101-113). Coberto de forma indireta pelo E2E offline; o ramo `kev_count += 1` (linha 106) não é exercitado, pois o E2E offline nunca tem KEV.
- **Lista vazia:** resumo fixo "Nenhuma vulnerabilidade CVE válida..." ([llm_advisor.py:35-40](../../src/vtx_vuln_triage/reporting/llm_advisor.py)) **(sem teste)**.
- **Prompt fixo:** o texto do prompt e o endpoint estão no código ([llm_advisor.py:65-70](../../src/vtx_vuln_triage/reporting/llm_advisor.py), seção 5); o aviso do README sobre não enviar dados sensíveis a APIs externas continua valendo.

### 4.7 `reporting/markdown_renderer.py`

- Puro: recebe decisões, resumo e referências e devolve `str` ([markdown_renderer.py:9-78](../../src/vtx_vuln_triage/reporting/markdown_renderer.py)). A única fonte de não determinismo é o relógio (linha 14) e o `triaged_at` dos modelos.
- Formatação: CVSS com 1 casa, EPSS em porcentagem com 1 casa, `N/A` para ausentes, "Sem patch" quando não há `fixed_version` (56-60). Os valores não são escapados para Markdown (um `|` no nome do pacote quebraria a tabela) **(sem teste)**.
- A seção 4 só aparece se `compliance_references` não for vazio (66). Testado: o E2E confirma a presença de "PCI_DSS" ([test_pipeline_e2e.py:29](../../tests/test_pipeline_e2e.py)); a ausência não é testada.

### 4.8 `main.py`

- Comando único `triage` (`--input/-i` obrigatório; `--output/-o` padrão `data/reports/triage_report.md`; `--criticality/-c` padrão `CDE`; `--policy/-p` padrão `config/pci_policy.yaml`; `--offline`) ([main.py:71-96](../../src/vtx_vuln_triage/main.py)). A criticidade é **uma por execução**: todos os achados do relatório recebem o mesmo valor ([main.py:54](../../src/vtx_vuln_triage/main.py)).
- O diretório de saída é criado se não existir ([main.py:66](../../src/vtx_vuln_triage/main.py)).
- A função `triage` e o `__main__` não são cobertos; os testes chamam `run_pipeline` direto (cobertura de `main.py` em 88%, linhas 35-36 (o ramo online), 98-105 e 109 fora).
- Não há `[project.scripts]` no [pyproject.toml](../../pyproject.toml); a execução é por `python -m vtx_vuln_triage.main`.

---

## 5. Configuração e ambiente

| Item | Valor | Onde |
| :--- | :--- | :--- |
| Variável de ambiente | `OPENAI_API_KEY` (única); opcional | [llm_advisor.py:29](../../src/vtx_vuln_triage/reporting/llm_advisor.py), [.env.example](../../.env.example) |
| Modelo LLM | `gpt-4o-mini` (padrão do construtor; não vem de env nem de flag) | [llm_advisor.py:25](../../src/vtx_vuln_triage/reporting/llm_advisor.py) |
| Endpoint LLM | `https://api.openai.com/v1/chat/completions` (fixo; só OpenAI-compatível) | [llm_advisor.py:26](../../src/vtx_vuln_triage/reporting/llm_advisor.py) |
| Parâmetros LLM | `temperature=0.2`, `response_format=json_object` | [llm_advisor.py:78-79](../../src/vtx_vuln_triage/reporting/llm_advisor.py) |
| Timeouts | KEV 15 s, EPSS 15 s, LLM 20 s | [cisa_kev.py:19](../../src/vtx_vuln_triage/enrichers/cisa_kev.py), [epss_client.py:20](../../src/vtx_vuln_triage/enrichers/epss_client.py), [llm_advisor.py:27](../../src/vtx_vuln_triage/reporting/llm_advisor.py) |
| URLs externas | KEV: `cisa.gov/.../known_exploited_vulnerabilities.json`; EPSS: `api.first.org/data/v1/epss` | [cisa_kev.py:9](../../src/vtx_vuln_triage/enrichers/cisa_kev.py), [epss_client.py:9](../../src/vtx_vuln_triage/enrichers/epss_client.py) |
| TTL do cache | 86400 s | [cache.py:12](../../src/vtx_vuln_triage/utils/cache.py) |
| Caminhos relativos ao CWD | `data/cache`, `config/pci_policy.yaml`, `data/reports/triage_report.md` | [cache.py:12](../../src/vtx_vuln_triage/utils/cache.py), [main.py:24, 75, 87](../../src/vtx_vuln_triage/main.py) |
| Python | `>=3.11` (CI: 3.11 e 3.12) | [pyproject.toml:9](../../pyproject.toml), [ci.yml:24](../../.github/workflows/ci.yml) |

Pontos de atenção:

- **Nada carrega `.env`.** Não há `python-dotenv` e `config.py` está vazio; só `os.getenv` ([llm_advisor.py:29](../../src/vtx_vuln_triage/reporting/llm_advisor.py)). O passo `cp .env.example .env` do [README](../../README.md) só tem efeito se o shell exportar as variáveis (por exemplo `export OPENAI_API_KEY=...` no Linux/WSL ou `$env:OPENAI_API_KEY = "..."` no PowerShell).
- [`src/vtx_vuln_triage/config.py`](../../src/vtx_vuln_triage/config.py) tem 0 bytes; `pydantic-settings>=2.2.0` está em [pyproject.toml:12](../../pyproject.toml), mas nenhum módulo importa `pydantic_settings` (busca por `BaseSettings`/`dotenv` em `src/` não retorna nada).
- [`Makefile`](../../Makefile) tem 0 bytes.
- [`docker-compose.yml`](../../docker-compose.yml) **não executa a aplicação**: só os serviços `trivy-legacy` e `trivy-remediated` (imagem `aquasec/trivy:0.56.2`, perfis `legacy` e `remediated`) que gravam JSON em `./data/raw` ([docker-compose.yml:2-34](../../docker-compose.yml)). Os JSONs gerados são ignorados pelo git ([.gitignore:15](../../.gitignore)).
- `data/cache/*.json`, `data/raw/*.json` e `data/reports/*.md` são ignorados pelo git ([.gitignore:14-16](../../.gitignore)); só os `.gitkeep` são versionados.

---

## 6. Testes

### 6.1 Resultado da execução atual

Ambiente: Windows 11, Python **3.14.7** (o projeto declara `>=3.11` e a CI usa 3.11/3.12), venv nova, `pip install -e ".[dev]"` sem erros.

Comando: `.\.venv\Scripts\python.exe -m pytest -v --basetemp=.pytest_tmp --cov=vtx_vuln_triage --cov-report=term-missing`

Resultado: **16 passaram, 0 falharam** em 1,16 s. Cobertura total **89%** (385 instruções, 41 sem cobertura).

| Arquivo | Instr. | Faltam | Cobertura | Linhas sem cobertura |
| :--- | ---: | ---: | ---: | :--- |
| `enrichers/cisa_kev.py` | 34 | 2 | 94% | 34-35 |
| `enrichers/epss_client.py` | 50 | 7 | 86% | 58-59, 62-63, 69, 75-76 |
| `main.py` | 41 | 5 | 88% | 35-36, 98-105, 109 |
| `models.py` | 51 | 0 | 100% | |
| `parsers/trivy_parser.py` | 56 | 5 | 91% | 30, 35, 38-39, 53 |
| `policy/pci_engine.py` | 44 | 1 | 98% | 29 |
| `reporting/llm_advisor.py` | 52 | 18 | **65%** | 36, 43-45, 50-98, 106 |
| `reporting/markdown_renderer.py` | 25 | 0 | 100% | |
| `utils/cache.py` | 32 | 3 | 91% | 29-30, 35 |
| `config.py` e `__init__.py` | 0 | 0 | 100% | (arquivos vazios) |

Observação de ambiente: a **primeira** execução, com o diretório temporário padrão do pytest, passou nos 16 testes, mas terminou com `PermissionError: [WinError 5]` ao limpar `pytest-of-<usuário>/pytest-current` em `%TEMP%` (falha de teardown do `tmp_path_factory`, no Windows). Com `--basetemp` apontando para um diretório local, a execução termina limpa. O diretório `.pytest_tmp` deve ser removido depois (não está no `.gitignore`).

### 6.2 O que cada arquivo cobre

| Arquivo | Testes | Cobre |
| :--- | :--- | :--- |
| [test_models.py](../../tests/test_models.py) | 4 | Normalização de `cve_id` (`"  cve-2024-3094 "` → `CVE-2024-3094`); rejeição de `GHSA-...`; EPSS `1.5` rejeitado; criação de `TriageDecision`. **Não cobre:** limites de CVSS, `sla_days <= 0`. |
| [test_trivy_parser.py](../../tests/test_trivy_parser.py) | 3 | Extração e deduplicação, descarte do GHSA; NVD > outra fonte e fallback sem NVD; `FileNotFoundError`. |
| [test_enrichers.py](../../tests/test_enrichers.py) | 3 | KEV: busca, filtro por CVE e cache (1 chamada); KEV com HTTP 503 → `{}`; EPSS: lotes (`batch_size=1` → 2 chamadas), conversão para `float` e cache. Tudo com `httpx.MockTransport` e `tmp_path`. |
| [test_pci_engine.py](../../tests/test_pci_engine.py) | 5 | P0 (KEV+CDE, SLA 2), P1 (KEV em `STANDARD`, SLA 7; CVSS 9.8; EPSS 0.75), P2 (CVSS 7.8, SLA 30), P3 (SLA 90), ordenação por prioridade em `evaluate_batch`. |
| [test_pipeline_e2e.py](../../tests/test_pipeline_e2e.py) | 1 | `run_pipeline` **offline** sobre o fixture: 2 decisões, a primeira é `CVE-2024-3094` em `P1` (CVSS 10.0, sem KEV porque offline), relatório gravado e com o cabeçalho, os dois CVEs e "PCI_DSS". |

### 6.3 Lacunas de cobertura

1. **LLM:** nenhum teste do caminho com chave (`_call_llm`, linhas 50-98), nem do JSON inválido, do HTTP com erro, do `IndexError`/`TypeError`, nem da lista vazia (36).
2. **Online no E2E:** `run_pipeline` só é testado com `offline=True`; a integração KEV+EPSS+política (P0 real) nunca roda junta.
3. **CLI:** a função `triage` e o `__main__` (`main.py:98-105, 109`) não são exercitados; a CI cobre só `--help`.
4. **Cache:** expiração por TTL (cache.py:35) e arquivo corrompido (29-30).
5. **Política:** arquivo de política inexistente (pci_engine.py:29), `CONNECTED`, desempates do `evaluate_batch` (EPSS, CVSS, KEV).
6. **EPSS e KEV com `http_client=None`** (cisa_kev.py:34-35; epss_client.py:58-59) e erro de HTTP/formato em EPSS (62-63, 69, 75-76).
7. **Parser:** `V2Score`, `CVSS` ausente, `Severity` inválido, `Results` não-lista (trivy_parser.py:30, 35, 38-39, 53).
8. Não há teste de regressão contra os relatórios reais de [`docs/evidence/`](../evidence/legacy_nginx_1.23/triage_report.md) (1115 e 219 achados), nem *snapshot* do Markdown.

---

## 7. CI/CD

Arquivo: [.github/workflows/ci.yml](../../.github/workflows/ci.yml). Gatilhos: push e PR em `main`, mais `workflow_dispatch` (4-8); `permissions: contents: read` por padrão (10-11); `concurrency` cancela execuções antigas da mesma ref (13-15).

### `quality-gate` (matriz Python 3.11 e 3.12, `fail-fast: false`)

Linhas 18-51. Instala `-e ".[dev]" pytest-cov`, valida sintaxe (`compileall -q src tests`) e que o YAML de política é um `dict` não vazio (44-45), roda `pytest -v --cov=vtx_vuln_triage --cov-report=term-missing` (48) e um *smoke check* `python -m vtx_vuln_triage.main --help` (51). **Não há limite mínimo de cobertura** (`--cov-fail-under` ausente) e não há lint nem checagem de tipos.

### `appsec-scan` (Python 3.12)

Linhas 53-91. Instala `-e . bandit pip-audit` (só dependências de runtime, 71).

- **Bandit:** o primeiro comando grava `artifacts/bandit-report.json` com `|| true` (76); o segundo (`bandit -r src -ll -ii`, 77) roda sem `|| true` e **quebra o build** se houver achados de severidade e confiança médias ou acima.
- **pip-audit:** idem; o JSON sai com `|| true` (82) e o segundo comando (83) **quebra o build** se houver dependência vulnerável. O `|| true` serve para garantir o relatório, não para tolerar falha.
- Os relatórios sobem como artefato por 14 dias (`if: always()`, 85-91).

### `trivy-scan`

Linhas 93-161, com `security-events: write` (96-99).

- **Roda sempre:** Trivy `fs` (`vuln,secret,misconfig`, severidade `CRITICAL,HIGH`, `ignore-unfixed`, **`exit-code: 1`**) na raiz do repositório e upload do SARIF (108-126).
- **Nunca roda hoje:** *Build container image* e *Trivy Container Image scan* têm `hashFiles('Dockerfile') != ''` como condição (129, 133). **Não existe `Dockerfile` no repositório**, logo esses dois passos são sempre pulados. O passo *Upload Trivy Container SARIF* (148) depende de `artifacts/trivy-container.sarif` existir (`always() && hashFiles('artifacts/trivy-container.sarif') != ''`); como o scan de imagem nunca roda, o SARIF nunca é gerado e o upload também é pulado na prática. Só o passo de upload do artefato SARIF (154-160) roda de qualquer forma (`if-no-files-found: ignore`).
- A ação `aquasecurity/trivy-action` está fixada na tag `v0.36.0` (109, 134), não em um *digest*.

Não há *job* de entrega, publicação, *release*, nem cache de dependências além do `cache: pip`.

---

## 8. Inventário de lacunas e oportunidades

Este inventário **só registra**; nada aqui foi corrigido. Categoria ∈ {débito, robustez, funcionalidade, operação, IA}; Impacto e Esforço ∈ {baixo, médio, alto}. Impacto e esforço são estimativas de quem escreveu, não medições.

| Item | Categoria | Impacto | Esforço | Módulos |
| :--- | :--- | :--- | :--- | :--- |
| `config.py` vazio (0 bytes) e `pydantic-settings` declarado mas nunca importado ([pyproject.toml:12](../../pyproject.toml)) | débito | baixo | baixo | `config.py`, `pyproject.toml` |
| `Makefile` vazio (0 bytes); README e CI não oferecem atalhos de `test`/`run` | débito | baixo | baixo | `Makefile` |
| Sem `Dockerfile`: 2 passos de container do `trivy-scan` ([ci.yml:129, 133](../../.github/workflows/ci.yml)) nunca executam (e o upload do SARIF de container, [linha 148](../../.github/workflows/ci.yml), fica sem arquivo para enviar), e a aplicação não é distribuída como imagem | operação | médio | médio | `.github/workflows/ci.yml`, raiz do repo |
| Criticidade única por execução ([main.py:54](../../src/vtx_vuln_triage/main.py)): relatório com vários ativos recebe o mesmo `CDE`/`CONNECTED`/`STANDARD` | funcionalidade | alto | médio | `main.py`, `policy/pci_engine.py`, `models.py` |
| `FileCache` padrão `data/cache` e política `config/pci_policy.yaml` relativos ao CWD ([cache.py:12](../../src/vtx_vuln_triage/utils/cache.py), [main.py:24](../../src/vtx_vuln_triage/main.py)): rodar de outro diretório cria cache novo ou falha | robustez | médio | baixo | `utils/cache.py`, `main.py`, `policy/pci_engine.py` |
| KEV cacheado como bloco único de 24 h sob `cisa_kev_catalog` ([cisa_kev.py:26, 52](../../src/vtx_vuln_triage/enrichers/cisa_kev.py)): sem revalidação condicional, entrada nova no KEV só aparece após o TTL | robustez | médio | médio | `enrichers/cisa_kev.py`, `utils/cache.py` |
| Provedor e modelo de LLM fixos (`gpt-4o-mini`, URL OpenAI) sem env nem flag ([llm_advisor.py:25-26](../../src/vtx_vuln_triage/reporting/llm_advisor.py)); só OpenAI | IA | médio | médio | `reporting/llm_advisor.py`, `main.py` |
| Falha silenciosa: KEV, EPSS e LLM retornam `{}`/`None` sem log ([cisa_kev.py:38-40](../../src/vtx_vuln_triage/enrichers/cisa_kev.py), [epss_client.py:62-63](../../src/vtx_vuln_triage/enrichers/epss_client.py), [llm_advisor.py:97-98](../../src/vtx_vuln_triage/reporting/llm_advisor.py)); KEV fora do ar rebaixa P0 sem aviso, e o boletim não indica o modo degradado | robustez | alto | baixo | `enrichers/`, `reporting/llm_advisor.py`, `reporting/markdown_renderer.py`, `main.py` |
| Ramo do LLM sem teste (`llm_advisor.py` com 65%, linhas 43-45 e 50-98), sem teste do JSON inválido e da lista vazia | robustez | alto | médio | `reporting/llm_advisor.py`, `tests/` |
| `LlmAdvisor` sem cliente HTTP injetável: `_call_llm` cria `httpx.Client` inline ([llm_advisor.py:22-28, 87](../../src/vtx_vuln_triage/reporting/llm_advisor.py)), então o ramo do LLM não pode ser testado com `MockTransport` sem alterar o código | robustez | médio | baixo | `reporting/llm_advisor.py`, `tests/` |
| SLAs e thresholds copiados à mão em [README.md:150-153](../../README.md), [compliance_mapping.md:19-22](../compliance_mapping.md), [architecture.md:36](../architecture.md) e em asserções de [test_pci_engine.py](../../tests/test_pci_engine.py); mudar o YAML deixa docs e testes desatualizados | débito | médio | baixo | `config/pci_policy.yaml`, `docs/`, `tests/` |
| `_call_llm` não captura `IndexError`/`TypeError` ([llm_advisor.py:90-93, 97](../../src/vtx_vuln_triage/reporting/llm_advisor.py)): resposta `choices: []` ou JSON que não é objeto derruba o pipeline em vez de usar o fallback | robustez | médio | baixo | `reporting/llm_advisor.py` |
| `run_pipeline` testado só offline: não há E2E com KEV/EPSS simulados (P0 real) e a CLI `triage` não é testada (`main.py` 98-105, 109) | robustez | médio | médio | `main.py`, `tests/` |
| Cobertura de `cache.py` sem TTL expirado e arquivo corrompido (29-30, 35); envelope que não é `dict` estoura `AttributeError` (32) | robustez | baixo | baixo | `utils/cache.py`, `tests/` |
| Desempates de `evaluate_batch` (KEV, EPSS, CVSS) e perfil `CONNECTED` sem teste ([pci_engine.py:90-97](../../src/vtx_vuln_triage/policy/pci_engine.py)); `FileNotFoundError` da política sem teste (29) | robustez | médio | baixo | `policy/pci_engine.py`, `tests/` |
| Descarte silencioso no parser: GHSA sem CVE e qualquer erro de validação (inclusive CVSS fora de 0-10) somem sem contagem nem aviso ([trivy_parser.py:80-82](../../src/vtx_vuln_triage/parsers/trivy_parser.py)); `JSONDecodeError` do relatório não é tratado (48-49) | robustez | médio | baixo | `parsers/trivy_parser.py`, `reporting/markdown_renderer.py` |
| CVSS: `nvd` só com `V2Score` vence um `V3Score` de outra fonte ([trivy_parser.py:19, 25-28](../../src/vtx_vuln_triage/parsers/trivy_parser.py)); comportamento não documentado nem testado | débito | baixo | baixo | `parsers/trivy_parser.py` |
| CVEs sem retorno do EPSS não são cacheados ([epss_client.py:46-48](../../src/vtx_vuln_triage/enrichers/epss_client.py)) e são reconsultados toda execução; `FileCache.get(ttl_seconds=...)` nunca é usado pelos clientes | débito | baixo | baixo | `enrichers/epss_client.py`, `utils/cache.py` |
| `.env.example` sugere `cp .env.example .env`, mas nada lê `.env` ([llm_advisor.py:29](../../src/vtx_vuln_triage/reporting/llm_advisor.py)); a chave só funciona exportada no shell | operação | médio | baixo | `reporting/llm_advisor.py`, `config.py`, `README.md` |
| CLI sem opção para desligar só o LLM (`use_llm` não é exposto, [main.py:98-104](../../src/vtx_vuln_triage/main.py)) nem para ligar só a rede sem LLM; sem entrada `[project.scripts]` | funcionalidade | baixo | baixo | `main.py`, `pyproject.toml` |
| Só a saída Markdown; sem JSON/CSV/SARIF para integrar a ferramentas de ticket ou *dashboards*; só entrada Trivy JSON | funcionalidade | médio | médio | `reporting/`, `parsers/` |
| Boletim não determinístico (`Gerado em` e `triaged_at` de relógio) e sem escape de Markdown; dificulta testes de *snapshot* ([markdown_renderer.py:14, 62](../../src/vtx_vuln_triage/reporting/markdown_renderer.py)) | débito | baixo | baixo | `reporting/markdown_renderer.py`, `models.py` |
| CI sem limite mínimo de cobertura, lint, checagem de tipos ou Windows; `trivy-action` fixado por tag, não por *digest* ([ci.yml:48, 109](../../.github/workflows/ci.yml)); testes locais no Windows exigem `--basetemp` (ver seção 6) | operação | médio | baixo | `.github/workflows/ci.yml`, `pyproject.toml` |
| Prompt do LLM fixo no código, em pt-BR e com só 10 achados; sem avaliação da qualidade da saída, sem limite de custo/tokens, sem *retry* ou *timeout* configurável ([llm_advisor.py:62-70](../../src/vtx_vuln_triage/reporting/llm_advisor.py)) | IA | médio | médio | `reporting/llm_advisor.py` |
| Sem observabilidade: nenhum `logging` no pacote, nem métricas de acerto de cache, de falhas de fonte ou de tempo | operação | médio | médio | todos os módulos |

### Temas candidatos para a próxima fase

Sem escolher entre eles, os itens acima se agrupam em três eixos naturais:

- **Confiabilidade e transparência das fontes:** logging, aviso de modo degradado no boletim, captura de `IndexError`/`TypeError` no LLM, testes do caminho online e do LLM, tratamento do cache. Maior ganho de confiança para auditoria com esforço baixo a médio, sem mudar regras de negócio.
- **Realismo do modelo de risco:** criticidade por ativo/alvo em vez de uma por execução, decisões de CVSS (NVD só V2) e outros formatos de entrada e saída (JSON/SARIF). Altera contratos e, portanto, exige revisar o YAML e a documentação de compliance.
- **Empacotamento e operação:** `Dockerfile` (que também ativa os passos de container da CI), `Makefile`, configuração real com `pydantic-settings` (modelo e provedor de LLM, caminhos de cache), endurecimento da CI (cobertura mínima, lint, Windows, *pinning* por *digest*).
