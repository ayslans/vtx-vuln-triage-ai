# Design — Contexto aprofundado da aplicação (vtx-vuln-triage-ai)

**Data:** 2026-11-25 · **Tamanho:** mudança pequena (somente documentação, sem código de produto)

## Intenção e porquê
Dar a agentes de IA contexto suficiente para trabalhar no código sem violar as garantias do projeto, e oferecer uma base honesta para escolher a próxima fase, que ainda não está definida.

## Objetivos
- Um agente que lê o contexto sabe o que não pode quebrar, como rodar e testar, onde fica cada responsabilidade e quais são as armadilhas.
- O inventário de lacunas e oportunidades permite comparar e escolher a próxima fase com base em impacto, esforço e módulos afetados.
- O conteúdo reflete o comportamento real, verificado com a execução da suíte de testes e a leitura do código, e não apenas o que README e `architecture.md` afirmam.

## Não-objetivos
- Corrigir as lacunas encontradas (cada correção vira uma demanda própria).
- Reescrever README, `architecture.md` ou `compliance_mapping.md`: os novos arquivos remetem a eles em vez de duplicá-los.
- Escolher a próxima fase.

## Anti-objetivos
- `CLAUDE.md` inchado, que gasta contexto em toda sessão.
- Documento que repete o README ou afirma comportamentos que o código não tem.

## Abordagens consideradas
- **A. `CLAUDE.md` único e grande.** Descartada: é carregado em toda sessão e mistura regras estáveis com um inventário que muda a cada fase.
- **B. `CLAUDE.md` enxuto + documento profundo em `docs/context/`.** **Escolhida pelo usuário.** O agente lê sempre o resumo e consulta o detalhe sob demanda; o inventário evolui sem mexer nas regras.
- **C. Igual a B, com `AGENTS.md` como arquivo principal.** Descartada por enquanto: só se paga se houver outras ferramentas além do Claude Code. Fácil de adotar depois.

## Design

### `CLAUDE.md` (raiz, ~80–120 linhas)
1. O que é o projeto, em 3 linhas.
2. **Invariantes**: prioridade e SLA são decididos apenas por `pci_engine.py` e pelo YAML, nunca pelo LLM; `--offline` funciona sem rede; falhas de KEV, EPSS ou LLM degradam sem interromper o pipeline; a saída do LLM é validada por Pydantic e tem fallback.
3. Comandos: setup, `pytest`, cobertura, execução offline e online.
4. Mapa de módulos (uma linha cada) e o fluxo do pipeline.
5. Armadilhas conhecidas: `config.py` e `Makefile` vazios; `pydantic-settings` declarado mas não usado; cache relativo ao CWD; criticidade única por execução; CI condicionada a um `Dockerfile` que não existe; KEV em cache como um bloco único de 24h.
6. Convenções: idioma pt-BR em textos e mensagens, testes com mocks HTTP, onde adicionar regras de política.
7. Ponteiro para `docs/context/application-context.md`.

### `docs/context/application-context.md`
1. Propósito e domínio: PCI-DSS, CDE/CONNECTED/STANDARD, KEV, EPSS.
2. Fluxo de dados passo a passo, com o formato dos dados em cada estágio.
3. Contratos: modelos Pydantic, formato dos mapas KEV e EPSS, o YAML de política, `ExecutiveSummary`.
4. Comportamento por módulo, incluindo casos de borda (entradas não-CVE, CVSS ausente, desempate na ordenação, HTTP 503, cache expirado, JSON inválido do LLM).
5. Configuração e ambiente: variáveis, caminhos, TTL, timeouts, modelo de LLM fixo no código.
6. Testes: o que cada arquivo cobre, lacunas de cobertura e resultado da execução atual.
7. CI/CD: os três jobs e o que realmente roda.
8. Inventário de lacunas e oportunidades, em tabela com: item, categoria (débito, robustez, funcionalidade, operação, IA), impacto, esforço e módulos afetados.

## Decisões deixadas a quem executar
- Redação final, ordem fina das seções e granularidade do inventário.
- Rodar `pytest` com cobertura e registrar o resultado; se o ambiente não permitir, registrar isso.
