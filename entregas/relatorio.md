# Relatório: Defensive Security Engineer

## Resumo

Na telemetria da borda (05–07/12/2026, horário exibido no Dashboards) há varredura automatizada contínua. O pico mais claro no dashboard *SOC · Edge Overview* é uma rajada de ~310 requisições em cerca de dois minutos vinda de 172.233.178.66. O ModSecurity está em DetectionOnly: dezenas de pedidos passaram do limiar de anomalia e o upstream respondeu 200.

A tentativa mais relevante encontrada no material analisado é um POST /cgi-bin/webapi com score alto e famílias de RCE + SQLi + PHP injection. O pedido chegou ao backend. Não foi possível verificar efeito na aplicação porque o índice `soc-api-events-*` **não existe** no laboratório (Discover retorna “No matching indices found”).

O restante é reconhecimento: sondagem de `/.env` e `/.git/`, rajada de nomes `.php` sem User-Agent, scanners que se anunciam (zgrab, Censys, Infrawatch, Palo Alto). Nenhum impacto na API foi demonstrado. Severidade geral baixa/informativa.

Ação prioritária: negar `/.env` e `/.git/*` na borda. Em seguida avaliar saída do DetectionOnly e rate-limit por origem, depois de ter baseline de tráfego legítimo.

| Conclusão | Confiança | Severidade | Onde |
| --- | --- | --- | --- |
| Tentativa de injeção (POST /cgi-bin/webapi) chegou ao upstream | média | baixa | edge.access + edge.waf |
| WAF em DetectionOnly – pedidos acima do limiar com upstream 200 | alta | baixa | edge.waf + edge.access |
| Sondagem de arquivos sensíveis (/.env, /.git/) | média | baixa | edge.access + edge.waf |
| Rajada de enumeração (muitos paths distintos, poucos alertas CRS) | alta | baixa | edge.access |
| Rajada de caminhos .php sem User-Agent | alta | baixa | edge.access + edge.waf |
| Scanners anunciados + respostas 400 sem request interpretado | média | informativa | edge.access |

## Escopo

Investigado:
- `soc-edge-access-*` (nginx)
- `soc-edge-waf-*` (ModSecurity / OWASP CRS, DetectionOnly)
- Dashboard *SOC · Edge Overview*
- Discover (consultas executadas em 08/12)

Confirmado:
- `soc-api-events-*` → índice inexistente (“No matching indices found”). Lacuna registrada.

Janela principal de análise: material de 05–07/12 (export + dashboard). Consultas ao vivo em 08/12 confirmam que o mesmo padrão de varredura continua.

## Linha do tempo

| Quando (exibido) | Fonte | Evento |
| --- | --- | --- |
| 05–06/12 | access + waf | Múltiplos hits em `/.env`, `/.env.local`, `/.git/config` |
| 05/12 ~13:17 | access + waf | POST `/cgi-bin/webapi` com score alto e múltiplas famílias de injeção; upstream 200 |
| 06/12 ~09:00 | access + waf | Rajada de dezenas de caminhos `.php` sem User-Agent (191.232.196.36) |
| 07/12 ~05:10–05:13 | access (+ poucos waf) | Rajada de enumeração de 172.233.178.66 (~300 paths distintos, poucos alertas) |
| Período todo | access | Respostas 400 com 0 byte de request (sem método) |
| Período todo | waf | Engine em DetectionOnly; regra de Host numérico (920350) é a mais frequente |

## Metodologia

Comecei pelo dashboard *SOC · Edge Overview*. O pico de requests e o IP 172.233.178.66 chamaram atenção. Exportei o Discover para análise quantitativa e depois reexecutei as consultas principais direto na interface (capturas de 08/12). Correlacionei access e waf por `http.request.id` sempre que o evento ainda estava disponível. Hipóteses foram confrontadas com o access log, não só com o alerta do CRS.

## Conclusões

### Tentativa de injeção em POST /cgi-bin/webapi

- **Severidade:** baixa (provisória)
- **Confiança:** média
- **Onde:** POST `/cgi-bin/webapi`, origem 50.41.181.58
- **O que se sabe:** alerta com várias famílias (RCE, SQLi, PHP injection) e score elevado. Upstream respondeu 200. Host numérico, sem User-Agent.
- **O que se supõe:** corpo com payload de exploração. Não confirmável – corpo não disponível e `soc-api-events-*` inexistente.
- **Impacto:** a requisição chegou no backend. Não há evidência de processamento bem-sucedido.
- **Evidência:** capturas do Discover + extrato em `entregas/evidencias/ev-04-webapi.md`

### WAF em DetectionOnly

- **Severidade:** baixa
- **Confiança:** alta
- **O que se sabe:** todos os alertas observados estão em DetectionOnly. Consulta por `waf.rules.id:"949110"` retorna dezenas de eventos; cruzamento com access mostra upstream 200 nos casos analisados.
- **Impacto:** o WAF não está bloqueando. É postura de controle, não incidente ativo.
- **Evidência:** `entregas/evidencias/ev-05-waf-949110.md` + captura Discover

### Sondagem de arquivos sensíveis

- **Severidade:** baixa
- **Confiança:** média
- **O que se sabe:** múltiplos GETs em `/.env` e variantes. Consulta ao vivo no Discover retorna hits. Tamanhos de resposta não sugerem arquivo real sendo servido.
- **Impacto:** reconhecimento. Nenhum indício de vazamento de conteúdo sensível.
- **Evidência:** captura Discover (filtro de paths sensíveis) + `ev-06`

### Rajada de enumeração (172.233.178.66)

- **Severidade:** baixa
- **Confiança:** alta
- **O que se sabe:** centenas de requests em poucos minutos, centenas de paths distintos. No WAF o mesmo IP gera poucos alertas (consulta ao vivo retornou 9). O CRS quase não enxerga esse tipo de varredura.
- **Evidência:** captura Discover com filtro `source.ip:"172.233.178.66"` + `ev-02`

### Rajada de nomes .php sem User-Agent

- **Severidade:** baixa
- **Confiança:** alta no comportamento
- **O que se sabe:** dezenas de GETs para caminhos `*.php` em segundos, sem User-Agent. Confirmado em consulta ao vivo.
- **Evidência:** captura Discover + `ev-07`

### Scanners e respostas 400

- **Severidade:** informativa
- **Confiança:** média
- **O que se sabe:** User-Agents de zgrab, Censys, Infrawatch e Palo Alto aparecem. zgrab costuma gerar alerta de scanner. Os 400s observados têm 0 byte de request e método ausente (lixo de protocolo).
- **Evidência:** captura Discover + `ev-08`

## Contenção e correção

1. Negar na borda os caminhos `/.env`, `/.env.*` e `/.git/*`.
2. Avaliar tirar o ModSecurity de DetectionOnly depois de observar o tráfego legítimo da API.
3. Rate-limit por `source.ip` (limiar na casa de 30 paths distintos por minuto já pega as rajadas grandes).
4. Definir lista de Hosts válidos (muitas requisições chegam com Host IP ou sem Host).
5. IPs de destaque apenas como contexto (não bloqueio automático de nuvem compartilhada): 50.41.181.58, 172.233.178.66, 191.232.196.36.

## Detecções

| Regra | Comportamento | Arquivo |
| --- | --- | --- |
| Acesso a arquivo sensível | GET em `/.env`, `/.env.local` ou `/.git/*` | `entregas/deteccoes/acesso-arquivo-sensivel.md` |
| Enumeração de caminhos | ≥30 `url.path` distintos por `source.ip` em 1 min | `entregas/deteccoes/enumeracao-caminhos-por-origem.md` |
| Injeção multi-família | alertas RCE + SQLi no mesmo request com score alto | `entregas/deteccoes/injecao-multifamilia-waf.md` |

## Limitações

- `soc-api-events-*` não existe no cluster → impossível falar de efeito na aplicação.
- Corpos de request não estão disponíveis na telemetria exportada/visível.
- Parte dos eventos mais antigos (ex.: o POST de score 28) pode ter saído da janela de retenção visível no Discover em 08/12; a análise original usou o export completo da janela 05–07/12.
- Quase não há tráfego claramente legítimo no período → limiares de detecção e rate-limit ainda precisam de baseline real.
- Fuso: horário exibido no Discover parece UTC-3 (a confirmar em Advanced settings se ainda não foi feito).
