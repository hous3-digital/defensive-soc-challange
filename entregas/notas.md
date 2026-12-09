# Notas da investigação

Análise feita a partir do dashboard *SOC · Edge Overview*, export do Discover (janela 05–07/12) e reexecução das consultas principais direto no Discover em 08/12 (capturas anexadas).

## Ordem do trabalho

1. Abri o dashboard. Vi o pico de ~300 requests e o IP 172.233.178.66 na frente. Quase tudo 200/GET.
2. Reli o briefing e as regras de engajamento. Fixei: DetectionOnly ≠ bloqueio, correlacionar por http.request.id, não testar a API de novo.
3. Exportei o Discover (979 docs na janela original).
4. Separei access e waf. Todos os IDs do WAF existiam no access.
5. Tratei o horário exibido como UTC-3 (bate com a data dos índices diários). Ainda falta confirmar no Advanced settings se não tiver sido feito.
6. Fui atrás do pico (172.233), do evento de score alto, das sondagens de .env e da rajada .php.
7. Em 08/12 reexecutei as consultas no Discover e confirmei:
   - `soc-api-events-*` → índice inexistente
   - filtro 172.233.178.66 no waf → 9 alertas
   - `waf.rules.id:"949110"` → dezenas de hits
   - paths sensíveis e rajada .php ainda visíveis
8. Parei quando a prova mínima estava ok e as lacunas principais (api-events + corpos) estavam claras.

## Mapa da telemetria

- `soc-edge-access-*`: access log do nginx (método, path, status, upstream, bytes, request.id, source.ip, UA)
- `soc-edge-waf-*`: alertas ModSecurity (rules.id, anomaly_score, attack_types, engine_mode=DetectionOnly)
- `soc-api-events-*`: **não existe** no cluster (erro “No matching indices found”). Lacuna oficial.
- Fuso: horário exibido parece UTC-3. Confirmar em Advanced settings → dateFormat:tz + JSON bruto de um documento.

## Hipóteses

| Hipótese | Por que surgiu | O que fiz | Desfecho |
| --- | --- | --- | --- |
| Pico do dashboard = ataque com impacto | gráfico de access | filtrei o IP 172.233.178.66 | rajada confirmada, sem impacto demonstrado |
| Score alto = bloqueio ou comprometimento | regra 949110 | cruzei com access | DetectionOnly + upstream 200 → descartada como bloqueio |
| POST /cgi-bin/webapi é exploração | único evento multi-família | olhei rules, score, upstream | tentativa que chegou no backend; efeito na app desconhecido |
| /.env servindo arquivo real | vários 200 | comparei tamanho de resposta | provavelmente página genérica |
| CRS pega bem enumeração de paths | volume alto | contei alertas na rajada | poucos alertas → cobertura fraca |
| 400s são ataque | gráfico de status | filtrei status 400 | 0 byte + sem método → lixo de protocolo |
| soc-api-events-* tem algo | escopo | abri o index pattern | índice inexistente |

## Decisões de consulta (Discover ao vivo)

| Pergunta | Consulta / filtro | Resultado |
| --- | --- | --- |
| Existe evento de aplicação? | index pattern `soc-api-events-*` | No matching indices found |
| Quantos alertas do IP da rajada? | `source.ip:"172.233.178.66"` em waf | 9 resultados |
| Quantos acima do limiar? | `waf.rules.id:"949110"` | dezenas (51 na captura) |
| Ainda tem sondagem de .env? | filtro de paths `/.env` / `/.git` | 15 hits na captura |
| Rajada .php ainda visível? | source.ip 191.232.196.36 + path *.php + UA ausente | sim |
| Scanners zgrab? | UA *zgrab* | sim, com regra de scanner |

## Conclusões (ligação com o relatório)

### POST /cgi-bin/webapi
- Observação: único alerta com várias famílias e score alto no material da janela 05–07.
- Hipótese: tentativa de injeção que pode ter sido processada.
- O que faltou: corpo do request e qualquer evento em `soc-api-events-*`.
- Conclusão no relatório: chegou no backend, efeito desconhecido, severidade baixa.
- Confiança média.

### DetectionOnly
- Confirmado em todos os alertas olhados.
- Consulta 949110 ao vivo reforça que o limiar é ultrapassado com frequência e nada é bloqueado.

### Sondagem /.env e rajadas
- Comportamento de reconhecimento claro.
- Sem evidência de impacto.

## Detecções

Três regras de comportamento:

1. `acesso-arquivo-sensivel` – pega `/.env` e `/.git/*`
2. `enumeracao-caminhos-por-origem` – ≥30 paths distintos / IP / min
3. `injecao-multifamilia-waf` – RCE + SQLi no mesmo request com score alto

Não criei regra só para a rajada .php (cai na de enumeração) nem para “score alto + 200” (precisa juntar duas fontes).

## O que ficou de fora do relatório

- IPs de um único hit.
- Regra 920350 (Host numérico) – ruído de configuração, não ataque.
- Paths esparsos de painéis admin / geoserver etc. (volume baixo).

## Parada

Parei quando:
- `soc-api-events-*` mostrou que não existe,
- os padrões principais estavam confirmados no Discover ao vivo,
- e continuar seria especular sem corpo de request nem log de aplicação.

Prova mínima ok. Lacunas registradas.
