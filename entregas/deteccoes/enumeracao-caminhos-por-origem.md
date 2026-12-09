# Detecção

## Comportamento

Uma mesma origem (source.ip) pede 30 ou mais caminhos (url.path) distintos em 1 minuto. Padrão clássico de enumeração automatizada. Ignora volume puro (muitos hits no mesmo path) e não depende de User-Agent nem de regra do CRS.

## Telemetria

- Index pattern: soc-edge-access-*
- event.dataset: edge.access
- Campos: source.ip + url.path
- Fuso: UTC
- Limitação: precisa de agregação (value_count / cardinality). Sigma puro de evento único não resolve. Deixei a versão de correlação + uma alternativa nativa de OpenSearch Alerting.

## Teste no laboratório

- Deve casar:
  - 172.233.178.66 no minuto da rajada (298 paths)
  - 191.232.196.36 no minuto da rajada .php (88 paths)
- Não deve casar: o próximo IP mais agitado ficou em 9 paths distintos no mesmo minuto.

Limiar 30 ficou bem acima do ruído observado (máx 9) e abaixo das duas rajadas reais.

## Consulta no Discover

Para triagem depois do alerta:

```
source.ip:"172.233.178.66"
```

(usar Visualize → Unique count de url.path com intervalo de 1 min)

## Falso positivo

Navegador carregando página com dezenas de assets, ou vários usuários atrás do mesmo NAT. No export atual o maior valor fora das rajadas foi 9, então o risco não foi medido de verdade.

## Regra

```yaml
title: Requisição HTTP com path (base)
name: nginx_requisicao_com_caminho
id: 61f2e7f6-994c-4f6c-8c13-e8b2237aaf01
status: experimental
description: Base para a correlação abaixo.
logsource:
  category: webserver
  product: nginx
detection:
  selection:
    url.path|startswith: '/'
  condition: selection
level: informational
---
title: Muitos caminhos distintos por origem em 1 minuto
id: 3c650f68-1608-4a64-9a94-681da56fa644
status: experimental
description: Enumeração – 30+ url.path distintos do mesmo source.ip em 1 min.
correlation:
  type: value_count
  rules:
    - nginx_requisicao_com_caminho
  group-by:
    - source.ip
  timespan: 1m
  condition:
    gte: 30
    field: url.path
falsepositives:
  - Navegador ou NAT com muitos recursos estáticos
level: low
tags:
  - attack.reconnaissance
  - attack.t1595.003
```

### Alternativa OpenSearch Alerting (não testada em produção)

Monitor de bucket a cada minuto em soc-edge-access-*, aggregation composite por source.ip + cardinality de url.path, trigger quando cardinality >= 30.
