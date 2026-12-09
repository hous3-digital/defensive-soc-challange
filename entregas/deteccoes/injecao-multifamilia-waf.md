# Detecção

## Comportamento

Alerta do ModSecurity em que a mesma requisição carrega indícios de execução de comando (RCE) e de injeção SQL ao mesmo tempo, com anomaly_score alto. Independente do engine_mode (DetectionOnly ou bloqueio).

## Telemetria

- Index pattern: soc-edge-waf-*
- event.dataset: edge.waf
- Campos: waf.attack_types, waf.anomaly_score
- Fuso: UTC
- Para saber se chegou no backend: cruzar http.request.id com soc-edge-access-* e olhar upstream.status.

## Teste no laboratório

- Deve casar: o único evento com score 28 (POST /cgi-bin/webapi, request.id 68d1855e7b1040a814a1dc6bc7bfa3fc) – famílias attack-rce + attack-sqli (+ attack-injection-php).
- Não deve casar: os outros 310 alertas (a maioria attack-protocol ou attack-lfi com score baixo).

Limiar 15 ficou entre o maior score sem injeção multi-família que vi (10) e o 28 do evento real.

## Consulta no Discover

```
waf.attack_types:"attack-rce" and waf.attack_types:"attack-sqli" and waf.anomaly_score >= 15
```

## Falso positivo

Endpoint legítimo que aceite texto livre contendo trechos de SQL e de comando (consulta salva, script admin, etc.). No laboratório não existe esse tráfego, então o risco não foi medido.

## Regra

```yaml
title: Injeção multi-família no ModSecurity (RCE + SQLi)
id: 3fab078e-84e1-40c6-9c63-6eec9856421a
status: experimental
description: Mesma requisição com indícios de RCE e SQLi e score de anomalia alto.
logsource:
  category: webserver
  product: modsecurity
detection:
  selection_familias:
    waf.attack_types|contains|all:
      - attack-rce
      - attack-sqli
  selection_score:
    waf.anomaly_score|gte: 15
  condition: selection_familias and selection_score
falsepositives:
  - Corpo legítimo com trechos de SQL e comando em campo de texto livre
level: low
tags:
  - attack.initial_access
  - attack.t1190
```
