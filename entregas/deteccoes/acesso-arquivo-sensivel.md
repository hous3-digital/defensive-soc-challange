# Detecção

## Comportamento

Qualquer pedido a /.env, /.env.local ou a caminho dentro de /.git/. Serve para pegar quem está caçando segredo ou repositório exposto. De propósito ignora outros paths de config que podem ser rota legítima da API (/config.json, /phpinfo.php, /admin/config.php). Também não olha o status da resposta – 200 sozinho não prova que o arquivo existe.

## Telemetria

- Index pattern: soc-edge-access-*
- event.dataset: edge.access
- Campos: url.path (principal); source.ip, http.response.status_code, upstream.status, user_agent.original para triagem
- Fuso: UTC (horário do @timestamp)
- Observação: url.path vem sem query string. Tipo do campo (keyword vs text) não foi confirmado no index pattern; se for text o wildcard pode se comportar diferente.

## Teste no laboratório

- Deve casar: as 14 requisições de /.env (12), /.env.local (1) e /.git/config (1) entre 05/12 e 06/12.
- Não deve casar: GET / e GET /robots.txt normais; também não deve casar /phpinfo.php, /config.json, /admin/config.php (deixei de fora de propósito).

## Consulta no Discover

Index pattern soc-edge-access-*:

```
url.path:(/.env or /.env.local or /.git/*)
```

(ajustar conforme o tipo do campo)

## Falso positivo

Varredura autorizada da própria equipe pedindo /.env para checar exposição. No laboratório todos os 14 hits parecem sondagem externa.

## Regra

```yaml
title: Requisição a arquivo sensível (.env / .git)
id: a20360e6-163a-48d6-a880-a34f285912ea
status: experimental
description: Pedido a caminhos que expõem segredo ou histórico de repositório.
logsource:
  category: webserver
  product: nginx
detection:
  selection_env:
    url.path|endswith:
      - '/.env'
      - '/.env.local'
  selection_git:
    url.path|contains: '/.git/'
  condition: selection_env or selection_git
falsepositives:
  - Varredura autorizada da equipe pedindo /.env
level: low
tags:
  - attack.reconnaissance
  - attack.t1595
```
