# Evidências

Os arquivos `ev-*.md` são extratos mínimos (redigidos) derivados do export e das consultas reexecutadas no Discover em 08/12.

Capturas de tela do Discover e do dashboard *SOC · Edge Overview* devem ser colocadas nesta pasta ou em `entregas/anexos/` com nomes claros (ex.: `discover-172-233.png`, `discover-949110.png`, `discover-api-events-inexistente.png`).

Nenhum corpo de request, cookie, token ou export completo foi incluído.

## Consultas confirmadas no Discover (08/12)

| Tema | Index pattern | Filtro / consulta | Resultado observado |
|------|---------------|-------------------|---------------------|
| Eventos da API | `soc-api-events-*` | — | índice inexistente |
| Rajada 172.233 | `soc-edge-waf-*` | `source.ip:"172.233.178.66"` | 9 alertas |
| Anomaly score | `soc-edge-waf-*` | `waf.rules.id:"949110"` | dezenas de hits |
| Paths sensíveis | `soc-edge-waf-*` / access | paths `/.env` etc. | hits confirmados |
| Rajada .php | `soc-edge-waf-*` | IP 191.232.196.36 + `*.php` | hits confirmados |
| zgrab | `soc-edge-waf-*` | UA *zgrab* | hits + regra de scanner |
