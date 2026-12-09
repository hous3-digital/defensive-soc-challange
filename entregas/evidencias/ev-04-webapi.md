# ev-04 – POST /cgi-bin/webapi (score 28)

request.id: 68d1855e7b1040a814a1dc6bc7bfa3fc

Access:
- 05/12 13:17:03 (horário exibido)
- source.ip 50.41.181.58
- POST /cgi-bin/webapi
- upstream.status 200, upstream.address 172.18.0.2:80
- response time ~6 ms
- sem User-Agent, Host numérico

WAF (mesmo request.id):
- engine_mode DetectionOnly
- anomaly_score 28
- attack_types: attack-protocol, attack-rce, attack-injection-php, attack-sqli
- rules.id (entre outras): 920350, 920320, 932235, 932250, 932260, 932220, 932236, 933160, 942100, 942120, 942370, 942430, 942520, 949110

Único evento no export com mais de uma família de injeção e o maior score.
