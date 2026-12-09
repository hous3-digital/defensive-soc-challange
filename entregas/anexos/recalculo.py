#!/usr/bin/env python3
"""Recalcula os números do relatório a partir do export CSV do Discover e gera os
extratos mínimos de entregas/evidencias/ev-*.md.

Uso: python3 recalculo.py <export.csv> <pasta_evidencias>
Somente leitura sobre o CSV. Premissa declarada: horário exibido = UTC-3, logo UTC = exibido + 3 h.
Não imprime nem grava corpos, cabeçalhos completos ou query strings.
"""
import csv, io, json, sys, os, hashlib
import numpy as np, pandas as pd

CSV, OUT = sys.argv[1], sys.argv[2]
os.makedirs(OUT, exist_ok=True)
raw = open(CSV, newline='', encoding='utf-8-sig').read()
docs = [json.loads(r[1]) for r in list(csv.reader(io.StringIO(raw)))[1:]]
d = pd.DataFrame(docs)
d['utc'] = pd.to_datetime(d['@timestamp'].str.replace(' @ ', ' '), format='%b %d, %Y %H:%M:%S.%f') + pd.Timedelta(hours=3)
num = lambda s: pd.to_numeric(s.astype(str).str.replace(',', '', regex=False), errors='coerce')
for c in ['http.request.bytes', 'http.response.body.bytes', 'waf.anomaly_score']:
    d[c + '_n'] = num(d[c])
a = d[d['event.dataset'] == 'edge.access'].copy()
w = d[d['event.dataset'] == 'edge.waf'].copy()
rl = lambda v: json.loads(v) if isinstance(v, str) and v.startswith('[') else [v]
w['rl'] = w['waf.rules.id'].apply(rl)
SHA = hashlib.sha256(open(CSV, 'rb').read()).hexdigest()
HDR = (f"> Extrato mínimo e redigido do export `opensearch_export_2026-12-07.csv` (SHA-256 `{SHA[:16]}…`). "
       "Gerado offline por `entregas/anexos/recalculo.py`; **confirmar com captura do Discover** (consulta em `README.md`). "
       "Horários em UTC (exibido + 3 h, inferido). Sem corpos, cabeçalhos completos nem query strings.\n\n")
def md(df):
    return df.to_markdown(index=False) if len(df) else '(vazio)'
def save(name, title, body):
    open(os.path.join(OUT, name), 'w').write(f"# {title}\n\n{HDR}{body}\n")

# ---- ev-01 janela, fuso, contagens
idx = d.groupby('_index').agg(docs=('_id', 'size'), exibido_min=('@timestamp', 'first')).reset_index()
d['idx_date'] = pd.to_datetime(d['_index'].str[-10:], format='%Y.%m.%d')
lo = str((d['idx_date'] - (d['utc'] - pd.Timedelta(hours=3))).max()).replace('0 days ',''); hi = str((d['idx_date'] + pd.Timedelta(days=1) - (d['utc'] - pd.Timedelta(hours=3))).min()).replace('0 days ','')
body = (f"- Documentos: {len(d)} (access {len(a)}, waf {len(w)}); IDs únicos de requisição: {a['http.request.id'].nunique()}; IPs únicos: {a['source.ip'].nunique()}.\n"
        f"- Intervalo (UTC): {d.utc.min()} a {d.utc.max()}.\n"
        f"- Deslocamento compatível com a data de todos os índices diários (premissa: índice nomeado pela data UTC do `@timestamp`): entre {lo} e {hi}; o único valor inteiro é +3 h.\n\n"
        + md(d.groupby('_index').size().reset_index(name='documentos')))
save('ev-01-janela-fuso.md', 'ev-01: janela, fuso e contagens por índice', body)
print('ev-01', len(d), len(a), len(w), a['source.ip'].nunique(), lo, hi)

# ---- ev-02 / ev-03 rajada 172.233.178.66
IP = '172.233.178.66'
s = a[a['source.ip'] == IP].sort_values('utc'); b = s[s.utc >= '2026-12-07 08:12:00']
per = b[b['url.path'].notna()].groupby(b.utc.dt.strftime('%H:%M:%S')).size().reset_index(name='requisicoes')
body = (f"- Documentos da origem: {len(s)}; rajada: {len(b)} entre {b.utc.min()} e {b.utc.max()}; com caminho: {int(b['url.path'].notna().sum())}; caminhos distintos: {s['url.path'].nunique()}.\n"
        f"- Status: {s['http.response.status_code'].value_counts().to_dict()}; User-Agent únicos: {s['user_agent.original'].nunique()}; hostnames: {s['url.domain'].value_counts().to_dict()}.\n"
        f"- Intervalo de 30 min com o pico (08:00 a 08:30 UTC): {len(a[(a.utc >= '2026-12-07 08:00') & (a.utc < '2026-12-07 08:30')])} documentos; da origem: {len(s)}.\n\n"
        "Requisições com caminho, por segundo:\n\n" + md(per))
save('ev-02-rajada-172-233.md', 'ev-02: rajada de enumeração de 172.233.178.66 (edge.access)', body)
ws = w[w['source.ip'] == IP].merge(a[['http.request.id', 'url.path']].rename(columns={'url.path': 'path_access'}), on='http.request.id')
t = ws[['utc', 'http.request.method', 'path_access', 'waf.rules.id', 'waf.anomaly_score_n']].rename(columns={'path_access': 'url.path', 'waf.anomaly_score_n': 'score'}).sort_values('utc')
save('ev-03-rajada-waf.md', 'ev-03: alertas do WAF da mesma origem (edge.waf)', f"{len(ws)} alertas; dentro da rajada (a partir de 08:12:30): {int((ws.utc >= '2026-12-07 08:12:30').sum())}; Host numérico entre os documentos da origem: {int(s['url.domain'].str.match(r'^[0-9.]+$').sum())}.\n\n" + md(t))
print('rajada', len(s), len(b), s['url.path'].nunique(), len(ws))

# ---- ev-04 webapi
ev = w[w['rl'].apply(lambda r: '932235' in r)].iloc[0]; ac = a[a['http.request.id'] == ev['http.request.id']].iloc[0]
h = json.loads(ev['http.request.headers'])
rules = json.loads(ev['waf.rules.id']); msgs = json.loads(ev['waf.rules.message'])
body = (f"- `http.request.id`: `{ev['http.request.id']}` (presente nas duas fontes, 1 evento em cada).\n- Origem {ev['source.ip']}; {ev['http.request.method']} `{ev['url.path']}`; {ev['@timestamp']} exibido = {ev['utc']} UTC; sem `user_agent.original`; Host `{ac['url.domain']}`.\n"
        f"- Cabeçalhos presentes (nomes): {sorted(h.keys())}; content-type `{h.get('content-type')}`; content-length `{h.get('content-length')}`.\n"
        f"- NGINX: status {ac['http.response.status_code']}, upstream.status {ac['upstream.status']}, upstream.address {ac['upstream.address']}, response_time {ac['upstream.response_time']} s, request bytes {ac['http.request.bytes']}, response bytes {ac['http.response.body.bytes']}.\n"
        f"- WAF: engine {ev['waf.engine_mode']}, score {ev['waf.anomaly_score']}, ruleset {ev['waf.ruleset']}, status registrado {ev['http.response.status_code']}.\n\nRegras (id, mensagem):\n\n"
        + md(pd.DataFrame({'id': rules, 'mensagem': msgs})))
save('ev-04-webapi.md', 'ev-04: POST /cgi-bin/webapi (correlação por http.request.id)', body)

# ---- ev-05 949110
x = w[w['rl'].apply(lambda r: '949110' in r)].merge(a[['http.request.id', 'upstream.status', 'http.response.status_code']].rename(columns={'http.response.status_code': 'nginx_status'}), on='http.request.id', suffixes=('_w', ''))
t = x[['utc', 'source.ip', 'http.request.method', 'url.path', 'waf.anomaly_score_n', 'nginx_status', 'upstream.status']].rename(columns={'waf.anomaly_score_n': 'score'}).sort_values('utc')
body = (f"- Requisições com 949110: {len(x)}; IPs: {x['source.ip'].nunique()}; upstream.status (NGINX): {x['upstream.status'].value_counts().to_dict()}; scores: {x['waf.anomaly_score_n'].value_counts().sort_index().to_dict()}.\n"
        f"- engine_mode: {x['waf.engine_mode'].value_counts().to_dict()}; GET / entre elas: {int((x['url.path'] == '/').sum())}.\n"
        f"- Dos {len(w)} alertas: {int(w['http.request.id'].isin(a[a['http.response.status_code'] == '200']['http.request.id']).sum())} com 200 no NGINX; divergência de status WAF x NGINX: "
        f"{int((w.merge(a[['http.request.id', 'http.response.status_code']], on='http.request.id', suffixes=('_w', '_a')).pipe(lambda m: m['http.response.status_code_w'] != m['http.response.status_code_a'])).sum())}.\n\n" + md(t))
save('ev-05-waf-949110.md', 'ev-05: requisições acima do limiar de anomalia (949110)', body)
print('949110', len(x), x['source.ip'].nunique(), x['upstream.status'].value_counts().to_dict())

# ---- ev-06 930130 + POST /
h30 = w[w['rl'].apply(lambda r: '930130' in r)].merge(a[['http.request.id', 'upstream.status']], on='http.request.id', suffixes=('_w', ''))
t = h30[['utc', 'source.ip', 'http.request.method', 'url.path', 'upstream.status']].sort_values('utc')
pp = a[(a['http.request.method'] == 'POST') & (a['url.path'] == '/')].sort_values('utc')
env = a[a['url.path'] == '/.env']
rows = []
for _, r in pp.iterrows():
    dt = (env['utc'] - r['utc']).dt.total_seconds(); i = dt.abs().idxmin()
    rows.append({'POST_utc': r['utc'], 'POST_ip': r['source.ip'], 'bytes': r['http.request.bytes'], 'env_ip': env.loc[i, 'source.ip'], 'delta_s': int(dt[i])})
body = (f"- 930130: {len(h30)} requisições, {h30['source.ip'].nunique()} IPs; caminhos: {h30['url.path'].value_counts().to_dict()}.\n"
        f"- User-Agent Chrome/116.0.5845.140 no export inteiro: {int(a['user_agent.original'].fillna('').str.contains('Chrome/116.0.5845.140').sum())} documentos (apenas em /.env e POST /).\n\n" + md(t)
        + f"\n\n`POST /` ({len(pp)} eventos, IPs únicos {pp['source.ip'].nunique()}, bytes {pp['http.request.bytes'].unique().tolist()}) e o `GET /.env` mais próximo:\n\n" + md(pd.DataFrame(rows)))
save('ev-06-arquivos-sensiveis.md', 'ev-06: sondagem de arquivos sensíveis e pares POST / com GET /.env', body)
print('930130', len(h30), h30['source.ip'].nunique(), 'POST/', len(pp), max(abs(r['delta_s']) for r in rows))

# ---- ev-07 191.232.196.36
o = a[a['source.ip'] == '191.232.196.36'].sort_values('utc'); wo = w[w['source.ip'] == '191.232.196.36']
body = (f"- Requisições: {len(o)} entre {o.utc.min()} e {o.utc.max()}; caminhos distintos: {o['url.path'].nunique()}; terminam em .php: {int(o['url.path'].str.endswith('.php').sum())}; sem User-Agent: {int(o['user_agent.original'].isna().sum())}.\n"
        f"- Status {o['http.response.status_code'].value_counts().to_dict()}; upstream {o['upstream.status'].value_counts().to_dict()}; alertas WAF: {len(wo)} ({wo['waf.rules.id'].value_counts().to_dict()}); outros eventos da origem no export: 0.\n\n"
        "Amostra de 15 caminhos (de 88):\n\n" + md(o[['utc', 'url.path']].sample(15, random_state=1).sort_values('utc')))
save('ev-07-rajada-php.md', 'ev-07: rajada de nomes .php sem User-Agent (191.232.196.36)', body)
print('191.x', len(o), o['url.path'].nunique(), len(wo))

# ---- ev-08 scanners e 400
f = a[a['http.response.status_code'] == '400']
z = a['user_agent.original'].fillna('')
r913 = set(w[w['rl'].apply(lambda r: '913100' in r)]['http.request.id'])
sc = pd.DataFrame([{'UA contém': k, 'documentos': int(z.str.contains(k, case=False).sum()), 'IPs': a[z.str.contains(k, case=False)]['source.ip'].nunique(),
                    'com 913100': int(a[z.str.contains(k, case=False)]['http.request.id'].isin(r913).sum())} for k in ['zgrab', 'Censys', 'Infrawatch', 'Palo Alto']])
valid_ips = set(a[a['url.path'].notna()]['source.ip'])
body = (f"- Respostas 400: {len(f)}; IPs: {f['source.ip'].nunique()}; sem método/caminho/UA/versão: {int(f['http.request.method'].isna().sum())}/{int(f['url.path'].isna().sum())}/{int(f['user_agent.original'].isna().sum())}/{int(f['http.version'].isna().sum())}; request bytes {f['http.request.bytes'].value_counts().to_dict()}; Host {f['url.domain'].value_counts().to_dict()}; alertas WAF correspondentes: {int(w['http.request.id'].isin(f['http.request.id']).sum())}; IPs que também enviaram requisição válida: {len(set(f['source.ip']) & valid_ips)}.\n\n" + md(sc))
save('ev-08-scanners-400.md', 'ev-08: scanners declarados x regra 913100, e respostas 400', body)
print('400', len(f), f['source.ip'].nunique(), sc.to_dict('records'))

# ---- ev-09 tamanho das respostas
ok = a[a['http.response.status_code'] == '200'].copy()
ok['diff'] = ok['http.response.body.bytes_n'] - ok['http.request.bytes_n']
r = np.corrcoef(ok['http.request.bytes_n'], ok['http.response.body.bytes_n'])[0, 1]
rows = [{'caminho': p, 'n': int((ok['url.path'] == p).sum()), 'diff_mediana': float(ok[ok['url.path'] == p]['diff'].median()), 'diff_min': float(ok[ok['url.path'] == p]['diff'].min()), 'diff_max': float(ok[ok['url.path'] == p]['diff'].max())} for p in ['/', '/.env', '/admin/config.php', '/config.json', '/health']]
body = (f"- n = {len(ok)} respostas 200 (sem nulos); correlação de Pearson entre `http.request.bytes` e `http.response.body.bytes` = {r:.4f}; diferença (resposta − requisição) exatamente 214: {int((ok['diff'] == 214).sum())}; valores distintos de diferença: {ok['diff'].nunique()}.\n"
        "- Contra-exemplo: `/health` com resposta de 0 byte.\n- **Hipótese, não fato:** o corpo da resposta não é registrado.\n\n" + md(pd.DataFrame(rows)))
save('ev-09-tamanho-respostas.md', 'ev-09: tamanho das respostas 200 x tamanho das requisições', body)
print('200s', len(ok), round(r, 4), int((ok['diff'] == 214).sum()), ok['diff'].nunique())
