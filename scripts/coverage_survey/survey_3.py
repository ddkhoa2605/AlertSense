import gzip,json,collections,csv,bisect
from datetime import datetime,timedelta
def ts(s): return datetime.fromisoformat(s.replace('Z','+00:00'))
pred={json.loads(l)['cluster_id']:json.loads(l) for l in open('result/D-dev-all@d866627/predictions.jsonl',encoding='utf-8')}
cl={json.loads(l)['cluster_id']:json.loads(l) for l in open('clusters/dev.jsonl',encoding='utf-8')}
cm=collections.defaultdict(dict)
for r in csv.DictReader(open('data/private/cmdb_hosts_dev.csv',encoding='utf-8-sig')):
    cm[r.get('scenario_scope') or r.get('scenario')][r.get('host')]=r
print({k:len(v) for k,v in cm.items()}); 
rows_by={}
for sc in ('russellmitchell','shaw'):
    rows=[json.loads(l) for l in gzip.open(f'data/normalized/{sc}.jsonl.gz','rt',encoding='utf-8')]
    docs={r['doc_id']:r for r in rows}
    ip_obs=collections.defaultdict(lambda: collections.Counter())  # ip -> nguon quan sat (host,loai)
    for r in rows:
        kind='suri' if str(r['rule']['id'])=='86601' else 'host'
        for f in('src_ip','dst_ip'):
            if r.get(f): ip_obs[r[f]][(r['host'],kind)]+=1
    host_nonsuri={r['host'] for r in rows if str(r['rule']['id'])!='86601'}
    rows_by[sc]=(docs,ip_obs,host_nonsuri)
out=collections.defaultdict(collections.Counter)
for cid,p in pred.items():
    if p['family']!='tls_noise': continue
    c=cl[cid]; docs,ip_obs,hn=rows_by[c['scenario']]
    own=[docs[d] for d in c['doc_ids']]
    peers={a[f] for a in own for f in('src_ip','dst_ip') if a.get(f)}
    sensors={a['host'] for a in own}
    grp='dong' if p['close_suggestion'] else 'giu'
    out[grp]['cum']+=1
    out[grp]['thieu_phia_ip']+=any(not a.get('src_ip') or not a.get('dst_ip') for a in own)
    # peer co nguon quan sat nao ngoai Suricata (agent host ghi alert cho ip nay)?
    nonsuri=0; only_suri=0; internal_by_cmdb=0
    for ip in peers:
        obs=ip_obs[ip]
        has_host=any(k=='host' for (_,k) in obs)
        nonsuri+=has_host; only_suri+= (not has_host)
    out[grp]['peer_tong']+=len(peers); out[grp]['peer_co_log_host']+=nonsuri; out[grp]['peer_chi_Suricata_thay']+=only_suri
    out[grp]['cum_moi_peer_chi_Suricata']+= (nonsuri==0)
    out[grp]['so_cam_bien']+=len(sensors)
    out[grp]['cam_bien_co_log_khac(host agent)']+=sum(s in hn for s in sensors)
for g,v in out.items(): print(g,dict(v))
