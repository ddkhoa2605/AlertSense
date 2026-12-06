import json,collections,yaml,re
REF="work/ait_context/ait_ref"
for sc in ('russellmitchell','shaw'):
    cfg=yaml.safe_load(open(f'{REF}/{sc}.yaml',encoding='utf-8'))
    ip2host={}
    for n,h in cfg.items():
        if 'attacker' in h.get('groups',[]): continue
        for ip in h.get('ipv4_addresses',[]): ip2host[ip]=h['hostname']
    rows=collections.Counter(); first={}
    n_apt=0
    with open(f'data/ait_ads/{sc}_wazuh.json',encoding='utf-8') as f:
        for line in f:
            line=line.strip()
            if not line: continue
            try: d=json.loads(line)
            except Exception: continue
            x=d.get('data') or {}
            sig=(x.get('alert') or {}).get('signature','')
            if 'APT User-Agent' not in sig: continue
            n_apt+=1
            h=x.get('http') or {}
            key=(ip2host.get(x.get('src_ip'),x.get('src_ip')), h.get('hostname'), x.get('dest_ip'), (h.get('url') or '')[:40] if 'launchpad' in (h.get('hostname') or '') else '')
            rows[key]+=1; first.setdefault(key,d['@timestamp'][:10])
    print(f'\n== {sc}: {n_apt} alert APT UA; {len(rows)} to hop (src, Host header, dst_ip, path-neu-launchpad)')
    for k,v in rows.most_common(40): print('  ',v,k)
