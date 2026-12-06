import json,collections,yaml
REF="work/ait_context/ait_ref"
for sc in ('russellmitchell','shaw'):
    cfg=yaml.safe_load(open(f'{REF}/{sc}.yaml',encoding='utf-8'))
    ip2host={}; 
    for n,h in cfg.items():
        if 'attacker' in h.get('groups',[]): continue
        for ip in h.get('ipv4_addresses',[]): ip2host[ip]=h['hostname']
    dns=collections.Counter(); sigs=collections.Counter(); tot=0; mapped=collections.Counter()
    with open(f'data/ait_ads/{sc}_wazuh.json',encoding='utf-8') as f:
        for line in f:
            line=line.strip()
            if not line: continue
            try: d=json.loads(line)
            except Exception: continue
            tot+=1; x=d.get('data') or {}
            for k in ('src_ip','dest_ip'):
                if x.get(k): mapped[(k, x[k] in ip2host)]+=1
            sig=(x.get('alert') or {}).get('signature','')
            if 'DNS Query' in sig or x.get('event_type')=='dns' or (x.get('dns') or {}):
                q=((x.get('dns') or {}).get('rrname') or '')
                tld=q.rsplit('.',1)[-1] if q else ''
                dns[(sig[:60],ip2host.get(x.get('src_ip'),'?'+str(x.get('src_ip'))),ip2host.get(x.get('dest_ip'),'?'+str(x.get('dest_ip'))))]+=1
    print(f'\n== {sc}: {tot} alert; anh xa IP bang server_configs:',dict(mapped))
    for k,v in dns.most_common(12): print('  ',v,k)
