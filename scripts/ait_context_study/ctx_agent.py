import json,collections,yaml
REF="work/ait_context/ait_ref"
for sc in ('russellmitchell','shaw'):
    cfg=yaml.safe_load(open(f'{REF}/{sc}.yaml',encoding='utf-8'))
    ip2host={}
    for n,h in cfg.items():
        if 'attacker' in h.get('groups',[]): continue
        for ip in h.get('ipv4_addresses',[]): ip2host[ip]=h['hostname']
    sur=collections.Counter(); oth=collections.Counter(); names=collections.Counter()
    with open(f'data/ait_ads/{sc}_wazuh.json',encoding='utf-8') as f:
        for line in f:
            line=line.strip()
            if not line: continue
            try: d=json.loads(line)
            except Exception: continue
            ag=d.get('agent') or {}; names[ag.get('name')]+=1
            k=(ag.get('ip'),ip2host.get(ag.get('ip'),'KHONG-TRONG-CONFIG'))
            (sur if d.get('location','').endswith('eve.json') else oth)[k]+=1
    print(f'\n== {sc}: agent.name {dict(names)}')
    print(' Suricata (eve.json) theo agent.ip:',dict(sur.most_common()))
    print(' khong-Suricata theo agent.ip:',dict(oth.most_common(12)))
