import json,collections,yaml
REF="work/ait_context/ait_ref"
for sc in ('russellmitchell','shaw'):
    cfg=yaml.safe_load(open(f'{REF}/{sc}.yaml',encoding='utf-8'))
    servers=sorted(h['hostname'] for h in cfg.values() if 'servers' in h.get('groups',[]))
    sens=collections.Counter(); ex=None; others=collections.Counter()
    with open(f'data/ait_ads/{sc}_wazuh.json',encoding='utf-8') as f:
        for line in f:
            line=line.strip()
            if not line: continue
            try: d=json.loads(line)
            except Exception: continue
            loc=d.get('location','')
            if loc.endswith('eve.json'):
                x=d.get('data') or {}
                if ex is None: ex={k:(v if not isinstance(v,(dict,list)) else '...') for k,v in x.items()}
                sens[(d.get('predecoder') or {}).get('hostname') or (x.get('host')) or '?']+=1
            else:
                others[(d.get('predecoder') or {}).get('hostname','?')]+=1
    print(f'\n== {sc}: nhom servers theo config (chay Suricata theo group_vars/servers): {servers}')
    print('  hostname cua alert eve.json (predecoder/data):',dict(sens.most_common(10)))
    print('  hostname alert khong-Suricata (predecoder):',dict(others.most_common(10)))
    print('  vi du truong data eve.json:',list(ex.keys())[:25])
