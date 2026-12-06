import json,collections,yaml
SP="work/ait_context"
for sc in ('russellmitchell','shaw'):
    cfg=yaml.safe_load(open(f'{SP}/ait_ref/{sc}.yaml',encoding='utf-8'))
    ip2dir={ip:k for k,h in cfg.items() if 'attacker' not in h.get('groups',[]) for ip in h.get('ipv4_addresses',[])}
    lds=json.load(open(f'{SP}/lds_{sc}.json'))
    ads=collections.defaultdict(collections.Counter)
    with open(f'data/ait_ads/{sc}_wazuh.json',encoding='utf-8') as f:
        for line in f:
            try: d=json.loads(line)
            except Exception: continue
            if not d.get('location','').endswith('eve.json'): continue
            k=ip2dir.get((d.get('agent') or {}).get('ip'),'?'); ads[k][d['@timestamp'][:13]]+=1
    print(f'\n== {sc}')
    print(f"  {'sensor':16s} {'stats n':>8s} {'max gap s':>9s} {'gaps>120s':>9s} {'resets':>6s} {'LDS eve alert':>13s} {'ADS Wazuh':>9s} {'thieu':>6s} {'gio lech':>9s}  khoang stats")
    for h,r in sorted(lds.items()):
        s=r['stats']; e=r['eve']; a=ads.get(h,collections.Counter())
        la={k[:13]:v for k,v in e['alerts_per_hour'].items()}
        hrs=set(la)|set(a); diff=sum(1 for x in hrs if la.get(x,0)!=a.get(x,0))
        print(f"  {h:16s} {s['n']:8d} {s['max_gap_s']:9.0f} {s['n_gaps_gt_120s']:9d} {s['uptime_resets']:6d} {e['n_alert']:13d} {sum(a.values()):9d} {e['n_alert']-sum(a.values()):6d} {diff:4d}/{len(hrs):<4d}  {s['first']}..{s['last']}")

print('\n--- chi tinh trong cua so replay (replay_logs.py: russellmitchell 2022-01-21..01-25, shaw 2022-01-25..01-31) ---')
WIN={'russellmitchell':('2022-01-21T00','2022-01-25T00'),'shaw':('2022-01-25T00','2022-01-31T00')}
for sc in ('russellmitchell','shaw'):
    cfg=yaml.safe_load(open(f'{SP}/ait_ref/{sc}.yaml',encoding='utf-8'))
    ip2dir={ip:k for k,h in cfg.items() if 'attacker' not in h.get('groups',[]) for ip in h.get('ipv4_addresses',[])}
    lds=json.load(open(f'{SP}/lds_{sc}.json')); lo,hi=WIN[sc]
    ads=collections.defaultdict(collections.Counter)
    with open(f'data/ait_ads/{sc}_wazuh.json',encoding='utf-8') as f:
        for line in f:
            try: d=json.loads(line)
            except Exception: continue
            if d.get('location','').endswith('eve.json'): ads[ip2dir.get((d.get('agent') or {}).get('ip'),'?')][d['@timestamp'][:13]]+=1
    print('\n==',sc)
    for h,r in sorted(lds.items()):
        la={k[:13]:v for k,v in r['eve']['alerts_per_hour'].items() if lo<=k[:13]<hi}
        a={k:v for k,v in ads.get(h,{}).items() if lo<=k<hi}
        diff=[(k,la.get(k,0),a.get(k,0)) for k in sorted(set(la)|set(a)) if la.get(k,0)!=a.get(k,0)]
        print(f'  {h:16s} LDS trong cua so {sum(la.values()):6d} ADS {sum(a.values()):6d} thieu {sum(la.values())-sum(a.values()):5d} gio lech {len(diff)}',diff[:4])
