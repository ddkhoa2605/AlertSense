import json,collections,re,yaml
SP="work/ait_context"
txt=open(f'{SP}/ait_ref/moz_top500.yml',encoding='utf-8').read()
doms=set(re.findall(r'([a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)+)',txt.lower()))
def reg(n): p=n.lower().rstrip('.').split('.'); return '.'.join(p[-2:]) if len(p)>=2 else n
top={reg(d) for d in doms}
print('so ten mien trong moz_top500:',len(top))
for sc in ('russellmitchell','shaw'):
    c=collections.Counter()
    with open(f'data/ait_ads/{sc}_wazuh.json',encoding='utf-8') as f:
        for line in f:
            try: d=json.loads(line)
            except Exception: continue
            x=d.get('data') or {}; sig=(x.get('alert') or {}).get('signature','')
            if 'DNS Query' in sig and 'Suspicious' not in sig:
                qs=(x.get('dns') or {}).get('query') or []; q=(qs[0].get('rrname') if qs else '') or ''
                if q: c[(sig.split(' to ')[-1].split(' for ')[-1][:10],reg(q))]+=1
    tot=sum(c.values()); inl=sum(v for (s,r),v in c.items() if r in top)
    print(f'\n== {sc}: {tot} alert DNS TLD (khong .ga); {len(c)} mien dang ky; trong moz_top500: {inl} alert ({sum(1 for (s,r) in c if r in top)} mien)')
    for (s,r),v in c.most_common(10): print('  ',v,s,r,'| trong moz_top500' if r in top else '')
