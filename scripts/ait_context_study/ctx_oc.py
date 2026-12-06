import json,collections,yaml,re
REF="work/ait_context/ait_ref"
for sc in ('russellmitchell','shaw'):
    cfg=yaml.safe_load(open(f'{REF}/{sc}.yaml',encoding='utf-8'))
    ip2host={ip:h['hostname'] for h in cfg.values() if 'attacker' not in h.get('groups',[]) for ip in h.get('ipv4_addresses',[])}
    hosts=collections.Counter(); status=collections.Counter(); pat=collections.Counter(); tot=0
    with open(f'data/ait_ads/{sc}_wazuh.json',encoding='utf-8') as f:
        for line in f:
            line=line.strip()
            if not line: continue
            try: d=json.loads(line)
            except Exception: continue
            if str(d['rule']['id'])!='31101': continue
            tot+=1; x=d.get('data') or {}; url=x.get('url') or ''
            ag=ip2host.get((d.get('agent') or {}).get('ip'),'?')
            hosts[(ag,d.get('location','').split('/')[-1])]+=1
            m=re.match(r'^(/[^/?]*(?:/[^/?]*)?)',url); p=m.group(1) if m else url[:30]
            if 'preview=1' in url: p='PREVIEW:'+re.sub(r'/files/[^/]+/.*','/files/<user>/<...>',url.split('?')[0])
            pat[p]+=1
    print(f'\n== {sc}: {tot} alert 31101; host/log:',dict(hosts.most_common(5)))
    for k,v in pat.most_common(8): print('  ',v,k[:80])
