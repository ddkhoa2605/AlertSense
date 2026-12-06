import json,collections
from datetime import datetime
PAIRS=[('/var/log/suricata/eve.json','/var/log/suricata/fast.log'),('/var/log/mail.log','/var/log/mail.info')]
for sc in ('russellmitchell','shaw'):
    per=collections.defaultdict(lambda: collections.defaultdict(collections.Counter))  # loc -> hour -> rule -> n
    tot=collections.Counter()
    with open(f'data/ait_ads/{sc}_wazuh.json',encoding='utf-8') as f:
        for line in f:
            line=line.strip()
            if not line: continue
            try: d=json.loads(line)
            except Exception: continue
            loc=d.get('location'); h=d['@timestamp'][:13]; r=str(d['rule']['id'])
            per[loc][h][r]+=1; tot[loc]+=1
    print(f'\n== {sc}: so alert theo location (dau):',tot.most_common(12))
    for a,b in PAIRS:
        hours=sorted(set(per[a])|set(per[b]))
        diff=[]; 
        for h in hours:
            ca,cb=per[a][h],per[b][h]
            if ca!=cb: diff.append((h,{k:(ca[k],cb[k]) for k in set(ca)|set(cb) if ca[k]!=cb[k]}))
        print(f'  {a} ({tot[a]}) vs {b} ({tot[b]}): so gio lech {len(diff)}/{len(hours)}',diff[:8])
