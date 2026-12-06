import json,collections
for sc in ('russellmitchell','shaw'):
    per=collections.defaultdict(collections.Counter)
    with open(f'data/ait_ads/{sc}_wazuh.json',encoding='utf-8') as f:
        for line in f:
            line=line.strip()
            if not line: continue
            try: d=json.loads(line)
            except Exception: continue
            per[d.get('location')][d['@timestamp'][:13]]+=1
    for a,b in (('/var/log/suricata/eve.json','/var/log/suricata/fast.log'),('/var/log/mail.log','/var/log/mail.info')):
        hours=sorted(set(per[a])|set(per[b])); diff=[(h,per[a][h],per[b][h]) for h in hours if per[a][h]!=per[b][h]]
        print(sc,a.split('/')[-1],'vs',b.split('/')[-1],f': tong {sum(per[a].values())} vs {sum(per[b].values())}; gio lech {len(diff)}/{len(hours)}',diff[:12])
