import gzip,json,collections
from datetime import datetime
def ts(s): return datetime.fromisoformat(s.replace('Z','+00:00'))
for sc,sens in (('russellmitchell',['HOST_CAB53070F95C','HOST_AAD2DB3C730E','HOST_8ADB3DBF165A']),('shaw',['HOST_60814BD7EBE3','HOST_E42ABE078386'])):
    rows=[json.loads(l) for l in gzip.open(f'data/normalized/{sc}.jsonl.gz','rt',encoding='utf-8')]
    for s in sens:
        t=sorted(ts(r['@timestamp']) for r in rows if r['host']==s and str(r['rule']['id'])=='86601')
        # tan suat theo gio trong ngay
        byh=collections.Counter(x.hour for x in t)
        gaps=[(a,(b-a).total_seconds()/60) for a,b in zip(t,t[1:]) if (b-a).total_seconds()>3600]
        print(f'\n{sc} {s}: {len(t)} alert; so alert theo gio UTC: '+' '.join(f'{h}:{byh.get(h,0)}' for h in range(24)))
        print('  khoang im >60 phut (bat dau, phut):',[(a.strftime('%d %H:%M'),round(g)) for a,g in gaps])
