import gzip,json,collections,statistics
from datetime import datetime,timedelta
def ts(s): return datetime.fromisoformat(s.replace('Z','+00:00'))
for sc in ('russellmitchell','shaw'):
    rows=[json.loads(l) for l in gzip.open(f'data/normalized/{sc}.jsonl.gz','rt',encoding='utf-8')]
    for r in rows: r['t']=ts(r['@timestamp'])
    rows.sort(key=lambda r:r['t'])
    lo,hi=rows[0]['t'],rows[-1]['t']
    print(f'\n=== {sc}: {len(rows)} alert, {lo} .. {hi} ({(hi-lo).total_seconds()/3600:.1f} h)')
    def gaps(rs):
        g=[(b['t']-a['t']).total_seconds() for a,b in zip(rs,rs[1:])]
        return g
    def summ(name,rs):
        if len(rs)<2: print(f'  {name}: {len(rs)} alert'); return
        g=sorted(gaps(rs)); n=len(g)
        q=lambda p:g[min(n-1,int(p*n))]
        print(f'  {name}: {len(rs)} alert, gap p50={q(.5):.0f}s p90={q(.9):.0f}s p99={q(.99):.0f}s max={g[-1]/60:.1f}min; gap>10m: {sum(x>600 for x in g)}, >1h: {sum(x>3600 for x in g)}, >6h: {sum(x>21600 for x in g)}')
    summ('toan bo',rows)
    by=collections.defaultdict(list)
    for r in rows: by[r['location']].append(r)
    print('  location:',{k:len(v) for k,v in sorted(by.items(),key=lambda kv:-len(kv[1]))[:12]})
    suri=[r for r in rows if str(r['rule']['id'])=='86601']
    summ('Suricata 86601 (moi cam bien)',suri)
    sb=collections.defaultdict(list)
    for r in suri: sb[r['host']].append(r)
    for h,v in sb.items(): summ(f'  cam bien {h}',v)
    hb=collections.defaultdict(list)
    for r in rows:
        if str(r['rule']['id'])!='86601': hb[r['host']].append(r)
    print('  so host khong-Suricata:',len(hb))
    for h,v in sorted(hb.items(),key=lambda kv:-len(kv[1]))[:8]: summ(f'  host {h}',v)
    # gio khong co alert
    hours=collections.Counter(r['t'].replace(minute=0,second=0,microsecond=0) for r in rows)
    span=int((hi-lo).total_seconds()//3600)+1
    allh=[lo.replace(minute=0,second=0,microsecond=0)+timedelta(hours=i) for i in range(span)]
    empty=[h for h in allh if hours[h]==0]
    print(f'  gio khong co alert nao: {len(empty)}/{span}', [h.strftime('%d %H') for h in empty[:15]])
    # tin hieu dinh ky: freshclam 52507 theo host
    fc=collections.defaultdict(list)
    for r in rows:
        if str(r['rule']['id'])=='52507': fc[r['host']].append(r)
    for h,v in fc.items():
        t=[x['t'] for x in v]; print(f'  freshclam {h}: {len(v)} alert, {t[0]}..{t[-1]}')
