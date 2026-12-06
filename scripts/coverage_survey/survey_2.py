import gzip,json,collections,csv,bisect
from datetime import datetime,timedelta
def ts(s): return datetime.fromisoformat(s.replace('Z','+00:00'))
pred={}
for l in open('result/D-dev-all@d866627/predictions.jsonl',encoding='utf-8'):
    r=json.loads(l); pred[r['cluster_id']]=r
lab={r['cluster_id']:r['primary_label'] for r in csv.DictReader(open('labels/dev/l1.csv',encoding='utf-8-sig'))}
cl={}
for l in open('clusters/dev.jsonl',encoding='utf-8'):
    c=json.loads(l); cl[c['cluster_id']]=c
data={}
for sc in ('russellmitchell','shaw'):
    rows=[json.loads(l) for l in gzip.open(f'data/normalized/{sc}.jsonl.gz','rt',encoding='utf-8')]
    for r in rows: r['t']=ts(r['@timestamp'])
    rows.sort(key=lambda r:r['t']); data[sc]=rows
class S:  # chi muc thoi gian
    def __init__(s,rows): s.rows=rows; s.t=[r['t'] for r in rows]
    def between(s,a,b): return s.rows[bisect.bisect_left(s.t,a):bisect.bisect_left(s.t,b)]
idx={sc:{'all':S(rows)} for sc,rows in data.items()}
for sc,rows in data.items():
    by=collections.defaultdict(list)
    for r in rows: by[r['host']].append(r)
    idx[sc]['host']={h:S(v) for h,v in by.items()}
    # tim host nhip tim: freshclam ~moi gio
    hb={}
    for h,v in by.items():
        t=[r['t'] for r in v if str(r['rule']['id'])=='52507']
        if len(t)>=50:
            g=sorted((b-a).total_seconds() for a,b in zip(t,t[1:])); hb[h]=(len(t),g[len(g)//2])
    idx[sc]['hb']=hb; print(sc,'host nhip tim (so alert, gap trung vi s):',hb)
def maxgap(rs,a,b):
    pts=[a]+[r['t'] for r in rs]+[b]
    return max((y-x).total_seconds() for x,y in zip(pts,pts[1:]))
def feats(c,margin):
    sc=c['scenario']; I=idx[sc]; lo,hi=ts(c['first_ts'])-margin,ts(c['last_ts'])+margin
    dlo,dhi=data[sc][0]['t'],data[sc][-1]['t']
    f={}
    f['edge']=lo<dlo or hi>dhi
    a,b=max(lo,dlo),min(hi,dhi)
    f['glob_gap']=maxgap(I['all'].between(a,b),a,b)/60
    hosts={r['host'] for r in (data[sc][0:0])}
    docs=set(c['doc_ids'])
    sens={d for d in set()}
    return f,I,a,b
res=[]
for cid,p in pred.items():
    if p['family']!='tls_noise': continue
    c=cl[cid]; sc=c['scenario']
    for name,margin in (('T1_6h',timedelta(hours=6)),('T2_10m',timedelta(minutes=10))):
        f,I,a,b=feats(c,margin)
        # nhip tim: host nao co nhip tim thi gap lon nhat trong cua so
        hbg={h:maxgap(I['host'][h].between(a,b),a,b)/60 for h in I['hb']}
        f['hb_max_gap']=max(hbg.values()) if hbg else None
        f['hb_dead']=[h for h,g in hbg.items() if g>130]  # nhip ~60 phut: >130 phut = mat nhip
        # cam bien cua cum: host cua alert dau tien
        sensor=c['key']['host']
        sg=maxgap([r for r in I['host'][sensor].between(a,b) if str(r['rule']['id'])=='86601'],a,b)/60 if sensor in I['host'] else None
        f['sensor']=sensor; f['sensor_gap']=sg
        res.append((cid,name,p['close_suggestion'],lab.get(cid,'-'),f))
import statistics
for name in ('T1_6h','T2_10m'):
    R=[x for x in res if x[1]==name]; C=[x for x in R if x[2]]
    print(f'\n## {name}: {len(R)} cum tls_noise, {len(C)} dang goi y dong')
    for tag,S_ in (('tat ca',R),('dang dong',C)):
        print(f'  [{tag}] cua so vuot khoang du lieu: {sum(x[4]["edge"] for x in S_)}')
        for th in (30,60,120):
            print(f'    khoang trong lien tuc toan bo alert > {th} phut: {sum(x[4]["glob_gap"]>th for x in S_)}')
        print(f'    mat nhip tim (>130 phut): {sum(bool(x[4]["hb_dead"]) for x in S_)}; hb_max_gap p50/max: {statistics.median([x[4]["hb_max_gap"] for x in S_ if x[4]["hb_max_gap"] is not None]):.0f}/{max(x[4]["hb_max_gap"] for x in S_ if x[4]["hb_max_gap"] is not None):.0f} phut')
        for th in (30,60,120,360):
            print(f'    cam bien cua cum im lang (gap Suricata cua cam bien) > {th} phut: {sum((x[4]["sensor_gap"] or 0)>th for x in S_)}')
    print('  nhan cua cum tls_noise:',collections.Counter(x[3] for x in R))
json.dump([(a,b,c,d,{k:v for k,v in e.items()}) for a,b,c,d,e in res],open('cov2.json','w'),default=str) if False else None
