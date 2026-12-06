"""Đọc stats.log và eve.json của cảm biến Suricata gốc trong AIT-LDS (CHỈ scenario dev, chỉ thư mục gather/<host>/logs/suricata)."""
import io,sys,json,re,urllib.request,zipfile,collections,datetime as dt
BLOCK=8*1024*1024
class HTTPRange(io.RawIOBase):
    def __init__(s,url):
        s.url=url; s.pos=0; r=urllib.request.urlopen(urllib.request.Request(url,method='HEAD'),timeout=60); s.size=int(r.headers['Content-Length']); s.cache={}
    def seekable(s): return True
    def readable(s): return True
    def tell(s): return s.pos
    def seek(s,off,whence=0):
        s.pos= off if whence==0 else s.pos+off if whence==1 else s.size+off; return s.pos
    def _block(s,i):
        if i not in s.cache:
            if len(s.cache)>6: s.cache.pop(next(iter(s.cache)))
            a=i*BLOCK; b=min(s.size,a+BLOCK)-1
            for t in range(4):
                try: s.cache[i]=urllib.request.urlopen(urllib.request.Request(s.url,headers={'Range':f'bytes={a}-{b}'}),timeout=180).read(); break
                except Exception as e:
                    if t==3: raise
        return s.cache[i]
    def read(s,n=-1):
        if n<0 or s.pos+n>s.size: n=s.size-s.pos
        out=[]
        while n>0:
            i,o=divmod(s.pos,BLOCK); blk=s._block(i); chunk=blk[o:o+n]
            if not chunk: break
            out.append(chunk); s.pos+=len(chunk); n-=len(chunk)
        return b''.join(out)
    def readinto(s,b):
        d=s.read(len(b)); b[:len(d)]=d; return len(d)
sc=sys.argv[1]; out=sys.argv[2]
z=zipfile.ZipFile(HTTPRange(f'https://zenodo.org/records/5789064/files/{sc}.zip?download=1'))
names=[i.filename for i in z.infolist()]
hosts=sorted({n.split('/')[1] for n in names if re.match(r'gather/[^/]+/logs/suricata/stats\.log$',n)})
res={}
DATE=re.compile(r'^Date: (\d+)/(\d+)/(\d+) -- (\d+):(\d+):(\d+) \(uptime: (\d+)d, (\d+)h (\d+)m (\d+)s\)')
for h in hosts:
    r={}
    ts=[]
    with z.open(f'gather/{h}/logs/suricata/stats.log') as f:
        for raw in io.TextIOWrapper(f,encoding='utf-8',errors='replace'):
            m=DATE.match(raw)
            if m:
                mo,d,y,H,M,S,ud,uh,um,us=map(int,m.groups())
                ts.append((dt.datetime(y,mo,d,H,M,S),ud*86400+uh*3600+um*60+us))
    gaps=[(b[0]-a[0]).total_seconds() for a,b in zip(ts,ts[1:])]
    resets=sum(1 for a,b in zip(ts,ts[1:]) if b[1]<a[1])
    big=[(a[0].isoformat(),(b[0]-a[0]).total_seconds()) for a,b in zip(ts,ts[1:]) if (b[0]-a[0]).total_seconds()>120]
    r['stats']={'n':len(ts),'first':ts[0][0].isoformat() if ts else None,'last':ts[-1][0].isoformat() if ts else None,
                'median_gap_s':sorted(gaps)[len(gaps)//2] if gaps else None,'max_gap_s':max(gaps) if gaps else None,'gaps_gt_120s':big[:30],'n_gaps_gt_120s':len(big),'uptime_resets':resets}
    hour=collections.Counter(); types=collections.Counter(); sigs=collections.Counter()
    with z.open(f'gather/{h}/logs/suricata/eve.json') as f:
        for raw in io.TextIOWrapper(f,encoding='utf-8',errors='replace'):
            try: d=json.loads(raw)
            except Exception: continue
            et=d.get('event_type'); types[et]+=1
            if et=='alert':
                hour[d['timestamp'][:13]]+=1; sigs[(d.get('alert') or {}).get('signature')]+=1
    r['eve']={'event_types':dict(types),'alerts_per_hour':dict(hour),'n_alert':sum(hour.values()),'top_sigs':sigs.most_common(5)}
    res[h]=r; print(sc,h,r['stats']['n'],r['stats']['max_gap_s'],r['stats']['n_gaps_gt_120s'],dict(types),flush=True)
json.dump(res,open(f'{out}/lds_{sc}.json','w'))
