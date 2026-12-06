"""Coverage Feasibility Audit + MVP Impact Analysis (dev). Giả định what-if, không phải kết quả vận hành."""
import json,glob,collections,sys
sys.path.insert(0,'.')
from src.tools.store import NormalizedStore
SP="work/ait_context"
def load(v): return {json.loads(l)['cluster_id']:json.loads(l) for l in open(glob.glob(f'{SP}/ctx/{v}/D-dev-all@*/predictions.jsonl')[0],encoding='utf-8')}
P={v:load(v) for v in ('none','cov','cov_dns','cov_mir3','cov_all','cov_all_dom')}
fam={c:x['family'] for c,x in P['none'].items()}
ok=lambda v:{c for c,x in P[v].items() if x['close_suggestion'] and x['route']!='suppression'}
n0,c,d,m,a,ad=(ok(v) for v in ('none','cov','cov_dns','cov_mir3','cov_all','cov_all_dom'))
FAM={'tls_noise','infra_noise','suricata_mixed'}
cand={x for x in P['none'] if fam[x] in FAM and P['none'][x]['route']!='suppression'}
group={}
for x in cand:
    if x in n0: group[x]='dang dong'
    elif x in c: group[x]='1 chi thieu coverage'
    elif x in d: group[x]='2 coverage + DNS resolver (miền hiện có)'
    elif x in m: group[x]='3 coverage + kho APT (3 kho)'
    elif x in a: group[x]='4 coverage + kho APT + DNS (can ca hai)'
    elif x in ad: group[x]='5 them dns_domain (hoan khoi MVP)'
    else: group[x]='6 con blocker khac'
print('Nhom phu thuoc (khong dem trung), 3 family:'); cnt=collections.Counter(group.values())
for k in sorted(cnt): print(f'  {k}: {cnt[k]}')
store=NormalizedStore('data/normalized','clusters/dev.jsonl')
def klass(a):
    r=str(a['rule']['id'])
    if r=='86601': return 'suricata'
    if r.startswith(('30','31')): return 'web'
    if r.startswith('5') or r=='2501': return 'auth/pam'
    if r.startswith('97') or r.startswith('9'): return 'mail'
    return 'host-khac'
from datetime import timedelta
import functools
@functools.lru_cache(None)
def ip_classes(sc,ip):
    lo,hi=store.collected_window(sc); hi=hi+timedelta(seconds=1)
    cl=set()
    for q in (store.alerts_from_source,store.alerts_to_destination):
        for a in q(sc,ip,lo,hi): cl.add(klass(a))
    return frozenset(cl)
res=collections.defaultdict(collections.Counter)
for x,g in group.items():
    if g in ('dang dong','6 con blocker khac'): continue
    cl=store.cluster(x); own=store.alerts_in_cluster(x)
    peers={a[f] for a in own for f in ('src_ip','dst_ip') if a.get(f)}
    u=set()
    for ip in peers: u|=ip_classes(cl['scenario'],ip)
    u.add('suricata')  # alert cua cum la Suricata
    key='+'.join(sorted(u))
    res[g][key]+=1
print('\nNguon quan sat quanh IP cua cum (ca scenario) theo nhom phu thuoc:')
for g in sorted(res):
    print(' ',g,sum(res[g].values()))
    for k,v in res[g].most_common(): print('     ',v,k)
tot=collections.Counter()
for g in res:
    for k,v in res[g].items(): tot[k]+=v
print('\nTong, theo tap nguon:'); 
for k,v in tot.most_common(): print('  ',v,k)
