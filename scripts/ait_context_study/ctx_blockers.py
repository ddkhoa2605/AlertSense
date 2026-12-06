import json,collections,sys
sys.path.insert(0,'.')
from src.tools.store import NormalizedStore
from src.tools.base import ToolContext
from src.tools import related_alerts as ra
SP="work/ait_context"
rows=json.load(open(f'{SP}/ctx_classification.json'))
store=NormalizedStore('data/normalized','clusters/dev.jsonl')
pred={json.loads(l)['cluster_id']:json.loads(l) for l in open('result/D-dev-all@d866627/predictions.jsonl',encoding='utf-8')}
combo=collections.Counter(); apt_hosts=collections.Counter(); n=0; err=0
cls=collections.Counter(); 
from src.tools.blockers import DNS_TLD_SIGNATURES, APT_SIGNATURE, GA_SIGNATURES, PROTOCOL_ANOMALY_SIGNATURES
def kind(a):
    sig=a.get('suricata_signature') or ''; rid=str(a['rule']['id'])
    if sig in DNS_TLD_SIGNATURES: return 'DNS_TLD'
    if sig==APT_SIGNATURE: return 'APT_UA'
    if sig in GA_SIGNATURES: return 'GA_SUSPICIOUS'
    if sig in PROTOCOL_ANOMALY_SIGNATURES: return 'PROTOCOL_ANOMALY'
    if rid=='86601': return 'SURICATA_OTHER:'+sig[:40]
    return 'RULE_'+rid
for cid,g in rows.items():
    f=pred[cid]['family']
    if f not in('tls_noise','infra_noise') or g!='con blocker khac': continue
    c=store.cluster(cid); ctx=ToolContext(store=store,scenario=c['scenario'],split='dev')
    try: _,bl=ra._blockers_around_cluster({'cluster_id':cid,'from':c['first_ts'],'to':c['last_ts'],'margin':'6h'},ctx)
    except Exception as e: err+=1; continue
    if not bl: continue
    n+=1
    kinds=tuple(sorted({kind(a) for a in bl}))
    combo[(f,kinds)]+=1
print('cum tls/infra con blocker khac, co blocker o +-6h:',n,'loi truy van:',err)
for k,v in combo.most_common(18): print(' ',v,k)
