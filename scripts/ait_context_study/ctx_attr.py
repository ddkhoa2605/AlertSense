import json,glob,csv,collections,itertools
SP="work/ait_context"
L={r['cluster_id']:r['primary_label'] for r in csv.DictReader(open('labels/dev/l1.csv',encoding='utf-8-sig'))}
def load(v): return {json.loads(l)['cluster_id']:json.loads(l) for l in open(glob.glob(f'{SP}/ctx/{v}/D-dev-all@*/predictions.jsonl')[0],encoding='utf-8')}
V=['none','cov','cov_can','cov_oisf','cov_ond','cov_mir2','cov_mir3','cov_dns','cov_all']
P={v:load(v) for v in V}
nonsup={c for c,x in P['none'].items() if x['route']!='suppression'}
closed={v:{c for c,x in P[v].items() if x['close_suggestion']}&nonsup for v in V}
fam={c:x['family'] for c,x in P['none'].items()}
base=closed['cov']
print('Dong them so voi cov (da co coverage), moi context le (khong dem trung giua cac dong):')
for v,name in (('cov_can','canonical_ubuntu'),('cov_oisf','oisf_suricata_ppa'),('cov_ond','ondrej_php (moi)'),('cov_mir2','canonical+oisf'),('cov_mir3','canonical+oisf+ondrej'),('cov_dns','DNS (domain yahoo_oath + resolver)'),('cov_all','tat ca')):
    add=closed[v]-base
    m=dict(NE=sum(P[v][c]['label']=='NEEDS_EVIDENCE' for c in P[v] if L.get(c) in('MALICIOUS','BENIGN')))
    print(f'  {name:36s} +{len(add):4d}  {dict(collections.Counter(fam[c] for c in add))}  NE co nhan={m["NE"]}')
A={k:closed[v]-base for k,v in (('can','cov_can'),('oisf','cov_oisf'),('ond','cov_ond'),('dns','cov_dns'))}
allc=closed['cov_all']-base
print('\nPhan ra theo tap context can thiet (moi cum dung mot o):')
need=collections.Counter()
for c in allc:
    s=tuple(k for k in A if c in A[k])
    need[s if s else ('chi khi ket hop',)]+=1
for k,v in need.most_common(): print('  ',v,k)
print('  tong',sum(need.values()),'= cov_all - cov:',len(allc))
# phu thuoc: cum can ca mirror lan dns
both=[c for c in allc if c not in A['dns'] and c not in A['can'] and c not in A['oisf'] and c not in A['ond']]
print('\nCum chi dong khi ket hop (khong co context le nao du):',len(both),dict(collections.Counter(fam[c] for c in both)))
mir=closed['cov_mir3']-base; dns=closed['cov_dns']-base
print('  trong do dong duoc voi mirrors (3) mot minh:',len(mir&set(both)),'; voi dns mot minh:',len(dns&set(both)))
print('  can mirror VA dns:',len([c for c in both if c not in mir and c not in dns]))
