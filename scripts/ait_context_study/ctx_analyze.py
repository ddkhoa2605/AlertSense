import json,glob,csv,collections,yaml,itertools
SP="work/ait_context"
L={r['cluster_id']:r['primary_label'] for r in csv.DictReader(open('labels/dev/l1.csv',encoding='utf-8-sig'))}
V=['none','cov','mir2','mir3','dns','cov_mir2','cov_mir3','cov_dns','cov_all']
P={}
for v in V:
    f=glob.glob(f'{SP}/ctx/{v}/D-dev-all@*/predictions.jsonl')[0]
    P[v]={json.loads(l)['cluster_id']:json.loads(l) for l in open(f,encoding='utf-8')}
base={json.loads(l)['cluster_id']:json.loads(l) for l in open('result/D-dev-all@d866627/predictions.jsonl',encoding='utf-8')}
def metrics(p):
    lab=[c for c in p if L.get(c) in('MALICIOUS','BENIGN')]
    mal=[c for c in lab if L[c]=='MALICIOUS']; ben=[c for c in lab if L[c]=='BENIGN']
    return dict(NE=sum(p[c]['label']=='NEEDS_EVIDENCE' for c in lab),benign_close=sum(bool(p[c]['close_suggestion']) for c in ben),TP=f"{sum(p[c]['label']=='TP' for c in mal)}/{len(mal)}",
        attack_close=sum(bool(p[c]['close_suggestion']) for c in mal),FP=sum(p[c]['label']=='TP' for c in ben),n_close_all=sum(bool(p[c]['close_suggestion']) for c in p))
print('R0 d866627 (CMDB v1 bi bo qua):',metrics(base))
for v in V: print(f'{v:9s}',metrics(P[v]))
closed={v:{c for c,x in P[v].items() if x['close_suggestion']} for v in V}
fam={c:x['family'] for c,x in P['none'].items()}
nonsup={c for c in P['none'] if P['none'][c]['route']!='suppression'}
def d(v,w='none'): return closed[v]-closed[w]
print('\nCum duoc mo them so voi none (khong tinh suppression):')
for v in V[1:]: print(f'  {v:9s}',len(d(v)&nonsup),dict(collections.Counter(fam[c] for c in d(v)&nonsup)))
cov_only=d('cov'); ctx_alone={'mir2':d('mir2'),'mir3':d('mir3'),'dns':d('dns')}
print('\nctx mot minh (khong coverage): mo them',{k:len(v&nonsup) for k,v in ctx_alone.items()})
for name,c1,c2 in (('mirrors2','cov','cov_mir2'),('mirrors2+ondrej','cov','cov_mir3'),('dns','cov','cov_dns'),('tat ca ctx','cov','cov_all')):
    add=closed[c2]-closed[c1]
    print(f'  them {name} KHI da co coverage: +{len(add&nonsup)}',dict(collections.Counter(fam[c] for c in add&nonsup)),'nhan',dict(collections.Counter(L.get(c,'-') for c in add&nonsup)))
# khong dem trung: moi cum thuoc dung mot nhom
cats=collections.Counter(); rows={}
for c in P['none']:
    if P['none'][c]['route']=='suppression' or fam[c] is None: continue
    if c in closed['none']: g='dang dong (khong can them)'
    elif c in closed['cov']: g='chi thieu coverage'
    elif c in closed['cov_all']:
        need=[n for n,v in (('mirrors2','cov_mir2'),('mirrors2+ondrej','cov_mir3'),('dns','cov_dns')) if c in closed[v]]
        g='thieu coverage + context ('+('|'.join(need) if need else 'chi khi ket hop nhieu context')+')'
    else: g='con blocker khac'
    cats[(fam[c],g)]+=1; rows[c]=g
print('\nPhan loai moi cum thuoc 1 nhom (family, nhom):')
for k,v in sorted(cats.items()): print('  ',k,v)
json.dump(rows,open(f'{SP}/ctx_classification.json','w'))
# blocker khac: slot nao chan
pol={f:yaml.safe_load(open(f'policies/{f}.yaml',encoding='utf-8')) for f in ('tls_noise','infra_noise','suricata_mixed','web_scan')}
blk=collections.Counter()
for c,g in rows.items():
    if g!='con blocker khac': continue
    f=fam[c]
    if f not in ('tls_noise','infra_noise','suricata_mixed'): continue
    slots=P['cov_all'][c]['slots']; best=None
    for r in pol[f]['entailment']:
        if r.get('close_suggestion'):
            bad=tuple(sorted(k for k,cond in r['when'].items() if k!='rule_id' and slots.get(k,'UNRESOLVED') not in (cond if isinstance(cond,list) else [cond])))
            if best is None or len(bad)<len(best): best=bad
    blk[(f,best)]+=1
print('\nCum con blocker khac (3 family): slot khong dat o dong dong gan nhat:')
for k,v in blk.most_common(12): print('  ',v,k)
