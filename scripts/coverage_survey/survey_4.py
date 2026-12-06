import gzip,json,collections
pred={json.loads(l)['cluster_id']:json.loads(l) for l in open('result/D-dev-all@d866627/predictions.jsonl',encoding='utf-8')}
cl={json.loads(l)['cluster_id']:json.loads(l) for l in open('clusters/dev.jsonl',encoding='utf-8')}
HB={'russellmitchell':{'HOST_02A7A0153109','HOST_2FDC2AC18311','HOST_FE60E3C34D20'},'shaw':{'HOST_D7899F6B2CE6','HOST_02A7A0153109','HOST_4A1D7B708E6C','HOST_78A8E94AD690'}}
c=collections.Counter()
for cid,p in pred.items():
    if p['family']!='tls_noise': continue
    k=cl[cid]; s=k['key']['host']
    c[(p['close_suggestion'],k['scenario'],s,s in HB[k['scenario']])]+=1
for k,v in sorted(c.items(),key=lambda kv:(kv[0][0],-kv[1])): print(k,v)
