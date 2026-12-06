import sys,re,zipfile,json
exec(open(sys.argv[1]).read().split("sc=sys.argv[1]")[0])
sc=sys.argv[2]; out=sys.argv[3]
z=zipfile.ZipFile(HTTPRange(f'https://zenodo.org/records/5789064/files/{sc}.zip?download=1'))
res={}
for n in z.namelist():
    m=re.match(r'gather/([^/]+)/facts\.json$',n)
    if not m or m.group(1).startswith('attacker'): continue
    d=json.loads(z.read(n)); f=d.get('ansible_facts',{})
    res[m.group(1)]={'hostname':f.get('hostname'),'fqdn':f.get('fqdn'),'dist':(f.get('distribution'),f.get('distribution_version')),
        'default_ipv4':(f.get('default_ipv4') or {}).get('address'),'all_ipv4':f.get('all_ipv4_addresses'),'dns':f.get('dns'),
        'groups':d.get('group_names'),'suricata_use_ppa':d.get('suricata_use_ppa'),'dns_upstream_server':d.get('dns_upstream_server'),'dnsmasq_config':d.get('dnsmasq_config'),
        'date':(f.get('date_time') or {}).get('iso8601'),'domain':f.get('domain'),'suricata_address_groups':d.get('suricata_address_groups'),'dns_extra_servers_n':len(d.get('dns_extra_servers') or [])}
json.dump(res,open(f'{out}/lds_facts2_{sc}.json','w'),indent=1)
print(sc,len(res),'hosts',flush=True)
