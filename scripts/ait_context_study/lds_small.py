import sys,re,zipfile,json
sys.path.insert(0,'.')
exec(open(sys.argv[1]).read().split("sc=sys.argv[1]")[0])  # lớp HTTPRange
sc=sys.argv[2]; out=sys.argv[3]
z=zipfile.ZipFile(HTTPRange(f'https://zenodo.org/records/5789064/files/{sc}.zip?download=1'))
want=['gather/cloud_share/configs/apache2/sites-enabled/owncloud.conf','gather/cloud_share/configs/config/config.php','gather/inet-firewall/configs/dnsmasq.d/10-company.conf','gather/inet-firewall/configs/dnsmasq.d/0-custom.conf','gather/inet-firewall/configs/dnsmasq.d/10-logging.conf','gather/inet-dns/configs/dnsmasq.d/0-custom.conf','gather/inet-firewall/facts.json','gather/inet-dns/facts.json','gather/cloud_share/facts.json','gather/inet-firewall/configs/suricata/suricata.yaml','gather/monitoring/configs/etc/apt/apt.conf.d/20archive']
names=set(z.namelist())
for w in want:
    if w in names:
        data=z.read(w); open(f'{out}/{sc}__'+w.replace('/','__'),'wb').write(data); print(sc,w,len(data))
    else: print(sc,w,'KHONG CO')
dn=[n for n in names if re.match(r'gather/inet-dns/configs/dnsmasq\.d/',n) and not n.endswith('/')]; print('inet-dns dnsmasq.d:',dn)
for n in dn:
    open(f'{out}/{sc}__'+n.replace('/','__'),'wb').write(z.read(n))
