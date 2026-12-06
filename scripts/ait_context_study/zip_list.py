import io,sys,urllib.request,zipfile,json
class HTTPRange(io.RawIOBase):
    def __init__(s,url):
        s.url=url; s.pos=0
        req=urllib.request.Request(url,method='HEAD'); r=urllib.request.urlopen(req,timeout=60); s.size=int(r.headers['Content-Length']); s.reads=0
    def seekable(s): return True
    def readable(s): return True
    def tell(s): return s.pos
    def seek(s,off,whence=0):
        s.pos= off if whence==0 else s.pos+off if whence==1 else s.size+off; return s.pos
    def read(s,n=-1):
        if n<0 or s.pos+n>s.size: n=s.size-s.pos
        if n<=0: return b''
        req=urllib.request.Request(s.url,headers={'Range':f'bytes={s.pos}-{s.pos+n-1}'}); d=urllib.request.urlopen(req,timeout=120).read(); s.pos+=len(d); s.reads+=1; return d
    def readinto(s,b):
        d=s.read(len(b)); b[:len(d)]=d; return len(d)
sc=sys.argv[1]
f=HTTPRange(f'https://zenodo.org/records/5789064/files/{sc}.zip?download=1')
z=zipfile.ZipFile(f)
names=z.namelist()
print(sc,len(names),'entries, range reads',f.reads)
json.dump([(i.filename,i.file_size,i.compress_size) for i in z.infolist()],open(f'{sys.argv[2]}/{sc}_zip_index.json','w'))
