"""Đọc tệp trong zip AIT-LDS qua HTTP range, không tải cả tệp (CC BY-NC-SA 4.0; chỉ scenario dev; chỉ đọc đúng mục cần)."""
import io
import time
import urllib.request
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
            for attempt in range(4):
                try:
                    with urllib.request.urlopen(urllib.request.Request(s.url, headers={'Range': f'bytes={a}-{b}'}), timeout=180) as resp:
                        if resp.status != 206:  # máy chủ bỏ qua Range: dữ liệu sai vị trí
                            raise OSError(f'máy chủ không hỗ trợ Range (HTTP {resp.status})')
                        s.cache[i] = resp.read()
                    break
                except OSError:
                    if attempt == 3:
                        raise
                    time.sleep(2 ** attempt)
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
