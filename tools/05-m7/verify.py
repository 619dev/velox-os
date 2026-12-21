"""Check local delivery archives and resume after a stopped verification."""
from pathlib import Path
import hashlib, json, sys, tarfile

def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source,'sha256').hexdigest()

def verify(root, journal, required):
    known={}
    for line in (root/'SHA256SUMS').read_text().splitlines():
        h,path=line.split('  ',1)
        if Path(path).name != path or path in known:
            raise ValueError('manifest')
        known[path]=h
    if not required <= known.keys():
        raise ValueError('missing manifest entry')
    # A previous result is never sufficient. Re-hash even after a clean exit.
    done={}
    temp=journal.with_name(journal.name+'.tmp')
    for name,h in known.items():
        path=root/name
        if path.is_symlink() or not path.is_file() or digest(path)!=h:
            raise ValueError(name)
        if name.endswith('.tar.gz'):
            with tarfile.open(path,'r|gz') as archive:
                for member in archive:
                    if member.name.startswith('/') or '..' in Path(member.name).parts:
                        raise ValueError('archive path')
        done[name]=h
        temp.write_text(json.dumps(done,sort_keys=True))
        temp.replace(journal)
        print('verified',name,flush=True)
    return done

if __name__=='__main__':
    base=Path(sys.argv[1])
    verify(base,base/'verified.json',{n+'.tar.gz' for n in
        ('system','diagnostic','review','developer','contracts','evidence')}|{'05-m7-offline.md'})
