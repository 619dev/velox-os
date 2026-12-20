"""Decode confirmed photos in the builder, outside the guest capture process."""
from pathlib import Path
from ctypes import CDLL, c_int, c_void_p, c_ulong, c_char_p, create_string_buffer, byref
from hashlib import sha256
import re

lib = CDLL("/work/turbo.so")
lib.tjInitDecompress.restype=c_void_p
lib.tjDecompressHeader3.argtypes=[c_void_p,c_char_p,c_ulong]+[c_void_p]*4
lib.tjDecompress2.argtypes=[c_void_p,c_char_p,c_ulong,c_void_p]+[c_int]*5
lib.tjDestroy.argtypes=[c_void_p]
ctx=lib.tjInitDecompress()
assert ctx
log=Path("/proof/serial.log").read_text(errors="replace")
rows=re.findall(r"M54 shot (\d+) (\d+) (\d+) (\d+) (\d+)",log)
assert len(rows)==40
def metadata(data):
    assert data[:2]==b"\xff\xd8" and data[-2:]==b"\xff\xd9"
    i=2
    sof=False
    while i<len(data):
        assert data[i]==255
        mark=data[i+1]
        n=int.from_bytes(data[i+2:i+4],"big")
        assert 2<=n<=len(data)-i-2
        assert mark in (0xe0,0xdb,0xc0,0xc4,0xda),hex(mark)
        if mark==0xe0:
            assert n==16 and data[i+4:i+9]==b"JFIF\0" and data[i+n:i+n+2]==bytes(2)
        if mark==0xc0: sof=True
        if mark==0xda:
            assert sof
            return
        i+=n+2
    raise ValueError("no scan")

for a,i,seq,_,_ in rows:
    path=Path(f"/proof/photos/a{a}-{i}.jpg")
    b=path.read_bytes()
    assert len(b)<=4194304
    metadata(b)
    width,height,sub,cs=[c_int() for _ in range(4)]
    assert lib.tjDecompressHeader3(ctx,b,len(b),byref(width),byref(height),byref(sub),byref(cs))==0
    w,h=width.value,height.value
    angle=int(a)
    assert (w,h)==((480,640) if angle%2 else (640,480))
    out=create_string_buffer(w*h*3)
    assert lib.tjDecompress2(ctx,b,len(b),out,w,0,h,0,0)==0
    rgb=out.raw
    def pixel(x,y):
        u,v=((x,y),(479-y,x),(639-x,479-y),(y,639-x))[angle]
        off=(v*w+u)*3
        return tuple(rgb[off:off+3])
    assert min(pixel(8,8))>=235
    for bit in range(16):
        value=255 if int(seq)&(1<<bit) else 0
        assert max(abs(k-value) for k in pixel(24+16*bit,8))<=20
    colors=[pixel(40+80*x,360) for x in range(8)]
    print("M54 jpeg",a,i,w,h,sha256(b).hexdigest(),flush=True)
    if i=="0": print("M54 bars",a,colors,flush=True)
    # Vivid 75% bars: grey, yellow, cyan, green, magenta, red, blue, black.
    expected = [(1,1,1),(1,1,0),(0,1,1),(0,1,0),(1,0,1),(1,0,0),(0,0,1),(0,0,0)]
    for color,pattern in zip(colors,expected):
        for component,high in zip(color,pattern):
            assert abs(component-190*high)<=15,colors
lib.tjDestroy(ctx)
print("M54 decoded 40")
