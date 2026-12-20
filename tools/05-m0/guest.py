import hashlib, socket, ssl, subprocess, struct, fcntl, os, traceback
from pathlib import Path

def interface(name, addr):
    raw = name.encode()
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        for op, val in [(0x8916,addr),(0x891c,'255.255.255.0')]:
            fcntl.ioctl(s,op,struct.pack('16sH2x4s16x',raw,2,socket.inet_aton(val)))
        fcntl.ioctl(s,0x8914,struct.pack('16sH22x',raw,1))

def network():
    interface('eth0','10.0.2.15')
    with socket.create_connection(('10.0.2.100',8053),8) as s:
        q = bytes.fromhex('123401000001000000000000')+b'\x05velox\x04test\0\0\1\0\1'
        s.sendall(struct.pack('!H',len(q))+q)
        f = s.makefile('rb')
        data = f.read(struct.unpack('!H',f.read(2))[0])
        assert data[:4] == bytes.fromhex('12348180') and data[12:len(q)] == q[12:]
        addr = socket.inet_ntoa(data[-4:])
        assert addr == '10.0.2.100'
    print('virtio-net DNS/TCP velox.test',addr)
    ctx = ssl.create_default_context(cafile='/cert.pem')
    with socket.create_connection((addr,8443),8) as raw, ctx.wrap_socket(raw,server_hostname='velox.test') as s:
        f = s.makefile('rb')
        for path, status, body in [('ok',200,b'Velox05!'*8192), ('error',503,b'error')]:
            s.sendall(f'GET /{path} HTTP/1.1\r\nHost: velox.test\r\n\r\n'.encode())
            head = f.readline(128)
            assert f.readline(128) == f'Content-Length: {len(body)}\r\n'.encode()
            assert f.readline(128) == b'\r\n'
            received = f.read(len(body))
            assert int(head.split()[1]) == status and received == body
            print(s.version(),status,len(received),hashlib.sha256(received).hexdigest())

def transport():
    blob = bytes(range(256))*256
    a,b = socket.socketpair()
    with a,b:
        fd = os.memfd_create('fixture',os.MFD_ALLOW_SEALING)
        os.write(fd,blob)
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,15)
        socket.send_fds(a,[b'x'],[fd])
        os.close(fd)
        _,fds,_,_ = socket.recv_fds(b,1,1)
        assert fcntl.fcntl(fds[0],fcntl.F_GET_SEALS)==15
        assert os.pread(fds[0],len(blob),0) == blob
        os.close(fds[0])
        for i in range(0,len(blob),4096):
            a.sendall(blob[i:i+4096])
            assert b.recv(4096,socket.MSG_WAITALL)==blob[i:i+4096]
    print('memfd sealed FD and 16x4096 bytes match')

try:
    assert not Path('/dev/video0').exists() and not Path('/dev/snd/pcmC0D0p').exists()
    assert not Path('/sys/class/net/eth0').exists()
    print('no drivers: audio camera net absent')
    if 'absent' in Path('/proc/cmdline').read_text().split():
        for name in ['virtio_net','virtio_snd']:
            subprocess.run(['/sbin/modprobe',name],check=True)
        for path in ['/dev/video0','/dev/snd/pcmC0D0p','/sys/class/net/eth0']:
            try:
                os.stat(path)
            except FileNotFoundError:
                print(path,'ENOENT')
            else:
                raise AssertionError(path)
        print('ABSENT PASS')
        raise SystemExit
    transport()
    for name in ['virtio_net','virtio_snd','vivid']:
        subprocess.run(['/sbin/modprobe',name],check=True)
    print(Path('/proc/asound/cards').read_text())
    network()
    subprocess.run(['/media-test'],check=True,timeout=30)
    print('M0 GUEST PASS')
except Exception:
    traceback.print_exc()
finally:
    import ctypes
    ctypes.CDLL(None).reboot(0x4321fedc)
