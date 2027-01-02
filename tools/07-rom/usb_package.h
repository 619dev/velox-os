// SPDX-License-Identifier: AGPL-3.0-only
// Only called inside the dummy_hcd fixture, after a sideload:: banner.
#pragma once
#include <stdint.h>
#include <errno.h>

enum { A_OPEN=0x4e45504f, A_OKAY=0x59414b4f, A_WRTE=0x45545257 };
struct vx_link { int fd; unsigned in, out; uint32_t remote, limit; };

static uint32_t checksum(const unsigned char *p, size_t n) {
    uint32_t sum=0;
    while (n--) sum+=*p++;
    return sum;
}

static int send_frame(struct vx_link *l, uint32_t cmd, unsigned char *data, unsigned n) {
    uint32_t h[]={cmd,1,l->remote,n,checksum(data,n),~cmd};
    if (bulk(l->fd,l->out,h,sizeof h)!=sizeof h) return -1;
    if (n && bulk(l->fd,l->out,data,n)!=(int)n) return -1;
    return 0;
}

static int receive_frame(struct vx_link *l, unsigned char *request) {
    uint32_t h[6];
    int received=bulk(l->fd,l->in,h,sizeof h);
    if (received<0) return errno==ETIMEDOUT ? -2 : errno==ENODEV ? -3 : -4;
    if (received!=sizeof h) return -5;
    if (h[0]==0x45534c43) return -6; // A_CLSE
    if (h[5]!=~h[0] || !h[1] ||
        h[2]!=1 || (l->remote && h[1]!=l->remote)) return -1;
    if (h[0]==A_OKAY && !h[3] && !h[4]) {
        l->remote=h[1];
        return 0;
    }
    if (h[0]!=A_WRTE || !l->remote || !request || h[3]!=8 ||
        bulk(l->fd,l->in,request,8)!=8 || checksum(request,8)!=h[4]) return -1;
    return send_frame(l,A_OKAY,NULL,0) ? -1 : 1;
}

static int serve_rom(struct vx_link link, int k, int file, uint64_t size) {
    enum { block=65536 };
    unsigned char service[80], request[8];
    static unsigned char data[block], seen[65536];
    if (!size || size>=1ULL<<32 || link.limit<4096) return 11;
    int len=snprintf((char *)service,sizeof service,"sideload-host:%llu:65536",
                     (unsigned long long)size);
    if (len<=0 || len>=(int)sizeof service || send_frame(&link,A_OPEN,service,len+1) ||
        receive_frame(&link,NULL)) return 12;
    dprintf(k,"<5>VXUSB open size=%llu\n",(unsigned long long)size);
    unsigned unique=0, first=0, last=0;
    for (unsigned count=1; count<=131072; ++count) {
        int rc=receive_frame(&link,request);
        if (rc!=1) {
            // Distinguish timeouts and disconnects without recording USB data.
            dprintf(k,"<5>VXUSB receive=%d\n",rc);
            return 13;
        }
        if (!memcmp(request,"FAILFAIL",8)) {
            dprintf(k,"<5>VXUSB rejected requests=%u unique=%u\n",count-1,unique);
            return 0;
        }
        if (!memcmp(request,"DONEDONE",8)) {
            dprintf(k,"<5>VXUSB done requests=%u unique=%u\n",count-1,unique);
            return 0;
        }
        unsigned idx=0;
        for (unsigned i=0;i<8;i++) {
            if (request[i]<'0' || request[i]>'9') return 14;
            idx=idx*10+request[i]-'0';
        }
        uint64_t pos=(uint64_t)idx*block;
        if (pos>=size) return 15;
        unsigned n=size-pos<block ? size-pos : block;
        if (pread(file,data,n,pos)!=n) return 16;
        for (unsigned start=0;start<n;) {
            unsigned chunk=n-start<link.limit ? n-start : link.limit;
            // Terminate every high-speed FunctionFS transfer with a short packet.
            if (chunk%512==0) --chunk;
            if (send_frame(&link,A_WRTE,data+start,chunk)) return 17;
            if (receive_frame(&link,NULL)) return 19;
            start+=chunk;
        }
        int fresh=!seen[idx];
        if (fresh) { seen[idx]=1; ++unique; }
        int edge=(!idx && !first) || (pos+n==size && !last);
        first|=!idx;
        last|=pos+n==size;
        if (edge || count<=32 || count%256==0 || (fresh && unique==(size+block-1)/block))
            dprintf(k,"<5>VXUSB ack requests=%u unique=%u first=%u last=%u\n",count,unique,first,last);
    }
    return 18;
}

static int virtual_transfer(int fd, unsigned in, unsigned out, unsigned limit, int k) {
    int file=open("/tmp/ota/rom.zip",O_RDONLY|O_NOFOLLOW);
    struct stat st;
    if (file<0 || fstat(file,&st) || !S_ISREG(st.st_mode)) return 10;
    int rc=serve_rom((struct vx_link){fd,in,out,0,limit},k,file,st.st_size);
    close(file);
    return rc;
}
