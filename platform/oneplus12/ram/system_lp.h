// SPDX-License-Identifier: AGPL-3.0-only
// Narrow little-endian LP 10.2 reader. Refuse unsupported mappings before DM creation.
#pragma once
#include <stdint.h>
#include <openssl/sha.h>

struct vx_extent { uint64_t start, length; };
struct vx_map { unsigned count, updated; struct vx_extent parts[12]; };

static uint32_t vx32(const unsigned char *p) {
    uint32_t v;
    memcpy(&v,p,sizeof v);
    return v;
}

static uint64_t vx64(const unsigned char *p) {
    uint64_t v;
    memcpy(&v,p,sizeof v);
    return v;
}

static int lp_hash(const unsigned char *data, size_t len, const unsigned char *expected) {
    unsigned char sum[32];
    SHA256_CTX ctx;
    return SHA256_Init(&ctx) && SHA256_Update(&ctx,data,len) &&
           SHA256_Final(sum,&ctx) && !memcmp(sum,expected,32);
}

static int lp_header(unsigned char *p, size_t len, size_t offset) {
    unsigned char sum[32];
    memcpy(sum,p+offset,32);
    memset(p+offset,0,32);
    return lp_hash(p,len,sum);
}

static int lp_name(const unsigned char *p, const char *name) {
    return strlen(name)<36 && !memcmp(p,name,strlen(name)) &&
           !memcmp(p+strlen(name),(char[36]){0},36-strlen(name));
}

static int system_lp(int fd, uint64_t size, uint64_t expected, struct vx_map *out) {
    unsigned char geo[4096], copy[4096];
    if (pread(fd,geo,sizeof geo,4096)!=sizeof geo || pread(fd,copy,sizeof copy,8192)!=sizeof copy ||
        memcmp(geo,copy,sizeof geo) || vx32(geo)!=0x616c4467 || vx32(geo+4)!=52 ||
        !lp_header(geo,52,8) || vx32(geo+48)!=4096) return -1;
    unsigned max=vx32(geo+40), slots=vx32(geo+44);
    if (slots<2 || slots>3 || max<4096 || max>65536 || max%4096) return -1;
    struct vx_map candidate={0};
    for (unsigned slot=0;slot<2;slot++) {
        static unsigned char h[65536], backup[65536];
        if (pread(fd,h,max,12288+slot*max)!=max || pread(fd,backup,max,12288+(slots+slot)*max)!=max ||
            memcmp(h,backup,max) || vx32(h)!=0x414c5030 || vx32(h+4)!=0x0002000a ||
            vx32(h+8)!=256 || !lp_header(h,256,12) || vx32(h+128)!=1) return -1;
        unsigned len=vx32(h+44), widths[]={52,24,48,64}, counts[4], cursor=0;
        unsigned char *table[4];
        if (len>max-256 || !lp_hash(h+256,len,h+48)) return -1;
        for (unsigned i=0;i<4;i++) {
            unsigned char *d=h+80+12*i;
            counts[i]=vx32(d+4);
            if (vx32(d)!=cursor || vx32(d+8)!=widths[i] || counts[i]>(len-cursor)/widths[i]) return -1;
            table[i]=h+256+cursor;
            cursor+=counts[i]*widths[i];
        }
        unsigned char *dev=table[3];
        if (cursor!=len || counts[3]!=1 || !lp_name(dev+24,"super") || vx32(dev+60) ||
            vx64(dev+16)!=size || vx64(dev)*512<12288+2*slots*max || vx64(dev)>size/512) return -1;
        if (slot==1) {
            // A full replacement must not claim any physical extent from B,
            // including extents belonging to other partitions or COW storage.
            if (!counts[0] || !counts[1]) return -1;
            int system_b=0;
            for (unsigned j=0;j<counts[0];j++) {
                const unsigned char *row=table[0]+52*j;
                unsigned first=vx32(row+40), count=vx32(row+44);
                if (first>counts[1] || count>counts[1]-first || vx32(row+48)>=counts[2]) return -1;
                if (lp_name(row,"system_b")) {
                    if (!count || system_b++) return -1;
                }
            }
            if (!system_b) return -1;
            for (unsigned j=0;j<counts[1];j++) {
                const unsigned char *row=table[1]+24*j;
                uint64_t start=vx64(row+12), length=vx64(row);
                if (vx32(row+8) || vx32(row+20) || !length || start<vx64(dev) ||
                    start>size/512 || length>size/512-start) return -1;
                for (unsigned i=0;i<candidate.count;i++) {
                    struct vx_extent a=candidate.parts[i];
                    if (start<a.start+a.length && a.start<start+length) return -1;
                }
            }
            *out=candidate;
            return 0;
        }
        const unsigned char *part=NULL;
        for (unsigned i=0;i<counts[0];i++) {
            const unsigned char *row=table[0]+52*i;
            if (!lp_name(row,"system_a")) continue;
            if (part) return -1;
            part=row;
        }
        if (!part || (vx32(part+36)!=1 && vx32(part+36)!=5) || vx32(part+48)>=counts[2]) return -1;
        const unsigned char *group=table[2]+48*vx32(part+48);
        if (!lp_name(group,"qti_dynamic_partitions_a") || vx32(group+36) ||
            (vx64(group+40) && vx64(group+40)<expected)) return -1;
        unsigned first=vx32(part+40), n=vx32(part+44);
        if (!n || n>12 || first>counts[1] || n>counts[1]-first) return -1;
        uint64_t total=0;
        for (unsigned i=0;i<n;i++) {
            const unsigned char *row=table[1]+24*(first+i);
            uint64_t start=vx64(row+12), length=vx64(row);
            if (vx32(row+8) || vx32(row+20) || !length || start%8 || length%8 ||
                start<vx64(dev) || start>size/512 || length>size/512-start ||
                total>expected/512 || length>expected/512-total) return -1;
            for (unsigned j=0;j<counts[1];j++) {
                if (j==first+i) continue;
                const unsigned char *other=table[1]+24*j;
                if (vx32(other+8)==1) continue;
                uint64_t pos=vx64(other+12);
                if (vx32(other+8) || vx32(other+20) || pos>size/512 || vx64(other)>size/512-pos ||
                    (pos<start+length && start<pos+vx64(other))) return -1;
            }
            candidate.parts[i]=(struct vx_extent){start,length};
            total+=length;
        }
        candidate.count=n;
        candidate.updated=!!(vx32(part+36)&4);
        if (total*512!=expected) return -1;
    }
    return -1;
}
