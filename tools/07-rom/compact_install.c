// SPDX-License-Identifier: AGPL-3.0-only
// Test-only Recovery backend for a pinned ZIP and disposable virtio GPT.
// Never accepts a path, slot, offset or partition name from the caller.
#define _GNU_SOURCE
#define OPENSSL_API_COMPAT 0x10100000L
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/xz.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

struct op { unsigned long long pos; unsigned len,raw,kind; unsigned char hash[32]; };
struct target { unsigned index; unsigned long long pos,bytes,device; unsigned first,count; unsigned char hash[32]; };
#include "compact_plan.h"

static unsigned char input[4194304], output[4194304];
static int checked(int fd, off_t pos, size_t len,const unsigned char *digest) {
    SHA256_CTX ctx;
    unsigned char actual[32];
    if (!SHA256_Init(&ctx)) return 0;
    while (len) {
        size_t n=len>sizeof input ? sizeof input : len;
        if (pread(fd,input,n,pos)!=(ssize_t)n || !SHA256_Update(&ctx,input,n)) return 0;
        pos+=n;
        len-=n;
    }
    return SHA256_Final(actual,&ctx) && !memcmp(actual,digest,32);
}

static int disk(unsigned index, unsigned long long expected,int flags) {
    char path[100];
    snprintf(path,sizeof path,"/dev/block/vda%u",index);
    int fd=open(path,flags|O_NOFOLLOW|O_CLOEXEC);
    struct stat st;
    unsigned long long bytes;
    if (fd<0 || fstat(fd,&st) || !S_ISBLK(st.st_mode) ||
        ioctl(fd,BLKGETSIZE64,&bytes) || bytes!=expected) return -1;
    return fd;
}

#define CHECK(x) do { if (!(x)) {fprintf(stderr,"VXCOMPACT failed %d\n",__LINE__); return 1;} } while (0)
#define COUNT(a) (sizeof(a)/sizeof((a)[0]))
int main(void) {
    char model[64]={0};
    int fd=open("/sys/firmware/devicetree/base/model",O_RDONLY);
    CHECK(fd>=0 && read(fd,model,sizeof model)==sizeof "linux,dummy-virt" &&
          !memcmp(model,"linux,dummy-virt",sizeof "linux,dummy-virt"));
    close(fd);
    CHECK(!access("/sys/block/vda/device/driver",F_OK));
    int zip=open("/sideload/package.zip",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    struct stat st;
    CHECK(zip>=0 && !fstat(zip,&st) && S_ISREG(st.st_mode) && st.st_size==zip_bytes);
    fprintf(stderr,"VXCOMPACT begin\n");
    CHECK(checked(zip,0,zip_bytes,zip_hash));
    fprintf(stderr,"VXCOMPACT pinned\n");
    int super=disk(3,16ULL<<30,O_RDONLY);
    CHECK(super>=0 && checked(super,0,1<<20,prefix_hash));
    for (unsigned i=0;i<COUNT(shared);i++)
        CHECK(checked(super,shared[i].pos,shared[i].bytes,shared[i].hash));
    close(super);
    fprintf(stderr,"VXCOMPACT shared\n");
    xz_crc32_init();
    struct xz_dec *dec=xz_dec_init(XZ_SINGLE,0);
    CHECK(dec);
    for (unsigned i=0;i<COUNT(targets);i++) {
        const struct target *t=targets+i;
        CHECK(t->index>=3 && t->index<=69 && t->pos+t->bytes<=t->device &&
              (t->index==3 ? t->pos>=((16384ULL-900)<<20) : !(t->index%2) && !t->pos));
        fd=disk(t->index,t->device,O_RDWR);
        CHECK(fd>=0 && t->first+t->count<=COUNT(ops));
        size_t done=0;
        for (unsigned j=0;j<t->count;j++) {
            const struct op *op=ops+t->first+j;
            CHECK(op->len<=sizeof input && op->raw<=sizeof output && done+op->raw<=t->bytes);
            CHECK(checked(zip,op->pos,op->len,op->hash));
            if (op->kind==8) {
                struct xz_buf b={.in=input,.in_size=op->len,.out=output,.out_size=op->raw};
                CHECK(xz_dec_run(dec,&b)==XZ_STREAM_END && b.in_pos==op->len && b.out_pos==op->raw);
            } else CHECK(op->kind==0 && op->len==op->raw);
            CHECK(pwrite(fd,op->kind ? output : input,op->raw,t->pos+done)==op->raw);
            done+=op->raw;
        }
        CHECK(done==t->bytes && !fsync(fd) && checked(fd,t->pos,t->bytes,t->hash));
        close(fd);
        fprintf(stderr,"VXCOMPACT verified %u\n",i+1);
    }
    xz_dec_end(dec);
    super=disk(3,16ULL<<30,O_RDWR);
    CHECK(super>=0 && checked(super,0,1<<20,prefix_hash));
    for (int slot=3;slot>=0;slot-=3) {
        off_t pos=12288+slot*65536;
        CHECK(pwrite(super,lp,sizeof lp,pos)==sizeof lp && !fsync(super) &&
              checked(super,pos,sizeof lp,lp_hash));
    }
    CHECK(checked(super,0,1<<20,final_hash));
    CHECK(!close(super));
    fprintf(stderr,"VXCOMPACT published\n");
    return 0;
}
