// Diagnostic-only ARM64 probe. Use kernel UAPI and the installed ALSA ABI.
#include <assert.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <linux/videodev2.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <unistd.h>

static void camera(void) {
    int fd = open("/dev/video0", O_RDWR);
    assert(fd >= 0);
    struct v4l2_capability cap = {0};
    assert(ioctl(fd, VIDIOC_QUERYCAP, &cap) == 0);
    struct v4l2_format fmt = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE};
    fmt.fmt.pix.width = 640;
    fmt.fmt.pix.height = 480;
    fmt.fmt.pix.pixelformat = V4L2_PIX_FMT_YUYV;
    fmt.fmt.pix.field = V4L2_FIELD_NONE;
    assert(ioctl(fd, VIDIOC_S_FMT, &fmt) == 0);
    struct v4l2_pix_format p = fmt.fmt.pix;
    assert(p.width == 640 && p.height == 480 && p.pixelformat == V4L2_PIX_FMT_YUYV);
    assert(p.sizeimage == 614400);
    unsigned char *data = malloc(p.sizeimage);
    assert(data);
    for (int i = 0; i < 3; ++i) {
        assert(read(fd, data, p.sizeimage) == p.sizeimage);
        int lo = 255, hi = 0;
        for (unsigned j = 0; j < p.sizeimage; j += 2) {
            if (data[j] < lo) lo = data[j];
            if (data[j] > hi) hi = data[j];
        }
        printf("V4L2 %s YUYV %ux%u bytes=%u Y=%d..%d\n", cap.driver,
               p.width, p.height, p.sizeimage, lo, hi);
        assert(hi - lo > 40);
    }
    free(data);
    close(fd);
}

static void audio(void) {
    void *lib = dlopen("libasound.so.2", RTLD_NOW);
    assert(lib);
    int (*pcm_open)(void **,const char *,int,int) = dlsym(lib,"snd_pcm_open");
    int (*params)(void *,int,int,unsigned,unsigned,int,unsigned) = dlsym(lib,"snd_pcm_set_params");
    long (*play)(void *,const void *,unsigned long) = dlsym(lib,"snd_pcm_writei");
    int (*drain)(void *) = dlsym(lib,"snd_pcm_drain");
    int (*finish)(void *) = dlsym(lib,"snd_pcm_close");
    assert(pcm_open && params && play && drain && finish);
    void *pcm;
    assert(pcm_open(&pcm,"hw:0,0",0,0) == 0);
    // S16_LE, RW_INTERLEAVED
    assert(params(pcm,2,3,2,48000,0,100000) == 0);
    short samples[960];
    for (int i = 0; i < 480; ++i)
        samples[2*i] = samples[2*i+1] = i%48 < 24 ? 1024 : -1024;
    short silence[960] = {0};
    for (int n = 0; n < 20; ++n) assert(play(pcm,silence,480) == 480);
    for (int n = 0; n < 100; ++n) assert(play(pcm,samples,480) == 480);
    for (int n = 0; n < 20; ++n) assert(play(pcm,silence,480) == 480);
    assert(drain(pcm) == 0 && finish(pcm) == 0);
    puts("ALSA stereo S16_LE 48000 frames drained");
}

int main(void) {
    setbuf(stdout, NULL);
    camera();
    audio();
}
