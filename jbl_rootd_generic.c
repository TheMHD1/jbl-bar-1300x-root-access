typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

struct sockaddr_in { u16 sin_family; u16 sin_port; u32 sin_addr; u8 sin_zero[8]; };

static inline long sys6(long n, long a, long b, long c, long d, long e, long f) {
    register long r7 __asm__("r7") = n;
    register long r0 __asm__("r0") = a;
    register long r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c;
    register long r3 __asm__("r3") = d;
    register long r4 __asm__("r4") = e;
    register long r5 __asm__("r5") = f;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5) : "memory");
    return r0;
}
static inline long sys5(long n, long a, long b, long c, long d, long e) { return sys6(n,a,b,c,d,e,0); }
static inline long sys4(long n, long a, long b, long c, long d) { return sys6(n,a,b,c,d,0,0); }
static inline long sys3(long n, long a, long b, long c) { return sys6(n,a,b,c,0,0,0); }
static inline long sys2(long n, long a, long b) { return sys6(n,a,b,0,0,0,0); }
static inline long sys1(long n, long a) { return sys6(n,a,0,0,0,0,0); }

#define SYS_exit_group 248
#define SYS_read 3
#define SYS_write 4
#define SYS_open 5
#define SYS_close 6
#define SYS_execve 11
#define SYS_fork 2
#define SYS_dup2 63
#define SYS_socket 281
#define SYS_bind 282
#define SYS_listen 284
#define SYS_accept 285
#define SYS_setsockopt 294
#define SYS_wait4 114

#ifndef CFG_DIR
#define CFG_DIR "/data/.jbl_persist"
#endif
static const char TOKEN_PATH[] = CFG_DIR "/token";
static const char PORT_PATH[] = CFG_DIR "/port";
static char g_token[128];
static int g_token_len = 0;
static unsigned short g_port = 12345;

static void exits(int code) { sys1(SYS_exit_group, code); for(;;){} }

static int bytes_eq(const char *a, const char *b, int n) {
    int i;
    for (i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static void load_config(void) {
    int fd = (int)sys3(SYS_open, (long)TOKEN_PATH, 0, 0);
    if (fd >= 0) {
        long r = sys3(SYS_read, fd, (long)g_token, 127);
        if (r > 0) {
            int n = (int)r;
            while (n > 0 && (g_token[n-1] == '\n' || g_token[n-1] == '\r' || g_token[n-1] == ' ' || g_token[n-1] == '\t')) n--;
            g_token[n] = 0;
            g_token_len = n;
        }
        sys1(SYS_close, fd);
    }
    char pbuf[16];
    int pfd = (int)sys3(SYS_open, (long)PORT_PATH, 0, 0);
    if (pfd >= 0) {
        long r = sys3(SYS_read, pfd, (long)pbuf, 15);
        if (r > 0) {
            int n = (int)r, i = 0, val = 0, digits = 0;
            for (i=0;i<n;i++) {
                if (pbuf[i] >= '0' && pbuf[i] <= '9') { val = val*10 + (pbuf[i]-'0'); digits++; }
                else break;
            }
            if (digits > 0 && val > 0 && val < 65536) g_port = (unsigned short)val;
        }
        sys1(SYS_close, pfd);
    }
}

void _start(void) {
    load_config();
    if (g_token_len <= 0) exits(9);
    int fd = (int)sys3(SYS_socket, 2, 1, 0);
    if (fd < 0) exits(10);
    int one = 1;
    sys5(SYS_setsockopt, fd, 1, 2, (long)&one, 4);
    struct sockaddr_in addr;
    addr.sin_family = 2;
    addr.sin_port = (u16)((g_port << 8) | (g_port >> 8));
    addr.sin_addr = 0;
    int i; for (i=0;i<8;i++) addr.sin_zero[i]=0;
    if (sys3(SYS_bind, fd, (long)&addr, 16) < 0) exits(11);
    if (sys2(SYS_listen, fd, 16) < 0) exits(12);
    for (;;) {
        int cfd = (int)sys3(SYS_accept, fd, 0, 0);
        if (cfd < 0) continue;
        long pid = sys1(SYS_fork, 0);
        if (pid == 0) {
            sys1(SYS_close, fd);
            char buf[128];
            int n = 0;
            for (;;) {
                char c;
                long r = sys3(SYS_read, cfd, (long)&c, 1);
                if (r <= 0) break;
                if (c == '\n') break;
                if (c == '\r') continue;
                if (n < 120) buf[n++] = c;
            }
            if (n != g_token_len || !bytes_eq(buf, g_token, n)) {
                sys3(SYS_write, cfd, (long)"Access denied\n", 14);
                sys1(SYS_close, cfd);
                exits(1);
            }
            sys3(SYS_write, cfd, (long)"OK\n", 3);
            sys2(SYS_dup2, cfd, 0);
            sys2(SYS_dup2, cfd, 1);
            sys2(SYS_dup2, cfd, 2);
            if (cfd > 2) sys1(SYS_close, cfd);
            char *argv[] = { (char*)"bash", (char*)"--norc", (char*)"--noprofile", (char*)"-i", 0 };
            char *envp[] = {
                (char*)"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                (char*)"HOME=/root",
                (char*)"TERM=linux",
                (char*)"USER=root",
                0
            };
            sys3(SYS_execve, (long)"/bin/bash", (long)argv, (long)envp);
            sys3(SYS_write, cfd, (long)"exec failed\n", 12);
            exits(2);
        }
        sys1(SYS_close, cfd);
        sys4(SYS_wait4, -1, 0, 1, 0);
    }
}
