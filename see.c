// Linux x86-64 system call numbers and mmap protection/mapping flags (replaces <unistd.h> and <sys/mman.h>)
#define SR 0
#define SW 1
#define SM 9
#define SU 11
#define SE 60

#define PR 0x1
#define PW 0x2
#define MP 0x02
#define MA 0x20

#define MSZ 4096
#define BAS 33

// Fixed-width integer type aliases for 64-bit Linux (replaces <stdint.h>)
typedef unsigned char  u8;
typedef unsigned short u16;
typedef unsigned int   u32;
typedef unsigned long  u64;
typedef long           i64;

// Packed 32-byte metadata header stored at the beginning of mapped memory (bytes 0..31)
struct __attribute__((packed)) Hdr {
    u64 id;
    u32 f1;
    u16 f2;
    u16 f3;
    u8  r[16];
};

// Sample struct used to demonstrate field-by-field alignment and contiguity behavior
struct ABC {
    int a;
    int b;
    char c;
    char d;
};

// Global state maps, ownership tables, and shadow buffers for mandatory AV scanning
static u8  st[MSZ];
static u16 oid[MSZ];
static u8  tmp[MSZ];
static u8  tst[MSZ];
static u8  wm0[MSZ];
static u32 pos[MSZ];
static u16 nid = 1;

// Invokes Linux sys_read (syscall 0) to read up to 'n' bytes from file descriptor 'fd' into buffer 'b'
static inline long sr(int fd, void *b, u64 n) {
    long ret;
    __asm__ volatile ("syscall" : "=a"(ret) : "a"(SR), "D"(fd), "S"(b), "d"(n) : "rcx", "r11", "memory");
    return ret;
}

// Invokes Linux sys_write (syscall 1) to write 'n' bytes from buffer 'b' to file descriptor 'fd'
static inline long sw(int fd, const void *b, u64 n) {
    long ret;
    __asm__ volatile ("syscall" : "=a"(ret) : "a"(SW), "D"(fd), "S"(b), "d"(n) : "rcx", "r11", "memory");
    return ret;
}

// Invokes Linux sys_mmap (syscall 9) to allocate a 4KB virtual memory page from the kernel
static inline void *sm(void *ad, u64 l, int p, int fl, int fd, long of) {
    void *ret;
    register int r10 __asm__("r10") = fl;
    register int r8  __asm__("r8")  = fd;
    register long r9 __asm__("r9") = of;
    __asm__ volatile ("syscall" : "=a"(ret) : "a"(SM), "D"(ad), "S"(l), "d"(p), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}

// Invokes Linux sys_munmap (syscall 11) to release mapped virtual memory back to the kernel
static inline long su(void *ad, u64 l) {
    long ret;
    __asm__ volatile ("syscall" : "=a"(ret) : "a"(SU), "D"(ad), "S"(l) : "rcx", "r11", "memory");
    return ret;
}

// Invokes Linux sys_exit (syscall 60) to terminate the process immediately with status 's'
static inline void se(int s) {
    __asm__ volatile ("syscall" : : "a"(SE), "D"(s) : "rcx", "r11");
}

// Zeroes out 'n' bytes of memory starting at pointer 'd' (replaces memset)
static void mz(void *d, u64 n) {
    u8 *p = (u8 *)d;
    for (u64 i = 0; i < n; i++) p[i] = 0;
}

// Prints a single character 'c' to standard output (replaces putchar)
static void pc(char c) {
    sw(1, &c, 1);
}

// Prints a null-terminated string 's' to standard output
static void ps(const char *s) {
    u64 l = 0;
    while (s[l]) l++;
    sw(1, s, l);
}

// Prints a 32-bit unsigned integer 'n' in base-10 decimal format
static void pu(u32 n) {
    char b[16];
    int i = 0;
    if (n == 0) b[i++] = '0';
    else while (n > 0) { b[i++] = (char)((n % 10) + '0'); n /= 10; }
    while (i > 0) sw(1, &b[--i], 1);
}

// Prints a single byte 'v' as a 2-digit zero-padded uppercase hexadecimal string
static void px2(u8 v) {
    const char *h = "0123456789ABCDEF";
    char b[2];
    b[0] = h[(v >> 4) & 0xF];
    b[1] = h[v & 0xF];
    sw(1, b, 2);
}

// Prints a 32-bit unsigned integer 'v' in hexadecimal with a "0x" prefix
static void px(u32 v) {
    const char *h = "0123456789ABCDEF";
    char b[16];
    int i = 0;
    ps("0x");
    if (v == 0) { pc('0'); return; }
    while (v > 0) { b[i++] = h[v & 0xF]; v >>= 4; }
    while (i > 0) pc(b[--i]);
}

// Reads a line of input from stdin into buffer 'b' up to 'm - 1' characters
static long rl(char *b, u64 m) {
    u64 i = 0;
    char c;
    while (i < m - 1) {
        long r = sr(0, &c, 1);
        if (r <= 0) {
            if (i == 0) { b[0] = '\0'; return -1; }
            break;
        }
        if (c == '\n') break;
        if (c != '\r') b[i++] = c;
    }
    b[i] = '\0';
    return (long)i;
}

// Parses an ASCII decimal string into a signed 64-bit integer (replaces atoll)
static i64 pl(const char *s) {
    i64 r = 0, sg = 1;
    u64 i = 0;
    while (s[i] == ' ' || s[i] == '\t') i++;
    if (s[i] == '-') { sg = -1; i++; }
    else if (s[i] == '+') i++;
    while (s[i] >= '0' && s[i] <= '9') r = r * 10 + (s[i++] - '0');
    return r * sg;
}

// Parses an ASCII decimal string into a signed 32-bit integer (replaces atoi)
static int pi(const char *s) {
    return (int)pl(s);
}

// Converts a single ASCII hex character to its integer value (0..15), or -1 if invalid
static int hv(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Parses a hexadecimal string into a 32-bit unsigned integer
static u32 ph(const char *s) {
    u32 r = 0;
    u64 i = 0;
    while (s[i] == ' ' || s[i] == '\t') i++;
    if (s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) i += 2;
    while (s[i]) {
        int v = hv(s[i]);
        if (v < 0) break;
        r = (r << 4) | (u32)v;
        i++;
    }
    return r;
}

// Parses space/comma-separated hex byte pairs from string 's' into byte array 'out'
static u32 phb(const char *s, u8 *out, u32 mx) {
    u32 n = 0;
    u64 i = 0;
    while (s[i] && n < mx) {
        while (s[i] == ' ' || s[i] == '\t' || s[i] == ',') i++;
        if (!s[i]) break;
        if (s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) i += 2;
        int v1 = hv(s[i]);
        if (v1 < 0) break;
        i++;
        int v2 = hv(s[i]);
        if (v2 >= 0) {
            out[n++] = (u8)((v1 << 4) | v2);
            i++;
        } else {
            out[n++] = (u8)v1;
        }
    }
    return n;
}

// Checks if a detected byte sequence involves newly written bytes and sets '*cmb' if combined with old bytes
static int tw(u32 a, u32 l, int *cmb) {
    int hn = 0, ho = 0;
    for (u32 i = 0; i < l; i++) {
        if (wm0[a + i]) hn = 1;
        else ho = 1;
    }
    if (cmb) *cmb = (hn && ho);
    return hn;
}

// Checks whether 2 consecutive bytes starting at 'i' are within bounds and non-free (reserved or busy)
static int ac2(u32 i) {
    return (i + 1 < MSZ && tst[i] != 0 && tst[i + 1] != 0);
}

// Checks whether 'n' consecutive bytes starting at 'i' are within bounds and non-free (reserved or busy)
static int acn(u32 i, u32 n) {
    if (i + n > MSZ) return 0;
    for (u32 k = 0; k < n; k++) if (tst[i + k] == 0) return 0;
    return 1;
}

// Detects common x86-64 shellcode instruction prefixes and opcode pairs
static int pfx(u8 a, u8 b) {
    if (a == 0x48 && (b == 0x31 || b == 0x89 || b == 0xBF || b == 0xBB || b == 0xC7 || b == 0xB8)) return 1;
    if (a == 0x6A && b == 0x3B) return 1;
    if (a == 0xB0 && b == 0x3B) return 1;
    if (a == 0xB8 && b == 0x3B) return 1;
    if (a == 0x31 && (b == 0xC0 || b == 0xDB || b == 0xC9 || b == 0xD2)) return 1;
    if (a == 0x50 && b == 0x48) return 1;
    if (a == 0x55 && b == 0x48) return 1;
    return 0;
}

// Mandatory Antivirus scanner: scans all memory (including reserved 0..32) and requires user permission (y/n) for every write
static int avc(u8 *m, u8 *src, u32 sz, u32 avs, u32 ave) {
    for (u32 i = 0; i < MSZ; i++) {
        tmp[i] = m[i];
        tst[i] = st[i];
        wm0[i] = 0;
    }
    for (u32 i = 0; i < sz; i++) {
        tmp[pos[i]] = src[i];
        tst[pos[i]] = 2;
        wm0[pos[i]] = 1;
    }

    ps("AV [MANDATORY]: scanning all memory (including reserved 0-32)...\n");

    for (u32 i = 0; i < sz; i++) {
        u32 p = pos[i];
        if (p < BAS) {
            ps("AV ALERT [RESERVED]: write targets reserved/header addr "); pu(p);
            ps(" (0-"); pu(BAS - 1); ps(")\n");
            break;
        }
    }

    if (!(avs == 0 && ave == 0)) {
        for (u32 i = 0; i < sz; i++) {
            u32 p = pos[i];
            int inr = (p >= avs && p <= ave);
            int bef = (avs > 0 && p == avs - 1);
            int aft = (p == ave + 1);
            if (inr || bef || aft) {
                ps("AV ALERT [RANGE]: addr "); pu(p);
                if (bef) ps(" (before AV ");
                else if (aft) ps(" (after AV ");
                else ps(" (inside AV ");
                pu(avs); ps("-"); pu(ave); ps(")\n");
                break;
            }
        }
    }

    for (u32 i = 0; i < MSZ; i++) {
        if (tst[i] == 0) continue;
        int cmb = 0;
        if (acn(i, 4) && tmp[i] == 0x7F && tmp[i + 1] == 0x45 && tmp[i + 2] == 0x4C && tmp[i + 3] == 0x46 && tw(i, 4, &cmb)) {
            ps("AV ALERT [EXEC]: ELF header at "); pu(i); ps("-"); pu(i + 3);
            if (cmb) ps(" (combined before/after)");
            ps("\n");
        }
        if (ac2(i) && tmp[i] == 0x0F && tmp[i + 1] == 0x05 && tw(i, 2, &cmb)) {
            ps("AV ALERT [EXEC]: x86-64 syscall (0F 05) at "); pu(i); ps("-"); pu(i + 1);
            if (cmb) ps(" (combined before/after)");
            ps("\n");
        }
        if (ac2(i) && tmp[i] == 0xCD && tmp[i + 1] == 0x80 && tw(i, 2, &cmb)) {
            ps("AV ALERT [EXEC]: int 0x80 (CD 80) at "); pu(i); ps("-"); pu(i + 1);
            if (cmb) ps(" (combined before/after)");
            ps("\n");
        }
        if (ac2(i) && tmp[i] == 0x0F && tmp[i + 1] == 0x34 && tw(i, 2, &cmb)) {
            ps("AV ALERT [EXEC]: sysenter (0F 34) at "); pu(i); ps("-"); pu(i + 1);
            if (cmb) ps(" (combined before/after)");
            ps("\n");
        }
        if (acn(i, 4) && tmp[i] == 0xF3 && tmp[i + 1] == 0x0F && tmp[i + 2] == 0x1E && tmp[i + 3] == 0xFA && tw(i, 4, &cmb)) {
            ps("AV ALERT [EXEC]: endbr64 at "); pu(i); ps("-"); pu(i + 3);
            if (cmb) ps(" (combined before/after)");
            ps("\n");
        }
        if (acn(i, 4) && tmp[i] == 0x55 && tmp[i + 1] == 0x48 && tmp[i + 2] == 0x89 && tmp[i + 3] == 0xE5 && tw(i, 4, &cmb)) {
            ps("AV ALERT [EXEC]: x86-64 prologue at "); pu(i); ps("-"); pu(i + 3);
            if (cmb) ps(" (combined before/after)");
            ps("\n");
        }
        if (acn(i, 4) && tmp[i] == 0x90 && tmp[i + 1] == 0x90 && tmp[i + 2] == 0x90 && tmp[i + 3] == 0x90 && tw(i, 4, &cmb)) {
            ps("AV ALERT [EXEC]: NOP sled at "); pu(i); ps("-"); pu(i + 3);
            if (cmb) ps(" (combined before/after)");
            ps("\n");
        }
        if (acn(i, 16) && tw(i, 16, &cmb)) {
            int pc0 = 0, ex0 = 0;
            for (u32 k = 0; k < 15; k++) {
                if (pfx(tmp[i + k], tmp[i + k + 1])) pc0++;
                if ((tmp[i + k] == 0x0F && tmp[i + k + 1] == 0x05) ||
                    (tmp[i + k] == 0xCD && tmp[i + k + 1] == 0x80) ||
                    (tmp[i + k] == 0xFF && (tmp[i + k + 1] == 0xD0 || tmp[i + k + 1] == 0xE0))) ex0 = 1;
            }
            for (u32 k = 0; k < 16; k++) if (tmp[i + k] == 0xC3) ex0 = 1;
            if (pc0 >= 2 || (pc0 >= 1 && ex0)) {
                ps("AV ALERT [EXEC 16B]: shellcode seq at "); pu(i); ps("-"); pu(i + 15);
                if (cmb) ps(" (combined before/after)");
                ps("\n");
                i += 15;
            }
        }
    }

    ps("AV ALERT [WRITE]: attempting to write "); pu(sz);
    ps(" byte(s) at "); pu(pos[0]); ps("-"); pu(pos[sz - 1]); ps("\n");

    char ans[16];
    ps("AV PERMISSION: Are you sure you want to write? (y/n): ");
    if (rl(ans, sizeof(ans)) < 0 || (ans[0] != 'y' && ans[0] != 'Y')) {
        ps("AV: write blocked.\n");
        return 0;
    }
    ps("AV: permission granted.\n");
    return 1;
}

// Core write manager: enforces reserved-region prompts, alignment (0x7A/0x75), contiguity (0x1F/0x3B), and AV checks
static int wm(u8 *m, u8 *src, u32 sz, u32 *cur, struct Hdr *h, u32 avs, u32 ave) {
    u32 w = h->f2;
    u32 al = h->f1;
    u32 ct = h->f3;
    u32 c = *cur;

    if (sz == 0) {
        ps("Err: empty data\n");
        return 0;
    }

    if (c < BAS) {
        ps("AV ALERT [RESERVED ACCESS]: start addr "); pu(c);
        ps(" is inside reserved region (0-"); pu(BAS - 1); ps(")!\n");
        char ans[16];
        ps("AV PERMISSION: Allow writing in reserved region (0-32)? (y/n): ");
        if (rl(ans, sizeof(ans)) < 0 || (ans[0] != 'y' && ans[0] != 'Y')) {
            ps("Step: reserved write denied -> moving addr to 33\n");
            c = BAS;
        } else {
            ps("AV: reserved region access granted.\n");
        }
    }

    if (al == 0x7A && c >= BAS) {
        u32 rem = (c - BAS) % w;
        if (rem != 0) {
            u32 b0 = c - rem;
            ps("Step [Align 7A]: block "); pu(b0); ps("-"); pu(b0 + w - 1);
            c = b0 + w;
            ps(" -> move to "); pu(c); ps("\n");
        }
    }

    if (ct == 0x1F) {
        ps("Step [Mode 1F]: searching contiguous "); pu(sz); ps(" bytes from "); pu(c); ps("\n");
        while (c + sz <= MSZ) {
            int hit = -1;
            for (u32 i = 0; i < sz; i++) {
                if (st[c + i] == 2 || (c >= BAS && st[c + i] != 0)) { hit = (int)(c + i); break; }
            }
            if (hit < 0) break;
            if (al == 0x7A && c >= BAS) {
                u32 b0 = (u32)hit - (((u32)hit - BAS) % w);
                u32 b1 = b0 + w - 1;
                if (b1 >= MSZ) b1 = MSZ - 1;
                ps("Step [Busy skip]: "); pu(b0); ps("-"); pu(b1); ps("\n");
                c = b1 + 1;
            } else {
                ps("Step [Busy skip]: "); pu((u32)hit); ps("\n");
                c = (u32)hit + 1;
            }
        }
        if (c + sz > MSZ) {
            ps("Err: not enough contiguous free memory\n");
            return 0;
        }
        for (u32 i = 0; i < sz; i++) pos[i] = c + i;
    } else {
        ps("Step [Mode 3B]: searching non-contiguous "); pu(sz); ps(" bytes from "); pu(c); ps("\n");
        u32 wr = 0;
        while (wr < sz && c < MSZ) {
            if (st[c] == 2 || (c >= BAS && st[c] != 0)) {
                if (al == 0x7A && c >= BAS) {
                    u32 b0 = c - ((c - BAS) % w);
                    u32 b1 = b0 + w - 1;
                    if (b1 >= MSZ) b1 = MSZ - 1;
                    ps("Step [Busy skip]: "); pu(b0); ps("-"); pu(b1); ps("\n");
                    c = b1 + 1;
                } else {
                    ps("Step [Busy skip]: "); pu(c); ps("\n");
                    c++;
                }
                continue;
            }
            pos[wr++] = c++;
        }
        if (wr < sz) {
            ps("Err: not enough free memory\n");
            return 0;
        }
    }

    if (!avc(m, src, sz, avs, ave)) return 0;

    u16 id = nid++;
    ps("Step [Commit ID:"); pu(id); ps("]: writing "); pu(sz); ps(" bytes:\n");
    for (u32 i = 0; i < sz; i++) {
        m[pos[i]] = src[i];
        st[pos[i]] = 2;
        oid[pos[i]] = id;
        ps("  @"); pu(pos[i]); ps(" <- 0x"); px2(src[i]); ps("\n");
    }
    *cur = pos[sz - 1] + 1;
    ps("Done: ID="); pu(id); ps(", next="); pu(*cur); ps("\n");
    return 1;
}

// Handles menu option [1]: reads address and data (Number, Text, or Hex) and passes it to wm()
static void wf(u8 *m, struct Hdr *h, u32 avs, u32 ave) {
    char in[512];
    u8 buf[512];
    u32 sz = 0;

    ps("Start addr (0-4095, <33 is reserved): ");
    if (rl(in, sizeof(in)) < 0) return;
    u32 cur = (u32)pi(in);

    ps("Type (1:Num 2:Text 3:Hex): ");
    if (rl(in, sizeof(in)) < 0) return;
    int t = pi(in);

    if (t == 1) {
        ps("Number: ");
        if (rl(in, sizeof(in)) < 0) return;
        i64 v = pl(in);
        sz = (h->f1 == 0x7A) ? (u32)h->f2 : 4;
        if (sz > sizeof(buf)) sz = sizeof(buf);
        mz(buf, sz);
        u64 uv = (u64)v;
        for (u32 i = 0; i < sz && i < 8; i++) buf[i] = (u8)((uv >> (i * 8)) & 0xFF);
        ps("Step [Num split]: "); pu(sz); ps(" bytes\n");
    } else if (t == 2) {
        ps("Text: ");
        long l = rl(in, sizeof(in));
        if (l <= 0) { ps("Err: empty text\n"); return; }
        sz = (u32)l;
        for (u32 i = 0; i < sz; i++) buf[i] = (u8)in[i];
    } else if (t == 3) {
        ps("Hex bytes (e.g. 48 31 C0 0F 05): ");
        if (rl(in, sizeof(in)) < 0) return;
        sz = phb(in, buf, sizeof(buf));
        if (sz == 0) { ps("Err: invalid hex\n"); return; }
    } else {
        ps("Err: bad type\n");
        return;
    }

    wm(m, buf, sz, &cur, h, avs, ave);
}

// Handles menu option [2]: lists active allocation IDs and frees all bytes belonging to the selected ID
static void df(u8 *m) {
    char in[64];
    u32 cnt = 0;

    ps("Active allocations:\n");
    for (u16 id = 1; id < nid; id++) {
        u32 f = 0, s0 = 0, e0 = 0;
        for (u32 i = 0; i < MSZ; i++) {
            if (st[i] == 2 && oid[i] == id) {
                if (!f) s0 = i;
                e0 = i;
                f++;
            }
        }
        if (f > 0) {
            ps("  ID:"); pu(id); ps(" ("); pu(f); ps(" B, span "); pu(s0); ps("-"); pu(e0); ps(")\n");
            cnt++;
        }
    }
    if (cnt == 0) {
        ps("No user data to delete.\n");
        return;
    }

    ps("Enter ID to delete: ");
    if (rl(in, sizeof(in)) < 0) return;
    u16 tid = (u16)pi(in);
    u32 freed = 0;
    for (u32 i = 0; i < MSZ; i++) {
        if (st[i] == 2 && oid[i] == tid) {
            m[i] = 0;
            st[i] = (i < BAS) ? 1 : 0;
            oid[i] = 0;
            ps("Step [Free]: @"); pu(i); ps(" -> NOT busy\n");
            freed++;
        }
    }
    if (freed == 0) ps("ID not found.\n");
    else { ps("Deleted ID:"); pu(tid); ps(" (freed "); pu(freed); ps(" bytes)\n"); }
}

// Prints total byte counts and compressed [start-end] ranges for a given memory state
static void prng(u8 target, const char *lbl) {
    u32 i = 0, tot = 0;
    for (u32 k = 0; k < MSZ; k++) if (st[k] == target) tot++;
    ps(lbl); ps(" ("); pu(tot); ps(" B): ");
    if (tot == 0) { ps("none\n"); return; }
    while (i < MSZ) {
        if (st[i] != target) { i++; continue; }
        u32 s0 = i;
        while (i < MSZ && st[i] == target) i++;
        ps("["); pu(s0); ps("-"); pu(i - 1); ps("] ");
    }
    ps("\n");
}

// Handles menu option [3]: displays overall memory maps and inspects detailed hex/ASCII values for a range
static void mf(u8 *m, u32 avs, u32 ave) {
    char in[64];
    ps("=== MEMORY MAP ===\n");
    ps("Total capacity: "); pu(MSZ); ps(" B\n");
    prng(1, "Header/Sys");
    prng(2, "Busy");
    prng(0, "Free");
    if (!(avs == 0 && ave == 0)) {
        ps("AV Zone: ["); pu(avs); ps("-"); pu(ave); ps("]\n");
    }

    ps("Inspect addr or range (e.g. 33 or 33-40, Enter to skip): ");
    long l = rl(in, sizeof(in));
    if (l <= 0) return;

    u32 a0 = (u32)pi(in);
    u32 a1 = a0;
    u64 k = 0;
    while (in[k] && in[k] != '-' && in[k] != ' ') k++;
    if (in[k] == '-' || in[k] == ' ') a1 = (u32)pi(&in[k + 1]);

    if (a0 >= MSZ) a0 = MSZ - 1;
    if (a1 >= MSZ) a1 = MSZ - 1;
    if (a1 < a0) { u32 t = a0; a0 = a1; a1 = t; }

    for (u32 a = a0; a <= a1; a++) {
        int inav = (!(avs == 0 && ave == 0) && a >= avs && a <= ave);
        if (st[a] == 2) {
            ps("*** [BUSY ID:"); pu(oid[a]); ps("]");
            if (inav) ps("[AV]");
            ps(" @"); pu(a); ps(" = 0x"); px2(m[a]);
            if (m[a] >= 32 && m[a] <= 126) { ps(" ('"); pc((char)m[a]); ps("')"); }
            ps(" ***\n");
        } else if (st[a] == 1) {
            ps(">>> [RESERVED/HDR] @"); pu(a); ps(" = 0x"); px2(m[a]); ps(" <<<\n");
        } else {
            ps("    [FREE]");
            if (inav) ps("[AV-ZONE]");
            ps(" @"); pu(a); ps(" = 0x"); px2(m[a]); ps("\n");
        }
    }
}

// Handles menu option [4]: reads struct ABC fields and writes them one by one via wm()
static void wabc(u8 *m, struct Hdr *h, u32 avs, u32 ave) {
    char in[64];
    struct ABC s;
    ps("ABC start addr (0-4095, <33 is reserved): ");
    if (rl(in, sizeof(in)) < 0) return;
    u32 cur = (u32)pi(in);
    ps("a: "); if (rl(in, sizeof(in)) < 0) return; s.a = pi(in);
    ps("b: "); if (rl(in, sizeof(in)) < 0) return; s.b = pi(in);
    ps("c: "); if (rl(in, sizeof(in)) < 0) return; s.c = in[0];
    ps("d: "); if (rl(in, sizeof(in)) < 0) return; s.d = in[0];

    wm(m, (u8 *)&s.a, sizeof(s.a), &cur, h, avs, ave);
    wm(m, (u8 *)&s.b, sizeof(s.b), &cur, h, avs, ave);
    wm(m, (u8 *)&s.c, sizeof(s.c), &cur, h, avs, ave);
    wm(m, (u8 *)&s.d, sizeof(s.d), &cur, h, avs, ave);
}

// Main controller: parses CLI arguments, maps virtual memory, initializes header, and runs the menu loop
void run(long ac, char **av) {
    if (ac < 6) {
        ps("Usage: "); ps(av[0]); ps(" F1(7A/75) F2(word) F3(1F/3B) av_s av_e\n");
        se(1);
    }

    u8 *m = (u8 *)sm(0, MSZ, PR | PW, MP | MA, -1, 0);
    if ((long)m < 0) {
        ps("Err: mmap failed\n");
        se(1);
    }
    mz(m, MSZ);
    mz(st, MSZ);
    mz(oid, sizeof(oid));

    for (u32 i = 0; i < BAS; i++) st[i] = 1;

    struct Hdr *h = (struct Hdr *)m;
    h->id = 0xF075;
    h->f1 = ph(av[1]);
    h->f2 = (u16)pi(av[2]);
    if (h->f2 == 0) h->f2 = 4;
    h->f3 = (u16)ph(av[3]);
    u32 avs = (u32)pi(av[4]);
    u32 ave = (u32)pi(av[5]);
    if (avs > ave) { u32 t = avs; avs = ave; ave = t; }

    ps("Init OK | ID="); px((u32)h->id);
    ps(" F1="); px(h->f1);
    ps(" F2="); pu(h->f2);
    ps(" F3="); px(h->f3);
    ps(" AV="); pu(avs); ps("-"); pu(ave); ps("\n");

    char in[32];
    for (;;) {
        ps("\n[1]Write [2]Delete [3]Mem/Inspect [4]Write ABC [q]Exit > ");
        if (rl(in, sizeof(in)) < 0) break;
        if (in[0] == 'q' || in[0] == 'Q' || in[0] == '0') break;
        if (in[0] == '1') wf(m, h, avs, ave);
        else if (in[0] == '2') df(m);
        else if (in[0] == '3') mf(m, avs, ave);
        else if (in[0] == '4') wabc(m, h, avs, ave);
        else ps("Invalid choice\n");
    }

    su(m, MSZ);
    ps("Unmapped & Exit.\n");
    se(0);
}

// Freestanding program entry point: extracts argc/argv from the stack, aligns %rsp, and calls run()
__attribute__((naked)) void _start(void) {
    __asm__ volatile (
        "mov (%rsp), %rdi\n"
        "lea 8(%rsp), %rsi\n"
        "and $-16, %rsp\n"
        "call run\n"
        "mov $60, %rax\n"
        "xor %rdi, %rdi\n"
        "syscall\n"
    );
}
