/*
 * orchard-mount-nfs: Minimal Darwin arm64 NFSv3 mounter for hosted XNU 25.5.0
 * (RestoreRamDisk lacks /sbin/mount_nfs, but kc-free.bin ships Apple's native
 * com.apple.filesystems.nfs kext supporting NFS_ARGSVERSION_XDR = 88).
 *
 * Usage:
 *   orchard-mount-nfs [options] <server_ip>:<export_path> <mountpoint>
 *
 * Options:
 *   --ro                    Read-only mount (MNT_RDONLY)
 *   --port <N>              NFS TCP port (default: 2049)
 *   --mountport <N>         MOUNT TCP port (default: same as --port)
 *   --rsize <N>             Read size in bytes (default: 65536)
 *   --wsize <N>             Write size in bytes (default: 65536)
 *   --readahead <N>         Readahead blocks (default: 16)
 *   --acreg <sec>           Regular file attr cache min/max seconds (default: 60)
 *   --acdir <sec>           Directory attr cache min/max seconds (default: 30)
 *   --local-socket <path>   Mount via AF_LOCAL Unix socket instead of TCP4
 *   --mntfrom <str>         Override f_mntfromname string
 *   --unmount <mountpoint>  Unmount a mounted filesystem
 */
#include <stdint.h>
#include <stddef.h>

extern void *__stderrp;
#define stderr __stderrp
extern int *__error(void);
#define errno (*__error())

int fprintf(void *, const char *, ...);
int printf(const char *, ...);
int snprintf(char *, size_t, const char *, ...);
char *strerror(int);
void *memset(void *, int, size_t);
void *memcpy(void *, const void *, size_t);
size_t strlen(const char *);
int strcmp(const char *, const char *);
char *strchr(const char *, int);
unsigned long strtoul(const char *, char **, int);
int mount(const char *type, const char *dir, int flags, void *data);
int unmount(const char *dir, int flags);

/* Darwin mount flags */
#define MNT_RDONLY  0x00000001
#define MNT_NOATIME 0x10000000
#define MNT_FORCE   0x00080000

/* Apple XNU bsd/nfs/nfs.h constants */
#define NFS_ARGSVERSION_XDR             88
#define NFS_XDRARGS_VERSION_0           0
#define NFS_MATTR_BITMAP_LEN            2
#define NFS_MFLAG_BITMAP_LEN            1

#define NFS_MATTR_FLAGS                 0
#define NFS_MATTR_NFS_VERSION           1
#define NFS_MATTR_READ_SIZE             3
#define NFS_MATTR_WRITE_SIZE            4
#define NFS_MATTR_READDIR_SIZE          5
#define NFS_MATTR_READAHEAD             6
#define NFS_MATTR_ATTRCACHE_REG_MIN     7
#define NFS_MATTR_ATTRCACHE_REG_MAX     8
#define NFS_MATTR_ATTRCACHE_DIR_MIN     9
#define NFS_MATTR_ATTRCACHE_DIR_MAX     10
#define NFS_MATTR_LOCK_MODE             11
#define NFS_MATTR_SOCKET_TYPE           14
#define NFS_MATTR_NFS_PORT              15
#define NFS_MATTR_MOUNT_PORT            16
#define NFS_MATTR_REQUEST_TIMEOUT       17
#define NFS_MATTR_FS_LOCATIONS          21
#define NFS_MATTR_MNTFLAGS              22
#define NFS_MATTR_MNTFROM               23
#define NFS_MATTR_LOCAL_NFS_PORT        29
#define NFS_MATTR_LOCAL_MOUNT_PORT      30

#define NFS_MFLAG_SOFT                  0
#define NFS_MFLAG_INTR                  1
#define NFS_MFLAG_RESVPORT              2
#define NFS_MFLAG_RDIRPLUS              6
#define NFS_MFLAG_NOACL                 12
#define NFS_MFLAG_NOQUOTA               15
#define NFS_MFLAG_MNTQUICK              17

#define NFS_LOCK_MODE_DISABLED          1
#define NFS_LOCK_MODE_LOCAL             2

#define BITMAP_SET(B, I)   ((B)[(I)/32] |= (1U << ((I)%32)))
#define BITMAP_CLR(B, I)   ((B)[(I)/32] &= ~(1U << ((I)%32)))
#define BITMAP_ISSET(B, I) (((B)[(I)/32] & (1U << ((I)%32))) != 0)

struct xdr_writer {
    uint8_t buf[8192];
    size_t  off;
    int     err;
};

static void xdr_put_u32_at(struct xdr_writer *w, size_t pos, uint32_t v) {
    w->buf[pos + 0] = (uint8_t)((v >> 24) & 0xff);
    w->buf[pos + 1] = (uint8_t)((v >> 16) & 0xff);
    w->buf[pos + 2] = (uint8_t)((v >> 8) & 0xff);
    w->buf[pos + 3] = (uint8_t)(v & 0xff);
}

static void xdr_u32(struct xdr_writer *w, uint32_t v) {
    if (w->err || w->off + 4 > sizeof(w->buf)) {
        w->err = 1;
        return;
    }
    xdr_put_u32_at(w, w->off, v);
    w->off += 4;
}

static void xdr_bitmap(struct xdr_writer *w, const uint32_t *bm, uint32_t len) {
    xdr_u32(w, len);
    for (uint32_t i = 0; i < len; i++) {
        xdr_u32(w, bm[i]);
    }
}

static void xdr_bytes(struct xdr_writer *w, const char *s, size_t len) {
    size_t padded = (len + 3U) & ~3U;
    xdr_u32(w, (uint32_t)len);
    if (w->err || w->off + padded > sizeof(w->buf)) {
        w->err = 1;
        return;
    }
    if (len > 0) {
        memcpy(w->buf + w->off, s, len);
    }
    if (padded > len) {
        memset(w->buf + w->off + len, 0, padded - len);
    }
    w->off += padded;
}

static void xdr_str(struct xdr_writer *w, const char *s) {
    xdr_bytes(w, s, strlen(s));
}

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [options] <server_ip>:<export_path> <mountpoint>\n"
        "       %s --unmount <mountpoint>\n"
        "Options:\n"
        "  --ro                    Mount read-only\n"
        "  --port <N>              NFS port (default 2049)\n"
        "  --mountport <N>         MOUNT port (default = --port)\n"
        "  --rsize <N>             Read size (default 65536)\n"
        "  --wsize <N>             Write size (default 65536)\n"
        "  --readahead <N>         Readahead blocks (default 16)\n"
        "  --acreg <sec>           Attr cache for files (default 60)\n"
        "  --acdir <sec>           Attr cache for dirs (default 30)\n"
        "  --local-socket <path>   Use AF_LOCAL socket for NFS & MOUNT\n"
        "  --mntfrom <str>         Custom mntfrom label\n",
        prog, prog);
}

int main(int argc, char **argv) {
    int ro = 0;
    int rdirplus = 0;
    uint32_t nfs_port = 2049;
    uint32_t mount_port = 0;
    uint32_t rsize = 65536;
    uint32_t wsize = 65536;
    uint32_t readahead = 16;
    uint32_t acreg = 60;
    uint32_t acdir = 30;
    const char *local_sock = NULL;
    const char *mntfrom = NULL;
    const char *spec = NULL;
    const char *mountpoint = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--unmount") == 0 && i + 1 < argc) {
            const char *mp = argv[++i];
            if (unmount(mp, 0) < 0 && unmount(mp, MNT_FORCE) < 0) {
                fprintf(stderr, "orchard-mount-nfs: unmount %s: %s\n", mp, strerror(errno));
                return 1;
            }
            printf("orchard-mount-nfs: unmounted %s\n", mp);
            return 0;
        } else if (strcmp(argv[i], "--ro") == 0) {
            ro = 1;
        } else if (strcmp(argv[i], "--rdirplus") == 0) {
            rdirplus = 1;
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            nfs_port = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--mountport") == 0 && i + 1 < argc) {
            mount_port = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--rsize") == 0 && i + 1 < argc) {
            rsize = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--wsize") == 0 && i + 1 < argc) {
            wsize = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--readahead") == 0 && i + 1 < argc) {
            readahead = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--acreg") == 0 && i + 1 < argc) {
            acreg = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--acdir") == 0 && i + 1 < argc) {
            acdir = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--local-socket") == 0 && i + 1 < argc) {
            local_sock = argv[++i];
        } else if (strcmp(argv[i], "--mntfrom") == 0 && i + 1 < argc) {
            mntfrom = argv[++i];
        } else if (argv[i][0] == '-') {
            usage(argv[0]);
            return 2;
        } else if (!spec) {
            spec = argv[i];
        } else if (!mountpoint) {
            mountpoint = argv[i];
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    if (!spec || !mountpoint) {
        usage(argv[0]);
        return 2;
    }
    if (mount_port == 0) {
        mount_port = nfs_port;
    }

    /* Parse server:export_path */
    const char *colon = strchr(spec, ':');
    if (!colon || colon == spec || colon[1] != '/') {
        fprintf(stderr, "orchard-mount-nfs: spec must be <server>:<abs_path>, got '%s'\n", spec);
        return 2;
    }
    char server[256];
    size_t slen = (size_t)(colon - spec);
    if (slen >= sizeof(server)) slen = sizeof(server) - 1;
    memcpy(server, spec, slen);
    server[slen] = '\0';
    const char *export_path = colon + 1;

    /* Assemble Apple XNU NFS_ARGSVERSION_XDR (88) mount args */
    uint32_t mattrs[NFS_MATTR_BITMAP_LEN] = {0, 0};
    uint32_t mflags_mask[NFS_MFLAG_BITMAP_LEN] = {0};
    uint32_t mflags_val[NFS_MFLAG_BITMAP_LEN] = {0};

    /* Mount flags: noresvport, noacl, noquota, intr, mntquick */
    BITMAP_SET(mflags_mask, NFS_MFLAG_RESVPORT);
    BITMAP_CLR(mflags_val,  NFS_MFLAG_RESVPORT);
    BITMAP_SET(mflags_mask, NFS_MFLAG_NOACL);
    BITMAP_SET(mflags_val,  NFS_MFLAG_NOACL);
    BITMAP_SET(mflags_mask, NFS_MFLAG_NOQUOTA);
    BITMAP_SET(mflags_val,  NFS_MFLAG_NOQUOTA);
    BITMAP_SET(mflags_mask, NFS_MFLAG_INTR);
    BITMAP_SET(mflags_val,  NFS_MFLAG_INTR);
    BITMAP_SET(mflags_mask, NFS_MFLAG_MNTQUICK);
    BITMAP_SET(mflags_val,  NFS_MFLAG_MNTQUICK);
    if (rdirplus) {
        BITMAP_SET(mflags_mask, NFS_MFLAG_RDIRPLUS);
        BITMAP_SET(mflags_val,  NFS_MFLAG_RDIRPLUS);
    }

    BITMAP_SET(mattrs, NFS_MATTR_FLAGS);
    BITMAP_SET(mattrs, NFS_MATTR_NFS_VERSION);
    BITMAP_SET(mattrs, NFS_MATTR_READ_SIZE);
    BITMAP_SET(mattrs, NFS_MATTR_WRITE_SIZE);
    BITMAP_SET(mattrs, NFS_MATTR_READAHEAD);
    BITMAP_SET(mattrs, NFS_MATTR_ATTRCACHE_REG_MIN);
    BITMAP_SET(mattrs, NFS_MATTR_ATTRCACHE_REG_MAX);
    BITMAP_SET(mattrs, NFS_MATTR_ATTRCACHE_DIR_MIN);
    BITMAP_SET(mattrs, NFS_MATTR_ATTRCACHE_DIR_MAX);
    BITMAP_SET(mattrs, NFS_MATTR_LOCK_MODE);
    BITMAP_SET(mattrs, NFS_MATTR_SOCKET_TYPE);
    if (local_sock) {
        BITMAP_SET(mattrs, NFS_MATTR_LOCAL_NFS_PORT);
        BITMAP_SET(mattrs, NFS_MATTR_LOCAL_MOUNT_PORT);
    } else {
        BITMAP_SET(mattrs, NFS_MATTR_NFS_PORT);
        BITMAP_SET(mattrs, NFS_MATTR_MOUNT_PORT);
    }
    BITMAP_SET(mattrs, NFS_MATTR_FS_LOCATIONS);
    BITMAP_SET(mattrs, NFS_MATTR_MNTFLAGS);
    if (mntfrom) {
        BITMAP_SET(mattrs, NFS_MATTR_MNTFROM);
    }

    int mntflags = (ro ? MNT_RDONLY : 0) | MNT_NOATIME;

    struct xdr_writer w;
    memset(&w, 0, sizeof(w));

    /* Header: version (88), total args length, xdr args version (0), mattrs bitmap, attrs length */
    xdr_u32(&w, NFS_ARGSVERSION_XDR);
    size_t args_len_off = w.off;
    xdr_u32(&w, 0);
    xdr_u32(&w, NFS_XDRARGS_VERSION_0);
    xdr_bitmap(&w, mattrs, NFS_MATTR_BITMAP_LEN);
    size_t attrs_len_off = w.off;
    xdr_u32(&w, 0);

    /* Attributes in strict bit-index order matching Apple's assemble_mount_args() */
    if (BITMAP_ISSET(mattrs, NFS_MATTR_FLAGS)) {
        xdr_bitmap(&w, mflags_mask, NFS_MFLAG_BITMAP_LEN);
        xdr_bitmap(&w, mflags_val, NFS_MFLAG_BITMAP_LEN);
    }
    if (BITMAP_ISSET(mattrs, NFS_MATTR_NFS_VERSION)) {
        xdr_u32(&w, 3); /* NFSv3 */
    }
    if (BITMAP_ISSET(mattrs, NFS_MATTR_READ_SIZE)) {
        xdr_u32(&w, rsize);
    }
    if (BITMAP_ISSET(mattrs, NFS_MATTR_WRITE_SIZE)) {
        xdr_u32(&w, wsize);
    }
    if (BITMAP_ISSET(mattrs, NFS_MATTR_READAHEAD)) {
        xdr_u32(&w, readahead);
    }
    if (BITMAP_ISSET(mattrs, NFS_MATTR_ATTRCACHE_REG_MIN)) {
        xdr_u32(&w, acreg);
        xdr_u32(&w, 0);
    }
    if (BITMAP_ISSET(mattrs, NFS_MATTR_ATTRCACHE_REG_MAX)) {
        xdr_u32(&w, acreg);
        xdr_u32(&w, 0);
    }
    if (BITMAP_ISSET(mattrs, NFS_MATTR_ATTRCACHE_DIR_MIN)) {
        xdr_u32(&w, acdir);
        xdr_u32(&w, 0);
    }
    if (BITMAP_ISSET(mattrs, NFS_MATTR_ATTRCACHE_DIR_MAX)) {
        xdr_u32(&w, acdir);
        xdr_u32(&w, 0);
    }
    if (BITMAP_ISSET(mattrs, NFS_MATTR_LOCK_MODE)) {
        xdr_u32(&w, NFS_LOCK_MODE_LOCAL);
    }
    if (BITMAP_ISSET(mattrs, NFS_MATTR_SOCKET_TYPE)) {
        xdr_str(&w, local_sock ? "ticotsord" : "tcp4");
    }
    if (BITMAP_ISSET(mattrs, NFS_MATTR_NFS_PORT)) {
        xdr_u32(&w, nfs_port);
    }
    if (BITMAP_ISSET(mattrs, NFS_MATTR_MOUNT_PORT)) {
        xdr_u32(&w, mount_port);
    }

    /* NFS_MATTR_FS_LOCATIONS */
    xdr_u32(&w, 1); /* numlocs = 1 */
    xdr_u32(&w, 1); /* servcnt = 1 */
    xdr_str(&w, local_sock ? "localhost" : server); /* server name */
    xdr_u32(&w, 1); /* addr count = 1 */
    xdr_str(&w, local_sock ? local_sock : server); /* universal address */
    xdr_u32(&w, 0); /* server info count = 0 */

    /* Count path components in export_path */
    uint32_t numcomps = 0;
    const char *p = export_path;
    while (*p == '/') p++;
    while (*p) {
        while (*p && *p != '/') p++;
        numcomps++;
        while (*p == '/') p++;
    }
    xdr_u32(&w, numcomps);
    p = export_path;
    while (*p == '/') p++;
    while (*p) {
        const char *cp = p;
        while (*p && *p != '/') p++;
        xdr_bytes(&w, cp, (size_t)(p - cp));
        while (*p == '/') p++;
    }
    xdr_u32(&w, 0); /* fsl info count = 0 */

    /* NFS_MATTR_MNTFLAGS */
    xdr_u32(&w, (uint32_t)mntflags);

    if (BITMAP_ISSET(mattrs, NFS_MATTR_MNTFROM)) {
        xdr_str(&w, mntfrom);
    }
    if (BITMAP_ISSET(mattrs, NFS_MATTR_LOCAL_NFS_PORT)) {
        xdr_str(&w, local_sock);
    }
    if (BITMAP_ISSET(mattrs, NFS_MATTR_LOCAL_MOUNT_PORT)) {
        xdr_str(&w, local_sock);
    }

    if (w.err) {
        fprintf(stderr, "orchard-mount-nfs: XDR buffer overflow\n");
        return 1;
    }

    /* Patch lengths per assemble_mount_args():
     *   args_length  = total_bytes (end_offset - args_len_off + 4)
     *   attrs_length = end_offset - attrs_len_off - 4
     */
    xdr_put_u32_at(&w, args_len_off, (uint32_t)(w.off - args_len_off + 4));
    xdr_put_u32_at(&w, attrs_len_off, (uint32_t)(w.off - attrs_len_off - 4));

    if (mount("nfs", mountpoint, mntflags, w.buf) < 0) {
        fprintf(stderr, "orchard-mount-nfs: mount(\"nfs\", \"%s\") from %s failed: errno=%d (%s)\n",
                mountpoint, spec, errno, strerror(errno));
        return 1;
    }

    printf("orchard-mount-nfs: mounted %s -> %s (NFSv3 %s%s, rsize=%u, wsize=%u, acreg=%us)\n",
           spec, mountpoint,
           local_sock ? local_sock : "tcp4",
           ro ? ",ro" : ",rw",
           rsize, wsize, acreg);
    return 0;
}
