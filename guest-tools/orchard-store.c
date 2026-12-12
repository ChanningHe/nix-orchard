/*
 * orchard-store: the guest side of the orchard stream disk (design.md, "Wire format (v1)").
 *
 *   orchard-store unpack <nonce>
 *     Verify the PUT on /dev/rmd0 (header, nonce, ranges, sha256 of the payload), then
 *     mount s2 read-write on /nix/store, remove the declared outputs from it, unpack every
 *     STORE NAR into it and the BUILD NAR into /build, write the output names and the
 *     build script into /private/var/run/orchard, remount s2 read-only and mount s3 over
 *     it as a union.
 *   orchard-store pack <nonce>
 *     Unmount the union, mount s3 alone read-only, dump each declared output that exists
 *     as a NAR and commit them as an OUT stream on /dev/rmd0 (header block written last).
 *   orchard-store fill <nonce>
 *     The warm snapshot capture's first boot: verify the PUT like unpack, mount s2
 *     read-write on /nix/store, remove the declared outputs and unpack every STORE NAR
 *     into it, remount s2 read-only and have the host write the root disk file back
 *     (sync, then DKIOCSYNCHRONIZECACHE: XnuDisk writes only reach Linux's page cache
 *     until a flush). The BUILD and RUN entries are left unused and s3 is not mounted.
 *   orchard-store mount
 *     The capture's second boot: mount s2 read-only on /nix/store (no-op when it is).
 *
 * Exit status: 0 ok; 90 the PUT failed verification and nothing was touched; 91 the PUT
 * failed to parse or unpack; 92 a mount after unpacking failed; 95 no OUT was committed;
 * 2 usage.
 *
 * The Linux build (unit tests) takes the paths that stand in for the devices and mounts:
 *   orchard-store unpack <nonce> <stream> <store> <build> <state>
 *   orchard-store pack <nonce> <stream> <store> <state>
 *   orchard-store fill <nonce> <stream> <store>
 *   orchard-store mount
 */
#include "orchard-store.h"

/* ---------------------------------------------------------------- state between unpack and pack */

static int write_state_file(int statefd, const char *name, struct rd *r, const struct ent *e, const struct index *ix) {
	int fd = openat(statefd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0) return syserr("cannot create state file");
	int rc = 0;
	if (e) {
		r->pos = e->off;
		r->end = e->off + e->len;
		rc = rd_take(r, NULL, fd, e->len);
	}
	for (uint64_t i = 0; ix && i < ix->n && !rc; i++)
		if (ix->e[i].kind == K_OUTPUT)
			if (write_full(fd, ix->e[i].name, strlen(ix->e[i].name)) || write_full(fd, "\n", 1))
				rc = syserr("write state file");
	if (!rc && fchmod(fd, e ? 0700 : 0600)) rc = syserr("chmod");
	if (close(fd) && !rc) rc = syserr("close");
	if (rc) unlinkat(statefd, name, 0);
	return rc;
}

/* The output names unpack recorded; the guest can rewrite them, so they are checked again. */
static int read_outputs(const char *state, struct names *ns) {
	static char buf[MAX_COUNT * (STORE_NAME_MAX + 1) + 1];
	path_set(state, OUTPUTS_FILE);
	int dfd = open_dir(state);
	int fd = dfd < 0 ? -1 : openat(dfd, OUTPUTS_FILE, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	size_t len = 0;
	if (fd < 0) return syserr("open");
	for (;;) {
		ssize_t n = read(fd, buf + len, sizeof(buf) - 1 - len);
		if (n < 0 && errno == EINTR) continue;
		if (n < 0) return syserr("read");
		if (n == 0) break;
		len += (size_t)n;
		if (len == sizeof(buf) - 1) return bad("output list too long");
	}
	close(fd);
	close(dfd);
	buf[len] = '\0';
	ns->v = calloc(MAX_COUNT, sizeof(*ns->v));
	ns->n = 0;
	if (!ns->v) return bad("out of memory");
	for (char *s = buf; *s;) {
		char *nl = s;
		while (*nl && *nl != '\n') nl++;
		if (*nl != '\n' || ns->n == MAX_COUNT || !is_store_name(s, (uint64_t)(nl - s))) return bad("bad output list");
		*nl = '\0';
		ns->v[ns->n++] = s;
		s = nl + 1;
	}
	return 0;
}

static int unpack_store(struct rd *r, const struct index *ix, int storefd, const char *store) {
	for (uint64_t i = 0; i < ix->n; i++) {
		const struct ent *e = &ix->e[i];
		path_set(store, e->name);
		if (e->kind == K_OUTPUT && remove_tree(storefd, e->name, 0)) return -1;
	}
	for (uint64_t i = 0; i < ix->n; i++) {
		const struct ent *e = &ix->e[i];
		path_set(store, e->name);
		if (e->kind == K_STORE && restore_blob(r, e, storefd, e->name, &STORE_RULES)) return -1;
	}
	return 0;
}

static int unpack_all(struct rd *r, const struct index *ix, const struct paths *p, int fill) {
	const struct ent *run = NULL;
	int storefd = open_dir(p->store);
	if (storefd < 0 || unpack_store(r, ix, storefd, p->store)) return -1;
	if (fill) return 0;
	int buildfd = open_dir(p->build);
	if (mkdir(p->state, 0700) && errno != EEXIST) {
		path_set(p->state, NULL);
		return syserr("mkdir");
	}
	int statefd = open_dir(p->state);
	if (buildfd < 0 || statefd < 0) return -1;
	for (uint64_t i = 0; i < ix->n; i++) {
		const struct ent *e = &ix->e[i];
		if (e->kind == K_BUILD) {
			path_set(p->build, NULL);
			if (restore_blob(r, e, buildfd, NULL, &BUILD_RULES)) return -1;
		} else if (e->kind == K_RUN) {
			run = e;
		}
	}
	path_set(p->state, NULL);
	if (write_state_file(statefd, OUTPUTS_FILE, r, NULL, ix)) return -1;
	return write_state_file(statefd, RUN_FILE, r, run, NULL);
}

enum cmd { CMD_UNPACK, CMD_PACK, CMD_FILL };

/* ---------------------------------------------------------------- platform */

#ifndef __linux__
/* The guest: stream disk md0, store image s2 and scratch s3 on the root disk. */
struct statfs {
	uint32_t f_bsize;
	int32_t f_iosize;
	uint64_t f_blocks, f_bfree, f_bavail, f_files, f_ffree;
	int32_t f_fsid[2];
	uint32_t f_owner, f_type, f_flags, f_fssubtype;
	char f_fstypename[16];
	char f_mntonname[1024];
	char f_mntfromname[1024];
	uint32_t f_flags_ext;
	uint32_t f_reserved[7];
};
_Static_assert(sizeof(struct statfs) == 2168, "Darwin arm64 struct statfs");
struct hfs_mount_args {
	const char *fspec;
	uint32_t hfs_uid, hfs_gid;
	uint16_t hfs_mask;
	uint32_t hfs_encoding;
	struct {
		int tz_minuteswest, tz_dsttime;
	} hfs_timezone;
	int flags, journal_tbuffer_size, journal_flags, journal_disable;
};
int ioctl(int, unsigned long, ...);
int statfs(const char *, struct statfs *);
int mount(const char *, const char *, int, void *);
int unmount(const char *, int);
void sync(void);

#define MNT_RDONLY 0x00000001
#define MNT_UNION 0x00000020
#define MNT_UPDATE 0x00010000
#define MNT_FORCE 0x00080000
#define DKIOCGETBLOCKSIZE 0x40046418UL
#define DKIOCGETBLOCKCOUNT 0x40086419UL
#define DKIOCSYNCHRONIZECACHE 0x20006416UL
#define ROOT_RAW_DEV "/dev/rdisk0"
#define STORE_DIR "/nix/store"
#define STORE_DEV "/dev/disk0s2"
#define SCRATCH_DEV "/dev/disk0s3"
#define SCRATCH_RO_DIR "/private/var/orchard"

static int plat_paths(int argc, char **argv, enum cmd cmd, struct paths *p) {
	(void)argv;
	(void)cmd;
	p->stream = "/dev/rmd0";
	p->store = STORE_DIR;
	p->build = "/build";
	p->state = "/private/var/run/orchard";
	return argc == 3 ? 0 : -1;
}

static int dev_size(int fd, uint64_t *size) {
	uint32_t bs = 0;
	uint64_t count = 0;
	if (ioctl(fd, DKIOCGETBLOCKSIZE, &bs) || ioctl(fd, DKIOCGETBLOCKCOUNT, &count)) return -1;
	*size = (uint64_t)bs * count;
	return 0;
}

/* Mount flags are always explicit: /sbin/mount -u drops MNT_UNION (p4). */
static int hfs_mount(const char *dev, const char *dir, int flags) {
	struct hfs_mount_args a;
	memset(&a, 0, sizeof(a));
	a.fspec = dev;
	a.hfs_uid = a.hfs_gid = (uint32_t)-1;
	a.hfs_mask = (uint16_t)-1;
	a.hfs_encoding = (uint32_t)-1;
	if (mount("hfs", dir, flags, &a) == 0) return 0;
	path_set(dir, NULL);
	return syserr(dev);
}

static int store_open_rw(void) {
	static struct statfs sf;
	if (statfs(STORE_DIR, &sf)) return syserr("statfs " STORE_DIR);
	if (strcmp(sf.f_mntonname, STORE_DIR)) return hfs_mount(STORE_DEV, STORE_DIR, 0);
	if (strcmp(sf.f_mntfromname, STORE_DEV)) return bad("unexpected file system on " STORE_DIR);
	return hfs_mount(STORE_DEV, STORE_DIR, MNT_UPDATE);
}

/* XnuDisk turns the flush into an fsync of the whole disk file on the Linux side. */
static int flush_disk(void) {
	sync();
	int fd = open(ROOT_RAW_DEV, O_RDONLY | O_CLOEXEC);
	path_set(ROOT_RAW_DEV, NULL);
	if (fd < 0) return syserr("open");
	int rc = ioctl(fd, DKIOCSYNCHRONIZECACHE) ? syserr("DKIOCSYNCHRONIZECACHE") : 0;
	close(fd);
	return rc;
}

static int store_seal(int fill) {
	if (hfs_mount(STORE_DEV, STORE_DIR, MNT_UPDATE | MNT_RDONLY)) return -1;
	return fill ? flush_disk() : hfs_mount(SCRATCH_DEV, STORE_DIR, MNT_UNION);
}

static int store_mount_ro(void) {
	static struct statfs sf;
	if (statfs(STORE_DIR, &sf)) return syserr("statfs " STORE_DIR);
	if (strcmp(sf.f_mntonname, STORE_DIR)) return hfs_mount(STORE_DEV, STORE_DIR, MNT_RDONLY);
	return strcmp(sf.f_mntfromname, STORE_DEV) ? bad("unexpected file system on " STORE_DIR) : 0;
}

/* Read the outputs from s3 alone, so leftover builder processes cannot change them. */
static const char *out_source(const struct paths *p) {
	(void)p;
	if (unmount(STORE_DIR, MNT_FORCE)) {
		syserr("unmount " STORE_DIR);
		return NULL;
	}
	if (mkdir(SCRATCH_RO_DIR, 0700) && errno != EEXIST) {
		syserr("mkdir " SCRATCH_RO_DIR);
		return NULL;
	}
	return hfs_mount(SCRATCH_DEV, SCRATCH_RO_DIR, MNT_RDONLY) ? NULL : SCRATCH_RO_DIR;
}
#else
static int plat_paths(int argc, char **argv, enum cmd cmd, struct paths *p) {
	static const int nargs[] = {[CMD_UNPACK] = 7, [CMD_PACK] = 6, [CMD_FILL] = 5};
	if (argc != nargs[cmd]) return -1;
	p->stream = argv[3];
	p->store = argv[4];
	p->build = cmd == CMD_UNPACK ? argv[5] : NULL;
	p->state = cmd == CMD_UNPACK ? argv[6] : cmd == CMD_PACK ? argv[5] : NULL;
	return 0;
}

static int dev_size(int fd, uint64_t *size) {
	struct stat st;
	if (fstat(fd, &st)) return -1;
	*size = (uint64_t)st.st_size;
	return 0;
}

static int store_open_rw(void) {
	return 0;
}

static int store_seal(int fill) {
	(void)fill;
	return 0;
}

static int store_mount_ro(void) {
	return 0;
}

static const char *out_source(const struct paths *p) {
	return p->store;
}
#endif

/* ---------------------------------------------------------------- commands */

static int cmd_unpack(const struct paths *p, const uint8_t nonce[16], int fill) {
	struct rd r = {-1, malloc(CHUNK), 0, UINT64_MAX, 0, 0, 0};
	struct index ix;
	uint8_t *index;
	uint64_t index_off, size;
	path_set(p->stream, NULL);
	r.fd = open(p->stream, O_RDONLY | O_CLOEXEC);
	if (r.fd < 0 || dev_size(r.fd, &size)) {
		syserr("open stream");
		return EXIT_VERIFY;
	}
	if (!r.buf || verify_put(&r, nonce, size, &index, &index_off)) return EXIT_VERIFY;
	if (parse_index(index, r.plen - index_off, index_off, &ix) || store_open_rw() || unpack_all(&r, &ix, p, fill))
		return EXIT_UNPACK;
	return store_seal(fill) ? EXIT_MOUNT : 0;
}

static int cmd_pack(const struct paths *p, const uint8_t nonce[16]) {
	struct names outs;
	uint64_t size;
	if (read_outputs(p->state, &outs)) return EXIT_PACK;
	const char *src = out_source(p);
	int srcfd = src ? open_dir(src) : -1;
	if (srcfd < 0) return EXIT_PACK;
	path_set(p->stream, NULL);
	int fd = open(p->stream, O_RDWR | O_CLOEXEC);
	if (fd < 0 || dev_size(fd, &size)) {
		syserr("open stream");
		return EXIT_PACK;
	}
	return write_out(fd, size, srcfd, &outs, nonce) ? EXIT_PACK : 0;
}

static int parse_nonce(const char *s, uint8_t out[16]) {
	if (strlen(s) != 32) return -1;
	for (int i = 0; i < 32; i++) {
		char c = s[i];
		int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
		if (v < 0) return -1;
		out[i / 2] = (uint8_t)(i % 2 ? out[i / 2] | v : v << 4);
	}
	return 0;
}

int main(int argc, char **argv) {
	static const char *const names[] = {[CMD_UNPACK] = "unpack", [CMD_PACK] = "pack", [CMD_FILL] = "fill"};
	struct paths p;
	uint8_t nonce[16];
	enum cmd cmd = CMD_UNPACK;
	if (argc == 2 && strcmp(argv[1], "mount") == 0) return store_mount_ro() ? EXIT_MOUNT : 0;
	while (argc > 1 && cmd <= CMD_FILL && strcmp(argv[1], names[cmd])) cmd++;
	if (argc < 3 || cmd > CMD_FILL || plat_paths(argc, argv, cmd, &p)) {
		fprintf(stderr, "usage: orchard-store unpack|pack|fill <nonce> | mount\n");
		return EXIT_USAGE;
	}
	if (parse_nonce(argv[2], nonce)) {
		fprintf(stderr, "orchard-store: nonce must be 32 lower-case hex digits\n");
		return cmd == CMD_PACK ? EXIT_PACK : EXIT_VERIFY;
	}
	return cmd == CMD_PACK ? cmd_pack(&p, nonce) : cmd_unpack(&p, nonce, cmd == CMD_FILL);
}

