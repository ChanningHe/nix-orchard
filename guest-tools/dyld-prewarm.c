/*
 * dyld-prewarm: build dyld-27104 on-disk PrebuiltLoaderSets ("closures") for the
 * Mach-O executables of a set of store paths, without running any of them.
 * Runs in the warm-snapshot capture VM, so every closure it installs is shared
 * by all builds restored from that snapshot.
 *
 * Rules:
 *  - roots come from argv or -f <file> (one path per line);
 *  - candidates are entries of <root>/bin and <root>/sbin (one level) and of
 *    <root>/libexec (recursive) that are regular files or symlinks to regular files;
 *  - a candidate is run only if its resolved target is an executable Mach-O
 *    (thin arm64/arm64e MH_EXECUTE, or a fat file with such a slice); scripts
 *    and everything else are skipped without being executed;
 *  - each candidate is spawned by its invocation path (a symlink is its own
 *    entry, dyld keys the closure on the path it was launched by) with only
 *    DYLD_JUST_BUILD_CLOSURE=1 and a fixed PATH, stdin/stdout/stderr on
 *    /dev/null and fd 3 on a private temp file; dyld builds the closure and
 *    exits before main;
 *  - each child is killed after -t seconds; -j children run in parallel;
 *  - dyld's fd-3 record is validated (see parse_record) and installed as
 *    <dir>/<cdhash>-<pathhash>.dyld4 with the boot token in the com.apple.dyld
 *    xattr, via a temp file, fsync and rename; a record that fails validation is
 *    never installed and makes the exit status 3;
 *  - -l <file> lists the invocation paths whose closure was installed.
 *
 * Self-check (-c <built_list>): picks a probe from a -l list (an entry ending in
 * /bin/true, else the first), runs <probe> --version with DYLD_PRINT_LOADERS=1
 * and exits 0 only if every image dyld reports uses a PrebuiltLoader.
 *
 * Exit status: 0 ok; 2 usage; 3 a record was rejected; 4 there were candidates
 * but no closure was built (e.g. DarwinVariant.plist missing, so dyld never
 * writes fd 3); 5 self-check found a JustInTimeLoader; 1 other errors.
 *
 * fd-3 record (dyld-27104 RuntimeState::saveAppPrebuiltLoaderSetToDescriptor,
 * /usr/lib/dyld 0x478ac, little-endian):
 *   0x00 u64 version            == 1
 *   0x08 u8  pathhash[8]        == token[36..44]
 *   0x10 u8  cdhash[20]
 *   0x24 u8  token[44]          boothash[20] | dyld uuid[16] | pathhash[8]
 *   0x50 u32 size               PrebuiltLoaderSet byte count
 *   0x54 u32 pad
 *   0x58 PrebuiltLoaderSet[size] starts with magic "d4ps"
 */
#include <stddef.h>
#include <stdint.h>

#define XATTR_NAME "com.apple.dyld"

#ifdef __linux__
/* Host unit-test build (dyld-prewarm-test.c) */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

static int set_token_xattr(int fd, const void *token, size_t len) {
	return fsetxattr(fd, "user." XATTR_NAME, token, len, 0);
}
#else
/* Freestanding Darwin arm64 libSystem.B.dylib declarations (zero SDK headers) */
typedef long ssize_t;
typedef int pid_t;
typedef int64_t off_t;
extern void *__stdoutp;
extern void *__stderrp;
#define stdout __stdoutp
#define stderr __stderrp
extern int *__error(void);
#define errno (*__error())

struct timespec {
	int64_t tv_sec;
	long tv_nsec;
};
struct stat {
	int32_t st_dev;
	uint16_t st_mode;
	uint16_t st_nlink;
	uint64_t st_ino;
	uint32_t st_uid;
	uint32_t st_gid;
	int32_t st_rdev;
	struct timespec st_atimespec, st_mtimespec, st_ctimespec, st_birthtimespec;
	int64_t st_size;
	int64_t st_blocks;
	int32_t st_blksize;
	uint32_t st_flags;
	uint32_t st_gen;
	int32_t st_lspare;
	int64_t st_qspare[2];
};
_Static_assert(sizeof(struct stat) == 144, "Darwin arm64 struct stat");
struct dirent {
	uint64_t d_ino;
	uint64_t d_seekoff;
	uint16_t d_reclen;
	uint16_t d_namlen;
	uint8_t d_type;
	char d_name[1024];
};
typedef struct orchard_dir DIR;

int printf(const char *, ...);
int fprintf(void *, const char *, ...);
int snprintf(char *, size_t, const char *, ...);
int fflush(void *);
char *strerror(int);
void *malloc(size_t);
void *calloc(size_t, size_t);
void free(void *);
void *memcpy(void *, const void *, size_t);
void *memset(void *, int, size_t);
int memcmp(const void *, const void *, size_t);
size_t strlen(const char *);
int strcmp(const char *, const char *);
int strncmp(const char *, const char *, size_t);
char *strdup(const char *);
long strtol(const char *, char **, int);
int open(const char *, int, ...);
int close(int);
ssize_t read(int, void *, size_t);
ssize_t write(int, const void *, size_t);
ssize_t pread(int, void *, size_t, off_t);
int unlink(const char *);
int rename(const char *, const char *);
int fchmod(int, uint16_t);
int fsync(int);
int access(const char *, int);
int stat(const char *, struct stat *);
int lstat(const char *, struct stat *);
int fstat(int, struct stat *);
DIR *opendir(const char *);
struct dirent *readdir(DIR *);
int closedir(DIR *);
int fsetxattr(int, const char *, const void *, size_t, uint32_t, int);
pid_t fork(void);
int execve(const char *, char *const[], char *const[]);
int dup2(int, int);
__attribute__((noreturn)) void _exit(int);
pid_t getpid(void);
int kill(pid_t, int);
pid_t waitpid(pid_t, int *, int);
int usleep(uint32_t);
long sysconf(int);
int clock_gettime(int, struct timespec *);

#define PATH_MAX 1024
#define O_RDONLY 0x0000
#define O_WRONLY 0x0001
#define O_RDWR 0x0002
#define O_NOFOLLOW 0x0100
#define O_CREAT 0x0200
#define O_TRUNC 0x0400
#define O_CLOEXEC 0x01000000
#define S_IFMT 0170000
#define S_IFDIR 0040000
#define S_IFREG 0100000
#define S_IFLNK 0120000
#define S_ISDIR(m) (((m) & S_IFMT) == S_IFDIR)
#define S_ISREG(m) (((m) & S_IFMT) == S_IFREG)
#define S_ISLNK(m) (((m) & S_IFMT) == S_IFLNK)
#define X_OK 1
#define SIGKILL 9
#define WNOHANG 1
#define CLOCK_MONOTONIC 6
#define _SC_NPROCESSORS_ONLN 58

static int set_token_xattr(int fd, const void *token, size_t len) {
	return fsetxattr(fd, XATTR_NAME, token, len, 0, 0);
}
#endif

#define HDR_SIZE 0x58
#define TOKEN_SIZE 44
#define MAX_PBLS (64u << 20)
#define MAX_ROOTS_FILE (4u << 20)
#define MAX_CHECK_LOG (1u << 20)
#define MH_MAGIC_64_LE 0xfeedfacfu
#define FAT_MAGIC_BE 0xcafebabeu
#define FAT_MAGIC_64_BE 0xcafebabfu
#define CPU_TYPE_ARM64 0x0100000cu
#define MH_EXECUTE 2u
#define EXIT_REJECTED 3
#define EXIT_NOTHING_BUILT 4
#define EXIT_SELFCHECK_MISS 5

struct record {
	uint8_t pathhash[8];
	uint8_t cdhash[20];
	uint8_t token[TOKEN_SIZE];
	uint32_t size;
};

struct job {
	pid_t pid;
	char *path;
	char tmp[PATH_MAX];
	struct timespec start;
};

static char *child_path_env = "PATH=/usr/bin:/bin:/usr/sbin:/sbin";
static const char *out_dir = "/private/var/db/com.apple.dyld/closure";
static const char *tmp_dir = "/private/var/tmp";
static int timeout_s = 10;
static int verbose;
static int built_fd = -1;
static unsigned n_cand, n_skip, n_built, n_reject, n_nooutput, n_timeout;

static uint32_t rd32le(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t rd32be(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static uint64_t rd64le(const uint8_t *p) { return rd32le(p) | (uint64_t)rd32le(p + 4) << 32; }

static int thin_is_exec(const uint8_t *h) {
	return rd32le(h) == MH_MAGIC_64_LE && rd32le(h + 4) == CPU_TYPE_ARM64 && rd32le(h + 12) == MH_EXECUTE;
}

static int fat_has_exec(int fd, const uint8_t *h, size_t n) {
	int is64 = rd32be(h) == FAT_MAGIC_64_BE;
	uint32_t nfat = rd32be(h + 4), stride = is64 ? 32 : 20;
	for (uint32_t i = 0; i < nfat && 8 + (uint64_t)(i + 1) * stride <= n; i++) {
		const uint8_t *a = h + 8 + i * stride;
		if (rd32be(a) != CPU_TYPE_ARM64) continue;
		uint64_t off = is64 ? ((uint64_t)rd32be(a + 8) << 32 | rd32be(a + 12)) : rd32be(a + 8);
		uint8_t s[16];
		if (pread(fd, s, sizeof s, (off_t)off) == (ssize_t)sizeof s && thin_is_exec(s)) return 1;
	}
	return 0;
}

/* 1 if the file at path (symlinks followed) is an executable arm64 Mach-O */
static int is_macho_exec(const char *path) {
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) return 0;
	uint8_t h[4096];
	ssize_t n = pread(fd, h, sizeof h, 0);
	int ok = 0;
	if (n >= 16 && thin_is_exec(h)) {
		ok = 1;
	} else if (n >= 8 && (rd32be(h) == FAT_MAGIC_BE || rd32be(h) == FAT_MAGIC_64_BE)) {
		ok = fat_has_exec(fd, h, (size_t)n);
	}
	close(fd);
	return ok && access(path, X_OK) == 0;
}

static const char *check_header(const uint8_t *h, struct record *r, int64_t file_size) {
	static const uint8_t zero[20];
	if (rd64le(h) != 1) return "version != 1";
	memcpy(r->pathhash, h + 0x08, 8);
	memcpy(r->cdhash, h + 0x10, 20);
	memcpy(r->token, h + 0x24, TOKEN_SIZE);
	r->size = rd32le(h + 0x50);
	if (memcmp(r->pathhash, r->token + 36, 8)) return "pathhash != token tail";
	if (!memcmp(r->cdhash, zero, 20)) return "zero cdhash";
	if (r->size == 0 || r->size > MAX_PBLS || (uint64_t)file_size != HDR_SIZE + (uint64_t)r->size)
		return "size mismatch";
	return NULL;
}

/* validate dyld's fd-3 record; returns its PrebuiltLoaderSet, or NULL with *why set */
static uint8_t *parse_record(const char *file, struct record *r, const char **why) {
	*why = NULL;
	int fd = open(file, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		*why = "open";
		return NULL;
	}
	struct stat st;
	uint8_t h[HDR_SIZE];
	uint8_t *body = NULL;
	if (fstat(fd, &st) || st.st_size == 0) {
		*why = "empty";
	} else if (st.st_size < HDR_SIZE || pread(fd, h, HDR_SIZE, 0) != HDR_SIZE) {
		*why = "short header";
	} else if (!(*why = check_header(h, r, st.st_size))) {
		body = malloc(r->size);
		if (!body || pread(fd, body, r->size, HDR_SIZE) != (ssize_t)r->size) {
			*why = "short body";
		} else if (memcmp(body, "d4ps", 4)) {
			*why = "bad PrebuiltLoaderSet magic";
		}
		if (*why) {
			free(body);
			body = NULL;
		}
	}
	close(fd);
	return body;
}

/* <cdhash lowercase hex>-<pathhash uppercase hex, byte order>.dyld4 */
static void closure_name(const struct record *r, char *out, size_t cap) {
	static const char lo[] = "0123456789abcdef", up[] = "0123456789ABCDEF";
	size_t n = 0;
	for (int i = 0; i < 20 && n + 2 < cap; i++) {
		out[n++] = lo[r->cdhash[i] >> 4];
		out[n++] = lo[r->cdhash[i] & 15];
	}
	if (n + 1 < cap) out[n++] = '-';
	for (int i = 0; i < 8 && n + 2 < cap; i++) {
		out[n++] = up[r->pathhash[i] >> 4];
		out[n++] = up[r->pathhash[i] & 15];
	}
	snprintf(out + n, cap - n, ".dyld4");
}

static int write_all(int fd, const void *buf, size_t len) {
	const uint8_t *p = buf;
	while (len > 0) {
		ssize_t n = write(fd, p, len);
		if (n < 0 && errno == 4 /* EINTR */) continue;
		if (n <= 0) return -1;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static int install(const struct record *r, const uint8_t *body, char *final, size_t cap) {
	char name[96], tmp[PATH_MAX];
	closure_name(r, name, sizeof name);
	snprintf(final, cap, "%s/%s", out_dir, name);
	snprintf(tmp, sizeof tmp, "%s/.tmp.%d", out_dir, (int)getpid());
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0) return -1;
	int ok = write_all(fd, body, r->size) == 0 && set_token_xattr(fd, r->token, TOKEN_SIZE) == 0 &&
		 fchmod(fd, 0644) == 0 && fsync(fd) == 0;
	ok = (close(fd) == 0) && ok;
	if (!ok || rename(tmp, final)) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

static void note_built(const char *path) {
	n_built++;
	if (built_fd >= 0 && (write_all(built_fd, path, strlen(path)) || write_all(built_fd, "\n", 1)))
		fprintf(stderr, "dyld-prewarm: cannot record %s in the built list\n", path);
}

static void finish(struct job *j, int status, int timed_out) {
	if (timed_out) {
		n_timeout++;
		fprintf(stderr, "dyld-prewarm: timeout %s\n", j->path);
	} else {
		struct record r;
		const char *why;
		uint8_t *body = parse_record(j->tmp, &r, &why);
		char final[PATH_MAX];
		if (body && install(&r, body, final, sizeof final) == 0) {
			note_built(j->path);
			if (verbose) printf("dyld-prewarm: built %s -> %s\n", j->path, final);
		} else if (body) {
			n_reject++;
			fprintf(stderr, "dyld-prewarm: install failed %s: %s\n", j->path, strerror(errno));
		} else if (!strcmp(why, "empty") || !strcmp(why, "open")) {
			n_nooutput++;
			fprintf(stderr, "dyld-prewarm: no closure from %s (status %d)\n", j->path, status);
		} else {
			n_reject++;
			fprintf(stderr, "dyld-prewarm: REJECT %s: %s\n", j->path, why);
		}
		free(body);
	}
	unlink(j->tmp);
	free(j->path);
	j->path = NULL;
	j->pid = 0;
}

static double since(const struct timespec *t) {
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return (double)(now.tv_sec - t->tv_sec) + (double)(now.tv_nsec - t->tv_nsec) / 1e9;
}

/* fork+exec with 0/1/2 on /dev/null and `capture_fd` on a fresh `capture` file */
static pid_t spawn_child(const char *path, char *const argv[], char *const envp[], int capture_fd,
			 const char *capture) {
	pid_t pid = fork();
	if (pid != 0) return pid;
	int null_in = open("/dev/null", O_RDONLY);
	int null_out = open("/dev/null", O_WRONLY);
	int cap = open(capture, O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
	if (null_in < 0 || null_out < 0 || cap < 0) _exit(126);
	dup2(null_in, 0);
	dup2(null_out, 1);
	dup2(null_out, 2);
	dup2(cap, capture_fd);
	for (int fd = 3; fd < 64; fd++)
		if (fd != capture_fd) close(fd);
	execve(path, argv, envp);
	_exit(127);
}

/* waitpid with a deadline; returns the status, sets *timed_out after SIGKILL */
static int wait_deadline(pid_t pid, const struct timespec *start, int *timed_out) {
	int st = 0;
	*timed_out = 0;
	for (;;) {
		pid_t p = waitpid(pid, &st, WNOHANG);
		if (p == pid || (p < 0 && errno != 4 /* EINTR */)) return st;
		if (since(start) > timeout_s) {
			kill(pid, SIGKILL);
			waitpid(pid, &st, 0);
			*timed_out = 1;
			return st;
		}
		usleep(2000);
	}
}

static void reap(struct job *jobs, int nj) {
	for (;;) {
		int any = 0;
		for (int i = 0; i < nj; i++) {
			struct job *j = &jobs[i];
			if (!j->pid) continue;
			int st;
			pid_t p = waitpid(j->pid, &st, WNOHANG);
			if (p == j->pid) {
				finish(j, st, 0);
				return;
			}
			if (since(&j->start) > timeout_s) {
				kill(j->pid, SIGKILL);
				waitpid(j->pid, &st, 0);
				finish(j, st, 1);
				return;
			}
			any = 1;
		}
		if (!any) return;
		usleep(2000);
	}
}

static void spawn(struct job *jobs, int nj, const char *path) {
	int slot;
	for (;;) {
		for (slot = 0; slot < nj && jobs[slot].pid; slot++) {
		}
		if (slot < nj) break;
		reap(jobs, nj);
	}
	struct job *j = &jobs[slot];
	snprintf(j->tmp, sizeof j->tmp, "%s/dyld-prewarm.%d.%d", tmp_dir, (int)getpid(), slot);
	char *argv[] = {(char *)path, NULL};
	char *envp[] = {"DYLD_JUST_BUILD_CLOSURE=1", child_path_env, NULL};
	clock_gettime(CLOCK_MONOTONIC, &j->start);
	j->pid = spawn_child(path, argv, envp, 3, j->tmp);
	if (j->pid < 0) {
		j->pid = 0;
		n_nooutput++;
		fprintf(stderr, "dyld-prewarm: fork for %s: %s\n", path, strerror(errno));
		return;
	}
	j->path = strdup(path);
}

static void consider(struct job *jobs, int nj, const char *path) {
	struct stat ls, st;
	if (lstat(path, &ls) || !(S_ISREG(ls.st_mode) || S_ISLNK(ls.st_mode))) return;
	if (stat(path, &st) || !S_ISREG(st.st_mode)) return;
	n_cand++;
	if (!is_macho_exec(path)) {
		n_skip++;
		if (verbose) printf("dyld-prewarm: skip (not a Mach-O executable) %s\n", path);
		return;
	}
	spawn(jobs, nj, path);
}

static int is_dot(const char *n) { return n[0] == '.' && (!n[1] || (n[1] == '.' && !n[2])); }

static void walk(struct job *jobs, int nj, const char *dir, int recurse) {
	DIR *d = opendir(dir);
	if (!d) return;
	struct dirent *e;
	while ((e = readdir(d))) {
		if (is_dot(e->d_name)) continue;
		char p[PATH_MAX];
		if (snprintf(p, sizeof p, "%s/%s", dir, e->d_name) >= (int)sizeof p) continue;
		struct stat ls;
		if (lstat(p, &ls)) continue;
		if (S_ISDIR(ls.st_mode)) {
			if (recurse) walk(jobs, nj, p, 1);
			continue;
		}
		consider(jobs, nj, p);
	}
	closedir(d);
}

static void root(struct job *jobs, int nj, const char *r) {
	static const struct {
		const char *sub;
		int recurse;
	} dirs[] = {{"bin", 0}, {"sbin", 0}, {"libexec", 1}};
	for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) {
		char p[PATH_MAX];
		if (snprintf(p, sizeof p, "%s/%s", r, dirs[i].sub) < (int)sizeof p) walk(jobs, nj, p, dirs[i].recurse);
	}
}

/* Read a whole file (at most `cap` bytes) into a NUL-terminated buffer. */
static char *slurp(const char *path, size_t cap, size_t *len) {
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) return NULL;
	char *buf = malloc(cap + 1);
	size_t n = 0;
	while (buf && n < cap) {
		ssize_t r = read(fd, buf + n, cap - n);
		if (r < 0 && errno == 4 /* EINTR */) continue;
		if (r <= 0) break;
		n += (size_t)r;
	}
	close(fd);
	if (buf) buf[n] = 0;
	*len = n;
	return buf;
}

static int roots_from_file(struct job *jobs, int nj, const char *file) {
	size_t len;
	char *buf = slurp(file, MAX_ROOTS_FILE, &len);
	if (!buf) {
		fprintf(stderr, "dyld-prewarm: cannot read %s: %s\n", file, strerror(errno));
		return -1;
	}
	char *line = buf;
	for (size_t i = 0; i <= len; i++) {
		if (buf[i] != '\n' && buf[i] != 0) continue;
		buf[i] = 0;
		if (line[0]) root(jobs, nj, line);
		line = buf + i + 1;
	}
	free(buf);
	return 0;
}

static unsigned count_substr(const char *hay, const char *needle) {
	unsigned c = 0;
	size_t n = strlen(needle);
	for (const char *p = hay; *p; p++)
		if (!strncmp(p, needle, n)) c++;
	return c;
}

static unsigned count_closures(void) {
	unsigned c = 0;
	DIR *d = opendir(out_dir);
	if (!d) return 0;
	struct dirent *e;
	while ((e = readdir(d))) {
		size_t n = strlen(e->d_name);
		if (n > 6 && !strcmp(e->d_name + n - 6, ".dyld4")) c++;
	}
	closedir(d);
	return c;
}

/* The probe line of a built list: one ending in /bin/true, else the first. */
static char *pick_probe(const char *built_list) {
	size_t len;
	char *buf = slurp(built_list, MAX_ROOTS_FILE, &len);
	if (!buf) return NULL;
	char *first = NULL, *pick = NULL, *line = buf;
	for (size_t i = 0; i <= len && !pick; i++) {
		if (buf[i] != '\n' && buf[i] != 0) continue;
		buf[i] = 0;
		size_t n = strlen(line);
		if (n && !first) first = line;
		if (n >= 9 && !strcmp(line + n - 9, "/bin/true")) pick = line;
		line = buf + i + 1;
	}
	char *probe = (pick || first) ? strdup(pick ? pick : first) : NULL;
	free(buf);
	return probe;
}

static int run_probe(const char *probe) {
	char log[PATH_MAX];
	snprintf(log, sizeof log, "%s/dyld-prewarm.check.%d", tmp_dir, (int)getpid());
	char *argv[] = {(char *)probe, "--version", NULL};
	char *envp[] = {"DYLD_PRINT_LOADERS=1", child_path_env, NULL};
	struct timespec start;
	clock_gettime(CLOCK_MONOTONIC, &start);
	pid_t pid = spawn_child(probe, argv, envp, 2, log);
	if (pid < 0) {
		fprintf(stderr, "dyld-prewarm: fork for %s: %s\n", probe, strerror(errno));
		return 1;
	}
	int timed_out;
	wait_deadline(pid, &start, &timed_out);
	size_t len;
	char *out = slurp(log, MAX_CHECK_LOG, &len);
	unlink(log);
	unsigned pre = out ? count_substr(out, "using PrebuiltLoader ") : 0;
	unsigned jit = out ? count_substr(out, "using JustInTimeLoader ") : 0;
	free(out);
	printf("dyld-prewarm: selfcheck probe=%s prebuilt=%u jit=%u timed_out=%d closures=%u\n", probe, pre, jit,
	       timed_out, count_closures());
	return pre > 0 && jit == 0 ? 0 : EXIT_SELFCHECK_MISS;
}

static int selfcheck(const char *built_list) {
	char *probe = pick_probe(built_list);
	if (!probe) {
		printf("dyld-prewarm: selfcheck no probe in %s closures=%u\n", built_list, count_closures());
		return EXIT_SELFCHECK_MISS;
	}
	int rc = run_probe(probe);
	free(probe);
	return rc;
}

static void usage(void) {
	fprintf(stderr, "usage: dyld-prewarm [-j jobs] [-t timeout_s] [-o closure_dir] [-T tmp_dir] [-l built_list] [-v]\n"
			"                    (-f roots_file | root...)\n"
			"       dyld-prewarm [-t timeout_s] [-o closure_dir] [-T tmp_dir] -c built_list\n");
	_exit(2);
}

static int run(int nj, const char *roots_file, char **roots, int nroots) {
	struct job *jobs = calloc((size_t)nj, sizeof *jobs);
	if (!jobs) return 1;
	struct timespec t0;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	int rc = roots_file ? roots_from_file(jobs, nj, roots_file) : 0;
	for (int i = 0; i < nroots; i++) root(jobs, nj, roots[i]);
	for (;;) {
		int busy = 0;
		for (int i = 0; i < nj; i++) busy |= jobs[i].pid != 0;
		if (!busy) break;
		reap(jobs, nj);
	}
	free(jobs);
	printf("dyld-prewarm: jobs=%d candidates=%u skipped=%u built=%u rejected=%u no_output=%u timeouts=%u secs=%.2f\n",
	       nj, n_cand, n_skip, n_built, n_reject, n_nooutput, n_timeout, since(&t0));
	if (rc) return 1;
	if (n_reject) return EXIT_REJECTED;
	return n_cand > n_skip && n_built == 0 ? EXIT_NOTHING_BUILT : 0;
}

int main(int argc, char **argv) {
	long nj = sysconf(_SC_NPROCESSORS_ONLN);
	const char *roots_file = NULL, *built_list = NULL, *check_list = NULL;
	int i = 1;
	for (; i < argc && argv[i][0] == '-'; i++) {
		const char *opt = argv[i];
		if (!strcmp(opt, "-v")) {
			verbose = 1;
			continue;
		}
		if (i + 1 >= argc || opt[1] == 0 || opt[2] != 0) usage();
		const char *val = argv[++i];
		switch (opt[1]) {
		case 'j': nj = strtol(val, NULL, 10); break;
		case 't': timeout_s = (int)strtol(val, NULL, 10); break;
		case 'o': out_dir = val; break;
		case 'T': tmp_dir = val; break;
		case 'f': roots_file = val; break;
		case 'l': built_list = val; break;
		case 'c': check_list = val; break;
		default: usage();
		}
	}
	if (timeout_s < 1) usage();
	if (check_list) return selfcheck(check_list);
	if (nj < 1 || (!roots_file && i == argc)) usage();
	if (built_list) {
		built_fd = open(built_list, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
		if (built_fd < 0) {
			fprintf(stderr, "dyld-prewarm: cannot create %s: %s\n", built_list, strerror(errno));
			return 1;
		}
	}
	int rc = run((int)nj, roots_file, argv + i, argc - i);
	if (built_fd >= 0 && close(built_fd)) rc = rc ? rc : 1;
	fflush(stdout);
	return rc;
}
