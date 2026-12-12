/* Shared declarations of orchard-store (see orchard-store.c for what it does). */
#ifndef ORCHARD_STORE_H
#define ORCHARD_STORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __linux__
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#else
/* Freestanding Darwin arm64 libSystem.B.dylib declarations (zero SDK headers) */
typedef long ssize_t;
typedef int64_t off_t;
typedef uint16_t mode_t;
extern void *__stderrp;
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

int fprintf(void *, const char *, ...);
char *strerror(int);
void *malloc(size_t);
void *calloc(size_t, size_t);
void *realloc(void *, size_t);
void free(void *);
void *memcpy(void *, const void *, size_t);
void *memset(void *, int, size_t);
int memcmp(const void *, const void *, size_t);
size_t strlen(const char *);
int strcmp(const char *, const char *);
char *strdup(const char *);
void qsort(void *, size_t, size_t, int (*)(const void *, const void *));
int open(const char *, int, ...);
int openat(int, const char *, int, ...);
int close(int);
int dup(int);
ssize_t read(int, void *, size_t);
ssize_t write(int, const void *, size_t);
ssize_t pread(int, void *, size_t, off_t);
ssize_t pwrite(int, const void *, size_t, off_t);
int fstat(int, struct stat *);
int fstatat(int, const char *, struct stat *, int);
int mkdir(const char *, mode_t);
int mkdirat(int, const char *, mode_t);
int symlinkat(const char *, int, const char *);
ssize_t readlinkat(int, const char *, char *, size_t);
int unlinkat(int, const char *, int);
int fchmod(int, mode_t);
int futimens(int, const struct timespec[2]);
int utimensat(int, const char *, const struct timespec[2], int);
DIR *fdopendir(int);
struct dirent *readdir(DIR *);
int closedir(DIR *);

#define O_RDONLY 0x0000
#define O_WRONLY 0x0001
#define O_RDWR 0x0002
#define O_NOFOLLOW 0x0100
#define O_CREAT 0x0200
#define O_EXCL 0x0800
#define O_DIRECTORY 0x100000
#define O_CLOEXEC 0x01000000
#define AT_SYMLINK_NOFOLLOW 0x0020
#define AT_REMOVEDIR 0x0080
#define S_IFMT 0170000
#define S_IFDIR 0040000
#define S_IFREG 0100000
#define S_IFLNK 0120000
#define S_IXUSR 0000100
#define S_ISDIR(m) (((m) & S_IFMT) == S_IFDIR)
#define S_ISREG(m) (((m) & S_IFMT) == S_IFREG)
#define S_ISLNK(m) (((m) & S_IFMT) == S_IFLNK)
#define ENOENT 2
#define EINTR 4
#define EEXIST 17
#endif

#define CHUNK (1u << 20)
#define DATA_OFF ((uint64_t)CHUNK)
#define HDR_SIZE 4096u
#define MAX_INDEX (16u << 20)
#define MAX_COUNT 65536u
#define MAX_NAME 255u
#define MAX_TARGET 4095u
#define MAX_DEPTH 64
#define MAX_TAG 32u
#define STORE_NAME_MIN 34u
#define STORE_NAME_MAX 211u
#define VERSION 1u

enum { K_STORE = 1, K_BUILD = 2, K_RUN = 3, K_OUTPUT = 4 };
enum { EXIT_USAGE = 2, EXIT_VERIFY = 90, EXIT_UNPACK = 91, EXIT_MOUNT = 92, EXIT_PACK = 95 };

#define MAGIC_PUT "ORCHPUT1"
#define MAGIC_OUT "ORCHOUT1"
#define NAR_MAGIC "nix-archive-1"
#define RUN_FILE "run.sh"
#define OUTPUTS_FILE "outputs"

struct paths {
	const char *stream, *store, *build, *state;
};

struct sha {
	uint32_t h[8];
	uint8_t b[64];
	uint64_t n;
};

/* Reads the payload in aligned chunks; `end` bounds the blob being parsed. */
struct rd {
	int fd;
	uint8_t *buf;
	uint64_t plen, base, have, pos, end;
};

struct tag {
	char s[MAX_TAG + 1];
	uint64_t n;
};

struct rules {
	mode_t file, exec, dir;
	int stamp;
};

struct ent {
	uint64_t kind, off, len;
	const char *name;
};

struct index {
	struct ent *e;
	uint64_t n;
	char *names;
};

struct names {
	char **v;
	size_t n, cap;
};

struct wr {
	int fd;
	uint8_t *buf;
	uint64_t base, fill, cap;
	struct sha sha;
};

/* orchard-store-io.c: error reporting, byte helpers, sha256, chunked stream I/O, directories */
size_t path_push(const char *name);
void path_pop(size_t mark);
void path_set(const char *dir, const char *name);
int bad(const char *msg);
int syserr(const char *msg);
uint64_t get64(const uint8_t *p);
uint32_t get32(const uint8_t *p);
void put64(uint8_t *p, uint64_t v);
uint64_t round4k(uint64_t v);
int all_zero(const uint8_t *p, size_t n);
int pread_full(int fd, void *buf, size_t n, uint64_t off);
int pwrite_full(int fd, const void *buf, size_t n, uint64_t off);
int write_full(int fd, const void *buf, size_t n);
void sha_init(struct sha *s);
void sha_update(struct sha *s, const void *data, uint64_t n);
void sha_final(struct sha *s, uint8_t out[32]);
int rd_load(struct rd *r, uint64_t base);
int rd_take(struct rd *r, void *dst, int outfd, uint64_t n);
int rd_u64(struct rd *r, uint64_t *v);
int rd_pad(struct rd *r, uint64_t n);
int rd_str(struct rd *r, char *buf, uint64_t max, uint64_t *len);
int rd_tag(struct rd *r, struct tag *t);
int is(const struct tag *t, const char *lit);
int expect(struct rd *r, const char *lit);
uint64_t wr_pos(const struct wr *w);
int wr_put(struct wr *w, const void *src, uint64_t n);
int wr_u64(struct wr *w, uint64_t v);
int wr_padding(struct wr *w, uint64_t n);
int wr_str(struct wr *w, const void *s, uint64_t n);
int wr_tag(struct wr *w, const char *s);
int wr_end(struct wr *w);
int cmp_name_ptr(const void *a, const void *b);
void names_free(struct names *ns);
int list_dir(int fd, struct names *ns);
int open_dir(const char *path);

/* orchard-store-nar.c: NAR restore under the F3 rules, NAR dump, removal of collisions */
extern const struct rules STORE_RULES, BUILD_RULES;
int restore_blob(struct rd *r, const struct ent *e, int parent, const char *name, const struct rules *ru);
int remove_tree(int dirfd, const char *name, int depth);
int dump_node(struct wr *w, int dirfd, const char *name, int depth);

/* orchard-store-stream.c: PUT verification and index, OUT commit */
int is_store_name(const char *s, uint64_t n);
int parse_index(const uint8_t *p, uint64_t len, uint64_t index_off, struct index *ix);
int verify_put(struct rd *r, const uint8_t nonce[16], uint64_t dev_size, uint8_t **index, uint64_t *index_off);
int write_out(int fd, uint64_t dev_size, int srcfd, const struct names *outs, const uint8_t nonce[16]);

#endif
