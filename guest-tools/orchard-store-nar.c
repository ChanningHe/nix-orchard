#include "orchard-store.h"

/* ---------------------------------------------------------------- NAR restore */

const struct rules STORE_RULES = {0444, 0555, 0555, 1};
const struct rules BUILD_RULES = {0644, 0755, 0755, 0};
static const struct timespec STAMP[2] = {{1, 0}, {1, 0}};

static int restore_node(struct rd *r, int parent, const char *name, int depth, const struct rules *ru);

static int valid_entry_name(const char *s, uint64_t n) {
	if (n == 0 || (n == 1 && s[0] == '.') || (n == 2 && s[0] == '.' && s[1] == '.')) return 0;
	for (uint64_t i = 0; i < n; i++)
		if (s[i] == '/' || s[i] == '\0') return 0;
	return 1;
}

static int name_cmp(const char *a, uint64_t an, const char *b, uint64_t bn) {
	int c = memcmp(a, b, (size_t)(an < bn ? an : bn));
	return c ? c : (an > bn) - (an < bn);
}

/* Entries of a directory node up to its closing ")", created in dirfd. */
static int restore_entries(struct rd *r, int dirfd, int depth, const struct rules *ru) {
	char prev[MAX_NAME + 1], name[MAX_NAME + 1];
	uint64_t pn = 0, n;
	int first = 1;
	struct tag t;
	for (;;) {
		if (rd_tag(r, &t)) return -1;
		if (is(&t, ")")) return 0;
		if (!is(&t, "entry")) return bad("expected NAR tag 'entry'");
		if (expect(r, "(") || expect(r, "name") || rd_str(r, name, MAX_NAME, &n)) return -1;
		if (!valid_entry_name(name, n)) return bad("invalid NAR entry name");
		if (!first && name_cmp(prev, pn, name, n) >= 0) return bad("NAR directory entries not sorted");
		memcpy(prev, name, (size_t)n);
		pn = n;
		first = 0;
		if (expect(r, "node")) return -1;
		size_t mark = path_push(name);
		if (restore_node(r, dirfd, name, depth + 1, ru)) return -1;
		path_pop(mark);
		if (expect(r, ")")) return -1;
	}
}

static int restore_file(struct rd *r, int parent, const char *name, const struct rules *ru) {
	struct tag t;
	uint64_t size, n;
	int exec = 0;
	if (rd_tag(r, &t)) return -1;
	if (is(&t, "executable")) {
		if (rd_str(r, t.s, 0, &n) || rd_tag(r, &t)) return -1;
		exec = 1;
	}
	if (!is(&t, "contents")) return bad("expected NAR tag 'contents'");
	if (rd_u64(r, &size)) return -1;
	if (size > r->end - r->pos) return bad("blob shorter than its NAR");
	int fd = openat(parent, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0) return syserr("cannot create file");
	int rc = rd_take(r, NULL, fd, size) || rd_pad(r, size);
	if (!rc && fchmod(fd, exec ? ru->exec : ru->file)) rc = syserr("chmod");
	if (!rc && ru->stamp && futimens(fd, STAMP)) rc = syserr("set mtime");
	if (close(fd) && !rc) rc = syserr("close");
	return rc ? -1 : expect(r, ")");
}

static int restore_symlink(struct rd *r, int parent, const char *name, const struct rules *ru) {
	static char target[MAX_TARGET + 1];
	uint64_t n;
	if (expect(r, "target") || rd_str(r, target, MAX_TARGET, &n)) return -1;
	if (n == 0 || strlen(target) != n) return bad("invalid symlink target");
	if (symlinkat(target, parent, name)) return syserr("cannot create symlink");
	if (ru->stamp && utimensat(parent, name, STAMP, AT_SYMLINK_NOFOLLOW)) return syserr("set mtime");
	return expect(r, ")");
}

static int restore_dir(struct rd *r, int parent, const char *name, int depth, const struct rules *ru) {
	if (mkdirat(parent, name, 0700)) return syserr("cannot create directory");
	int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return syserr("open directory");
	int rc = restore_entries(r, fd, depth, ru);
	if (!rc && ru->stamp && futimens(fd, STAMP)) rc = syserr("set mtime");
	if (!rc && fchmod(fd, ru->dir)) rc = syserr("chmod");
	close(fd);
	return rc;
}

static int restore_node(struct rd *r, int parent, const char *name, int depth, const struct rules *ru) {
	struct tag t;
	if (depth >= MAX_DEPTH) return bad("NAR nested too deep");
	if (expect(r, "(") || expect(r, "type") || rd_tag(r, &t)) return -1;
	if (is(&t, "regular")) return restore_file(r, parent, name, ru);
	if (is(&t, "symlink")) return restore_symlink(r, parent, name, ru);
	if (is(&t, "directory")) return restore_dir(r, parent, name, depth, ru);
	return bad("unknown NAR node type");
}

int remove_tree(int dirfd, const char *name, int depth) {
	struct stat st;
	struct names ns;
	if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW)) return errno == ENOENT ? 0 : syserr("stat");
	if (!S_ISDIR(st.st_mode)) return unlinkat(dirfd, name, 0) ? syserr("remove") : 0;
	if (depth >= MAX_DEPTH) return bad("directory nested too deep to remove");
	int fd = openat(dirfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return syserr("open directory");
	int rc = fchmod(fd, 0700) ? syserr("chmod") : list_dir(fd, &ns);
	if (!rc) {
		for (size_t i = 0; i < ns.n && !rc; i++) {
			size_t mark = path_push(ns.v[i]);
			rc = remove_tree(fd, ns.v[i], depth + 1);
			if (!rc) path_pop(mark);
		}
		names_free(&ns);
	}
	close(fd);
	if (rc) return -1;
	return unlinkat(dirfd, name, AT_REMOVEDIR) ? syserr("remove directory") : 0;
}

/* A NAR blob: a new node `name` under parent, or with name NULL the entries of the existing parent. */
int restore_blob(struct rd *r, const struct ent *e, int parent, const char *name, const struct rules *ru) {
	struct tag t;
	r->pos = e->off;
	r->end = e->off + e->len;
	if (expect(r, NAR_MAGIC)) return -1;
	if (name) {
		if (restore_node(r, parent, name, 0, ru)) return -1;
	} else {
		if (expect(r, "(") || expect(r, "type") || rd_tag(r, &t)) return -1;
		if (!is(&t, "directory")) return bad("BUILD root is not a directory");
		if (restore_entries(r, parent, 0, ru)) return -1;
	}
	return r->pos == r->end ? 0 : bad("bytes after the end of the NAR");
}

/* ---------------------------------------------------------------- NAR dump */

int dump_node(struct wr *w, int dirfd, const char *name, int depth);

static int dump_file(struct wr *w, int dirfd, const char *name) {
	static uint8_t buf[1 << 16];
	struct stat st;
	int fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return syserr("open");
	int rc = fstat(fd, &st) ? syserr("stat") : S_ISREG(st.st_mode) ? 0 : bad("file changed type");
	if (!rc) rc = wr_tag(w, "regular");
	if (!rc && (st.st_mode & S_IXUSR)) rc = wr_tag(w, "executable") || wr_tag(w, "");
	if (!rc) rc = wr_tag(w, "contents") || wr_u64(w, (uint64_t)st.st_size);
	for (uint64_t left = (uint64_t)st.st_size; !rc && left;) {
		ssize_t n = read(fd, buf, left < sizeof(buf) ? (size_t)left : sizeof(buf));
		if (n < 0 && errno == EINTR) continue;
		if (n < 0) rc = syserr("read");
		else if (n == 0) rc = bad("file shrank while being read");
		else {
			rc = wr_put(w, buf, (uint64_t)n);
			left -= (uint64_t)n;
		}
	}
	close(fd);
	return rc || wr_padding(w, (uint64_t)st.st_size) ? -1 : 0;
}

static int dump_dir(struct wr *w, int dirfd, const char *name, int depth) {
	struct names ns;
	int fd = openat(dirfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return syserr("open directory");
	int rc = list_dir(fd, &ns) || wr_tag(w, "directory");
	if (!rc) {
		if (ns.n) qsort(ns.v, ns.n, sizeof(*ns.v), cmp_name_ptr);
		for (size_t i = 0; i < ns.n && !rc; i++) {
			size_t mark = path_push(ns.v[i]), n = strlen(ns.v[i]);
			if (n > MAX_NAME) rc = bad("file name longer than 255 bytes");
			if (!rc) rc = wr_tag(w, "entry") || wr_tag(w, "(") || wr_tag(w, "name") || wr_str(w, ns.v[i], n) ||
				      wr_tag(w, "node") || dump_node(w, fd, ns.v[i], depth + 1) || wr_tag(w, ")");
			if (!rc) path_pop(mark);
		}
		names_free(&ns);
	}
	close(fd);
	return rc ? -1 : 0;
}

int dump_node(struct wr *w, int dirfd, const char *name, int depth) {
	static char target[MAX_TARGET + 2];
	struct stat st;
	int rc;
	if (depth >= MAX_DEPTH) return bad("output nested too deep for a NAR");
	if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW)) return syserr("stat");
	if (wr_tag(w, "(") || wr_tag(w, "type")) return -1;
	if (S_ISREG(st.st_mode)) {
		rc = dump_file(w, dirfd, name);
	} else if (S_ISDIR(st.st_mode)) {
		rc = dump_dir(w, dirfd, name, depth);
	} else if (S_ISLNK(st.st_mode)) {
		ssize_t n = readlinkat(dirfd, name, target, sizeof(target));
		if (n < 0) return syserr("readlink");
		if (n == 0 || (uint64_t)n > MAX_TARGET) return bad("symlink target not representable in a NAR");
		rc = wr_tag(w, "symlink") || wr_tag(w, "target") || wr_str(w, target, (uint64_t)n);
	} else {
		return bad("file type not representable in a NAR");
	}
	return rc || wr_tag(w, ")") ? -1 : 0;
}

