#include "orchard-store.h"

/* ---------------------------------------------------------------- errors */

static char g_path[MAX_DEPTH * (MAX_NAME + 1) + 1024];
static size_t g_plen;

size_t path_push(const char *name) {
	size_t mark = g_plen, n = strlen(name);
	if (g_plen + n + 2 <= sizeof(g_path)) {
		if (g_plen) g_path[g_plen++] = '/';
		memcpy(g_path + g_plen, name, n + 1);
		g_plen += n;
	}
	return mark;
}

void path_pop(size_t mark) {
	g_plen = mark;
	g_path[mark] = '\0';
}

void path_set(const char *dir, const char *name) {
	path_pop(0);
	path_push(dir);
	if (name) path_push(name);
}

int bad(const char *msg) {
	fprintf(stderr, "orchard-store: %s%s%s\n", msg, g_plen ? ": " : "", g_path);
	return -1;
}

int syserr(const char *msg) {
	int e = errno;
	fprintf(stderr, "orchard-store: %s%s%s: %s\n", msg, g_plen ? ": " : "", g_path, strerror(e));
	return -1;
}

/* ---------------------------------------------------------------- bytes */

uint64_t get64(const uint8_t *p) {
	uint64_t v = 0;
	for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
	return v;
}

uint32_t get32(const uint8_t *p) {
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

void put64(uint8_t *p, uint64_t v) {
	for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

uint64_t round4k(uint64_t v) {
	return (v + 4095) & ~(uint64_t)4095;
}

int all_zero(const uint8_t *p, size_t n) {
	for (size_t i = 0; i < n; i++)
		if (p[i]) return 0;
	return 1;
}

int pread_full(int fd, void *buf, size_t n, uint64_t off) {
	for (size_t done = 0; done < n;) {
		ssize_t r = pread(fd, (uint8_t *)buf + done, n - done, (off_t)(off + done));
		if (r < 0 && errno == EINTR) continue;
		if (r <= 0) return -1;
		done += (size_t)r;
	}
	return 0;
}

int pwrite_full(int fd, const void *buf, size_t n, uint64_t off) {
	for (size_t done = 0; done < n;) {
		ssize_t r = pwrite(fd, (const uint8_t *)buf + done, n - done, (off_t)(off + done));
		if (r < 0 && errno == EINTR) continue;
		if (r <= 0) return -1;
		done += (size_t)r;
	}
	return 0;
}

int write_full(int fd, const void *buf, size_t n) {
	for (size_t done = 0; done < n;) {
		ssize_t r = write(fd, (const uint8_t *)buf + done, n - done);
		if (r < 0 && errno == EINTR) continue;
		if (r <= 0) return -1;
		done += (size_t)r;
	}
	return 0;
}

/* ---------------------------------------------------------------- sha256 */

static const uint32_t K256[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROR(x, r) (((x) >> (r)) | ((x) << (32 - (r))))

static void sha_block(uint32_t h[8], const uint8_t *p) {
	uint32_t w[64], v[8];
	for (int i = 0; i < 16; i++)
		w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
	for (int i = 16; i < 64; i++) {
		uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	memcpy(v, h, sizeof(v));
	for (int i = 0; i < 64; i++) {
		uint32_t t1 = v[7] + (ROR(v[4], 6) ^ ROR(v[4], 11) ^ ROR(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + K256[i] + w[i];
		uint32_t t2 = (ROR(v[0], 2) ^ ROR(v[0], 13) ^ ROR(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
		for (int j = 7; j > 0; j--) v[j] = v[j - 1];
		v[4] += t1;
		v[0] = t1 + t2;
	}
	for (int i = 0; i < 8; i++) h[i] += v[i];
}

void sha_init(struct sha *s) {
	static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
				       0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
	memcpy(s->h, iv, sizeof(iv));
	s->n = 0;
}

void sha_update(struct sha *s, const void *data, uint64_t n) {
	const uint8_t *p = data;
	size_t used = (size_t)(s->n % 64);
	s->n += n;
	if (used) {
		size_t k = 64 - used < n ? 64 - used : (size_t)n;
		memcpy(s->b + used, p, k);
		p += k;
		n -= k;
		if (used + k < 64) return;
		sha_block(s->h, s->b);
	}
	for (; n >= 64; p += 64, n -= 64) sha_block(s->h, p);
	if (n) memcpy(s->b, p, (size_t)n);
}

void sha_final(struct sha *s, uint8_t out[32]) {
	uint64_t bits = s->n * 8;
	uint8_t pad[72] = {0x80};
	uint8_t len[8];
	sha_update(s, pad, 1 + (119 - s->n % 64) % 64);
	for (int i = 0; i < 8; i++) len[i] = (uint8_t)(bits >> (56 - 8 * i));
	sha_update(s, len, 8);
	for (int i = 0; i < 32; i++) out[i] = (uint8_t)(s->h[i / 4] >> (24 - 8 * (i % 4)));
}

/* ---------------------------------------------------------------- stream reader */

int rd_load(struct rd *r, uint64_t base) {
	uint64_t n = round4k(r->plen) - base;
	if (n > CHUNK) n = CHUNK;
	r->have = 0;
	if (pread_full(r->fd, r->buf, (size_t)n, DATA_OFF + base)) return syserr("read stream");
	r->base = base;
	r->have = n;
	return 0;
}

/* Consume n bytes of the current blob into dst, into the file outfd, or nowhere. */
int rd_take(struct rd *r, void *dst, int outfd, uint64_t n) {
	uint8_t *d = dst;
	if (n > r->end - r->pos) return bad("blob shorter than its NAR");
	while (n) {
		if (r->pos < r->base || r->pos - r->base >= r->have)
			if (rd_load(r, r->pos & ~(uint64_t)(CHUNK - 1))) return -1;
		uint64_t at = r->pos - r->base, k = r->have - at;
		if (k > n) k = n;
		if (d) {
			memcpy(d, r->buf + at, (size_t)k);
			d += k;
		}
		if (outfd >= 0 && write_full(outfd, r->buf + at, (size_t)k)) return syserr("write");
		r->pos += k;
		n -= k;
	}
	return 0;
}

int rd_u64(struct rd *r, uint64_t *v) {
	uint8_t b[8];
	if (rd_take(r, b, -1, 8)) return -1;
	*v = get64(b);
	return 0;
}

int rd_pad(struct rd *r, uint64_t n) {
	uint8_t b[8];
	if (rd_take(r, b, -1, -n % 8)) return -1;
	return all_zero(b, (size_t)(-n % 8)) ? 0 : bad("non-zero NAR padding");
}

/* A NAR string of at most max bytes; buf holds max + 1 bytes and ends up NUL-terminated. */
int rd_str(struct rd *r, char *buf, uint64_t max, uint64_t *len) {
	if (rd_u64(r, len)) return -1;
	if (*len > max) return bad("NAR string too long");
	if (rd_take(r, buf, -1, *len) || rd_pad(r, *len)) return -1;
	buf[*len] = '\0';
	return 0;
}

int rd_tag(struct rd *r, struct tag *t) {
	return rd_str(r, t->s, MAX_TAG, &t->n);
}

int is(const struct tag *t, const char *lit) {
	return t->n == strlen(lit) && memcmp(t->s, lit, (size_t)t->n) == 0;
}

int expect(struct rd *r, const char *lit) {
	struct tag t;
	if (rd_tag(r, &t)) return -1;
	return is(&t, lit) ? 0 : bad("unexpected NAR tag");
}

int cmp_name_ptr(const void *a, const void *b) {
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

void names_free(struct names *ns) {
	for (size_t i = 0; i < ns->n; i++) free(ns->v[i]);
	free(ns->v);
}

int list_dir(int fd, struct names *ns) {
	int dfd = dup(fd);
	DIR *d = dfd < 0 ? NULL : fdopendir(dfd);
	struct dirent *de;
	ns->v = NULL;
	ns->n = ns->cap = 0;
	if (!d) {
		if (dfd >= 0) close(dfd);
		return syserr("open directory");
	}
	for (;;) {
		errno = 0;
		if (!(de = readdir(d))) break;
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
		if (ns->n == ns->cap) {
			size_t cap = ns->cap ? ns->cap * 2 : 16;
			char **v = realloc(ns->v, cap * sizeof(*v));
			if (!v) break;
			ns->v = v;
			ns->cap = cap;
		}
		if (!(ns->v[ns->n] = strdup(de->d_name))) break;
		ns->n++;
	}
	int e = errno;
	closedir(d);
	errno = e;
	return e ? syserr("read directory") : 0;
}

int open_dir(const char *path) {
	int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) {
		path_set(path, NULL);
		syserr("open directory");
	}
	return fd;
}

/* ---------------------------------------------------------------- stream writer */

uint64_t wr_pos(const struct wr *w) {
	return w->base + w->fill;
}

int wr_put(struct wr *w, const void *src, uint64_t n) {
	const uint8_t *s = src;
	if (n > w->cap - wr_pos(w)) return bad("stream disk full");
	sha_update(&w->sha, s, n);
	while (n) {
		uint64_t k = CHUNK - w->fill < n ? CHUNK - w->fill : n;
		memcpy(w->buf + w->fill, s, (size_t)k);
		w->fill += k;
		s += k;
		n -= k;
		if (w->fill == CHUNK) {
			if (pwrite_full(w->fd, w->buf, CHUNK, DATA_OFF + w->base)) return syserr("write stream");
			w->base += CHUNK;
			w->fill = 0;
		}
	}
	return 0;
}

int wr_u64(struct wr *w, uint64_t v) {
	uint8_t b[8];
	put64(b, v);
	return wr_put(w, b, 8);
}

int wr_padding(struct wr *w, uint64_t n) {
	static const uint8_t zero[8];
	return wr_put(w, zero, -n % 8);
}

int wr_str(struct wr *w, const void *s, uint64_t n) {
	return wr_u64(w, n) || wr_put(w, s, n) || wr_padding(w, n) ? -1 : 0;
}

int wr_tag(struct wr *w, const char *s) {
	return wr_str(w, s, strlen(s));
}

int wr_end(struct wr *w) {
	uint64_t n = round4k(w->fill);
	memset(w->buf + w->fill, 0, (size_t)(n - w->fill));
	if (n && pwrite_full(w->fd, w->buf, (size_t)n, DATA_OFF + w->base)) return syserr("write stream");
	return 0;
}

