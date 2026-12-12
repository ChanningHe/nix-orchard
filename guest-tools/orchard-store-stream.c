#include "orchard-store.h"

/* ---------------------------------------------------------------- PUT */

int is_store_name(const char *s, uint64_t n) {
	static const char base32[] = "0123456789abcdfghijklmnpqrsvwxyz";
	if (n < STORE_NAME_MIN || n > STORE_NAME_MAX || s[32] != '-' || s[33] == '.') return 0;
	for (uint64_t i = 0; i < n; i++) {
		char c = s[i];
		int ok = 0;
		if (i < 32) {
			for (const char *b = base32; *b; b++) ok |= c == *b;
		} else if (i > 32) {
			ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' ||
			     c == '-' || c == '.' || c == '_' || c == '?' || c == '=';
		} else {
			ok = 1;
		}
		if (!ok) return 0;
	}
	return 1;
}

static int has_duplicate(const struct index *ix, uint64_t kind) {
	const char **v = calloc(ix->n + 1, sizeof(*v));
	size_t k = 0;
	int dup = 0;
	if (!v) return 1;
	for (uint64_t i = 0; i < ix->n; i++)
		if (ix->e[i].kind == kind) v[k++] = ix->e[i].name;
	qsort(v, k, sizeof(*v), cmp_name_ptr);
	for (size_t i = 1; i < k; i++) dup |= strcmp(v[i - 1], v[i]) == 0;
	free(v);
	return dup;
}

int parse_index(const uint8_t *p, uint64_t len, uint64_t index_off, struct index *ix) {
	uint64_t pos = 8, end = 0, seen[5] = {0};
	if (len < 8) return bad("index truncated");
	ix->n = get64(p);
	if (ix->n > MAX_COUNT) return bad("index count too large");
	ix->e = calloc(ix->n + 1, sizeof(*ix->e));
	ix->names = malloc(len);
	if (!ix->e || !ix->names) return bad("out of memory");
	char *arena = ix->names;
	for (uint64_t i = 0; i < ix->n; i++) {
		struct ent *e = &ix->e[i];
		if (len - pos < 16) return bad("index truncated");
		e->kind = get64(p + pos);
		uint64_t nl = get64(p + pos + 8), padded = (nl + 7) & ~(uint64_t)7;
		pos += 16;
		if (nl > MAX_NAME) return bad("index name too long");
		if (len - pos < padded + 16) return bad("index truncated");
		if (!all_zero(p + pos + nl, (size_t)(padded - nl))) return bad("non-zero index padding");
		memcpy(arena, p + pos, (size_t)nl);
		arena[nl] = '\0';
		e->name = arena;
		arena += nl + 1;
		pos += padded;
		e->off = get64(p + pos);
		e->len = get64(p + pos + 8);
		pos += 16;
		if (e->kind < K_STORE || e->kind > K_OUTPUT) return bad("unknown index entry kind");
		if (e->off % 8 || e->off < end || e->off > index_off || e->len > index_off - e->off)
			return bad("index entry outside the blob area");
		end = e->off + e->len;
		int named = e->kind == K_STORE || e->kind == K_OUTPUT;
		if (named ? !is_store_name(e->name, nl) : nl != 0) return bad("invalid index entry name");
		if (e->kind == K_OUTPUT && (e->off || e->len)) return bad("OUTPUT entry with a blob");
		seen[e->kind]++;
	}
	if (pos != len) return bad("bytes after the index");
	if (seen[K_BUILD] != 1 || seen[K_RUN] != 1 || seen[K_OUTPUT] < 1) return bad("wrong index entry counts");
	if (has_duplicate(ix, K_STORE) || has_duplicate(ix, K_OUTPUT)) return bad("duplicate index entry name");
	return 0;
}

/* Step 1: header and sha256 of the payload; returns the index bytes. */
int verify_put(struct rd *r, const uint8_t nonce[16], uint64_t dev_size, uint8_t **index, uint64_t *index_off) {
	static uint8_t h[HDR_SIZE];
	struct sha sha;
	uint8_t digest[32];
	if (pread_full(r->fd, h, HDR_SIZE, 0)) return syserr("read stream header");
	if (memcmp(h, MAGIC_PUT, 8)) return bad("stream does not hold a PUT");
	if (get32(h + 8) != VERSION || get32(h + 12) || !all_zero(h + 80, HDR_SIZE - 80)) return bad("bad PUT header");
	if (memcmp(h + 16, nonce, 16)) return bad("PUT nonce does not match");
	uint64_t plen = get64(h + 32), ioff = get64(h + 40);
	uint64_t cap = dev_size > DATA_OFF + HDR_SIZE ? (dev_size & ~(uint64_t)4095) - DATA_OFF : 0;
	if (plen > cap || ioff > plen || ioff % 8 || plen - ioff > MAX_INDEX) return bad("bad PUT payload range");
	*index = malloc((size_t)(plen - ioff) + 1);
	if (!*index) return bad("out of memory");
	r->plen = plen;
	sha_init(&sha);
	for (uint64_t base = 0; base < plen; base += CHUNK) {
		if (rd_load(r, base)) return -1;
		uint64_t hi = plen - base < CHUNK ? plen : base + CHUNK, lo = base > ioff ? base : ioff;
		sha_update(&sha, r->buf, hi - base);
		if (lo < hi) memcpy(*index + (lo - ioff), r->buf + (lo - base), (size_t)(hi - lo));
	}
	sha_final(&sha, digest);
	if (memcmp(digest, h + 48, 32)) return bad("PUT payload sha256 mismatch");
	*index_off = ioff;
	return 0;
}

/* ---------------------------------------------------------------- OUT */

struct outbuf {
	uint8_t *p;
	uint64_t n, cap;
};

static int ob_put(struct outbuf *b, const void *src, uint64_t n) {
	if (n > MAX_INDEX - b->n) return bad("OUT index too large");
	if (b->n + n > b->cap) {
		uint64_t cap = b->cap ? b->cap * 2 : 4096;
		while (cap < b->n + n) cap *= 2;
		uint8_t *p = realloc(b->p, (size_t)cap);
		if (!p) return bad("out of memory");
		b->p = p;
		b->cap = cap;
	}
	memcpy(b->p + b->n, src, (size_t)n);
	b->n += n;
	return 0;
}

static int ob_u64(struct outbuf *b, uint64_t v) {
	uint8_t le[8];
	put64(le, v);
	return ob_put(b, le, 8);
}

int write_out(int fd, uint64_t dev_size, int srcfd, const struct names *outs, const uint8_t nonce[16]) {
	static uint8_t h[HDR_SIZE];
	struct wr w = {fd, malloc(CHUNK), 0, 0, 0, {{0}, {0}, 0}};
	struct outbuf ix = {NULL, 0, 0};
	uint64_t count = 0;
	struct stat st;
	if (!w.buf) return bad("out of memory");
	w.cap = dev_size > DATA_OFF ? (dev_size & ~(uint64_t)4095) - DATA_OFF : 0;
	sha_init(&w.sha);
	if (ob_u64(&ix, 0)) return -1;
	for (size_t i = 0; i < outs->n; i++) {
		const char *name = outs->v[i];
		path_set(name, NULL);
		if (fstatat(srcfd, name, &st, AT_SYMLINK_NOFOLLOW)) {
			if (errno == ENOENT) continue;
			return syserr("stat");
		}
		uint64_t off = wr_pos(&w);
		if (wr_tag(&w, NAR_MAGIC) || dump_node(&w, srcfd, name, 0)) return -1;
		uint64_t n = strlen(name);
		if (ob_u64(&ix, K_STORE) || ob_u64(&ix, n) || ob_put(&ix, name, n) ||
		    ob_put(&ix, (const uint8_t[8]){0}, -n % 8) || ob_u64(&ix, off) || ob_u64(&ix, wr_pos(&w) - off))
			return -1;
		count++;
	}
	put64(ix.p, count);
	path_pop(0);
	uint64_t index_off = wr_pos(&w);
	if (wr_put(&w, ix.p, ix.n) || wr_end(&w)) return -1;
	memcpy(h, MAGIC_OUT, 8);
	h[8] = VERSION;
	memcpy(h + 16, nonce, 16);
	put64(h + 32, wr_pos(&w));
	put64(h + 40, index_off);
	sha_final(&w.sha, h + 48);
	return pwrite_full(fd, h, HDR_SIZE, 0) ? syserr("write stream header") : 0;
}

