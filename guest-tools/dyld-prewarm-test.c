/*
 * Linux unit test for dyld-prewarm's guards: which files it is willing to
 * execute in the shared capture VM, and which dyld fd-3 records it installs.
 * Build: cc -o t dyld-prewarm-test.c (includes dyld-prewarm.c).
 */
#define main dyld_prewarm_main
#include "dyld-prewarm.c"
#undef main

static int failures;
static char dir[PATH_MAX];

#define CHECK(cond, what)                                              \
	do {                                                               \
		if (!(cond)) {                                                 \
			fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, what); \
			failures++;                                                \
		}                                                              \
	} while (0)

static void put32le(uint8_t *p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
static void put32be(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }

static const char *write_file(const char *name, const void *data, size_t len, int mode) {
	static char path[PATH_MAX];
	snprintf(path, sizeof path, "%s/%s", dir, name);
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
	if (fd < 0 || write(fd, data, len) != (ssize_t)len) { perror(path); exit(1); }
	close(fd);
	chmod(path, mode);
	return path;
}

static void thin(uint8_t *h, uint32_t cpu, uint32_t filetype) {
	memset(h, 0, 32);
	put32le(h, MH_MAGIC_64_LE);
	put32le(h + 4, cpu);
	put32le(h + 12, filetype);
}

static void test_macho_rules(void) {
	uint8_t h[64];
	thin(h, CPU_TYPE_ARM64, MH_EXECUTE);
	CHECK(is_macho_exec(write_file("exec", h, 64, 0755)), "thin arm64 MH_EXECUTE is run");
	CHECK(!is_macho_exec(write_file("noexec", h, 64, 0644)), "file without x bit is not run");
	thin(h, CPU_TYPE_ARM64, 6 /* MH_DYLIB */);
	CHECK(!is_macho_exec(write_file("dylib", h, 64, 0755)), "dylib is not run");
	thin(h, 0x01000007 /* x86_64 */, MH_EXECUTE);
	CHECK(!is_macho_exec(write_file("x86", h, 64, 0755)), "x86_64 executable is not run");
	CHECK(!is_macho_exec(write_file("script", "#!/bin/sh\ntouch /m\n", 20, 0755)), "script is not run");

	uint8_t fat[4096 + 32];
	memset(fat, 0, sizeof fat);
	put32be(fat, FAT_MAGIC_BE);
	put32be(fat + 4, 2);
	put32be(fat + 8, 0x01000007);
	put32be(fat + 16, 4096);
	put32be(fat + 28, CPU_TYPE_ARM64);
	put32be(fat + 36, 4096);
	thin(fat + 4096, CPU_TYPE_ARM64, MH_EXECUTE);
	CHECK(is_macho_exec(write_file("fat", fat, sizeof fat, 0755)), "fat file with arm64 executable slice is run");
	thin(fat + 4096, CPU_TYPE_ARM64, 6);
	CHECK(!is_macho_exec(write_file("fatdylib", fat, sizeof fat, 0755)), "fat file without executable slice is not run");
}

/* A record as dyld-27104 writes it to fd 3 for a PrebuiltLoaderSet of `size` bytes. */
static size_t make_record(uint8_t *buf, uint32_t size) {
	memset(buf, 0, HDR_SIZE + size);
	buf[0] = 1;
	for (int i = 0; i < 8; i++) buf[0x08 + i] = buf[0x24 + 36 + i] = (uint8_t)(0xa0 + i);
	for (int i = 0; i < 20; i++) buf[0x10 + i] = (uint8_t)(i + 1);
	put32le(buf + 0x50, size);
	memcpy(buf + HDR_SIZE, "d4ps", 4);
	return HDR_SIZE + size;
}

static int accepted(const uint8_t *rec, size_t len, const char **why) {
	struct record r;
	uint8_t *body = parse_record(write_file("rec", rec, len, 0600), &r, why);
	free(body);
	return body != NULL;
}

static void test_record_rules(void) {
	uint8_t good[HDR_SIZE + 64], bad[HDR_SIZE + 64];
	const char *why;
	size_t n = make_record(good, 64);
	CHECK(accepted(good, n, &why), "well-formed record is installed");

	struct record r;
	uint8_t *body = parse_record(write_file("rec", good, n, 0600), &r, &why);
	char name[PATH_MAX];
	closure_name(&r, name, sizeof name);
	CHECK(body && !strcmp(name, "0102030405060708090a0b0c0d0e0f1011121314-A0A1A2A3A4A5A6A7.dyld4"),
	      "closure file is <cdhash lowercase>-<pathhash uppercase>.dyld4");
	free(body);

	CHECK(!accepted(good, 0, &why), "empty output is not installed");
	CHECK(!accepted(good, HDR_SIZE - 1, &why), "truncated header is rejected");
	memcpy(bad, good, n); bad[0] = 2;
	CHECK(!accepted(bad, n, &why), "unknown version is rejected");
	memcpy(bad, good, n); bad[0x24 + 40] ^= 1;
	CHECK(!accepted(bad, n, &why), "pathhash differing from the token tail is rejected");
	memcpy(bad, good, n); memset(bad + 0x10, 0, 20);
	CHECK(!accepted(bad, n, &why), "zero cdhash is rejected");
	CHECK(!accepted(good, n - 1, &why), "truncated PrebuiltLoaderSet is rejected");
	memcpy(bad, good, n); put32le(bad + 0x50, 32);
	CHECK(!accepted(bad, n, &why), "size field disagreeing with the file is rejected");
	memcpy(bad, good, n); bad[HDR_SIZE] = 'x';
	CHECK(!accepted(bad, n, &why), "bad PrebuiltLoaderSet magic is rejected");
}

int main(void) {
	snprintf(dir, sizeof dir, "%s/dyld-prewarm-test.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }
	test_macho_rules();
	test_record_rules();
	if (failures) return 1;
	printf("dyld-prewarm-test: ok\n");
	return 0;
}
