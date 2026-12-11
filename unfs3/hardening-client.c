/*
 * NFSv3 client for the unfs3 hardening check. Each command plays one request
 * an untrusted client (a root build in the guest) can send; the check then
 * inspects the host files the server must not have touched.
 *
 * Setup steps (mount, making the symlink) must succeed, so an attack can only
 * fail at the server's guard; the attack's own result is printed, not judged.
 *
 * usage: hardening-client <export> <nfs_port> <mount_port> <cmd> <args...>
 *   write <name> <data>        open an existing file for write and write data
 *   create <name> <data>       CREATE (UNCHECKED) and write data
 *   create-mode <name> <mode>  CREATE (UNCHECKED) with an octal mode
 *   chmod <name> <mode>        SETATTR mode
 *   link-chmod <target>        symlink "l" -> target, SETATTR mode on "l"
 *   link-truncate <target>     symlink "l" -> target, SETATTR size 0 on "l"
 *   link-create <target>       symlink "l" -> target, CREATE (UNCHECKED) "l"
 *   link-dir <target>          symlink "l" -> target dir, CREATE "x" with the
 *                              handle of "l" as the directory
 *   link-readdir <target>      symlink "l" -> target dir, READDIR the handle
 *                              of "l"
 *   link-forge <target> <dev> <ino>
 *                              symlink "l" -> target, forge a handle for
 *                              <dev,ino> as if it sat below "l", GETATTR it
 *                              and CREATE "x" in it
 *   rmdir-dot <unused>         RMDIR "." in the export root
 */
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <nfsc/libnfs.h>
#include <nfsc/libnfs-raw.h>
#include <nfsc/libnfs-raw-nfs.h>

/*
 * libnfs keeps struct nfs_fh opaque, and its high-level calls refuse to act
 * on a symlink's own handle for anything but mode, owner and times. Raw RPCs
 * need the export root's handle, so mirror libnfs-private.h. A layout change
 * yields a bad handle, which fails the LOOKUP setup step loudly.
 */
struct nfs_fh {
    int len;
    char *val;
};

struct call {
    int done, status;
    nfsstat3 nfs_status;
    ftype3 type;
    unsigned char fh[NFS3_FHSIZE];
    uint32_t fh_len;
};

static int fail(struct nfs_context *nfs, const char *what)
{
    fprintf(stderr, "hardening-client: %s: %s\n", what, nfs_get_error(nfs));
    return 1;
}

static void report(struct nfs_context *nfs, const char *what, int res)
{
    printf("%s: %s\n", what, res < 0 ? nfs_get_error(nfs) : "ok");
}

static void lookup_cb(struct rpc_context *rpc, int status, void *data, void *priv)
{
    struct call *c = priv;
    LOOKUP3res *res = data;

    c->done = 1;
    c->status = status;
    if (status != RPC_STATUS_SUCCESS)
        return;
    c->nfs_status = res->status;
    if (res->status != NFS3_OK)
        return;
    c->fh_len = res->LOOKUP3res_u.resok.object.data.data_len;
    memcpy(c->fh, res->LOOKUP3res_u.resok.object.data.data_val, c->fh_len);
    c->type = res->LOOKUP3res_u.resok.obj_attributes.post_op_attr_u.attributes.type;
}

/* every NFSv3 result starts with its nfsstat3 */
static void status_cb(struct rpc_context *rpc, int status, void *data, void *priv)
{
    struct call *c = priv;

    c->done = 1;
    c->status = status;
    if (status == RPC_STATUS_SUCCESS)
        c->nfs_status = *(nfsstat3 *) data;
}

static void readdir_cb(struct rpc_context *rpc, int status, void *data, void *priv)
{
    READDIR3res *res = data;
    entry3 *e;

    status_cb(rpc, status, data, priv);
    if (status != RPC_STATUS_SUCCESS || res->status != NFS3_OK)
        return;
    for (e = res->READDIR3res_u.resok.reply.entries; e; e = e->nextentry)
        printf("entry %s\n", e->name);
}

/* waits for one queued call; only a transport failure is an error */
static int run(struct rpc_context *rpc, struct rpc_pdu *pdu, struct call *c,
               const char *what)
{
    while (pdu != NULL && !c->done) {
        struct pollfd pfd = { rpc_get_fd(rpc), rpc_which_events(rpc), 0 };

        if (poll(&pfd, 1, -1) < 0 || rpc_service(rpc, pfd.revents) < 0)
            break;
    }
    if (pdu == NULL || !c->done || c->status != RPC_STATUS_SUCCESS) {
        fprintf(stderr, "hardening-client: %s rpc failed\n", what);
        return 1;
    }
    printf("%s: nfsstat3 %d\n", what, c->nfs_status);
    return 0;
}

/* unfs3's handle: dev 4, ino 8, gen 4, pwhash 4, len 1, then len path hashes */
#define FH_INO 4
#define FH_LEN 20
#define FH_INOS 21
#define FH_HASH(n) ((n ^ (n >> 8) ^ (n >> 16) ^ (n >> 24) ^ (n >> 32) ^ \
                     (n >> 40) ^ (n >> 48) ^ (n >> 56)) & 0xFF)

/*
 * Turn the handle of symlink "l" into one naming <dev,ino> one level below
 * it, as if "l" were a directory on the way there.
 */
static void forge_below(struct call *link, uint32_t dev, uint64_t ino)
{
    unsigned char len = link->fh[FH_LEN];

    memcpy(link->fh, &dev, sizeof(dev));
    memcpy(link->fh + FH_INO, &ino, sizeof(ino));
    link->fh[FH_INOS + len] = FH_HASH(ino);
    link->fh[FH_LEN] = len + 1;
    link->fh_len++;
}

static int create_in(struct rpc_context *rpc, struct call *dir, const char *what)
{
    struct call op = { 0 };
    CREATE3args args = { 0 };

    args.where.dir.data.data_len = dir->fh_len;
    args.where.dir.data.data_val = (char *) dir->fh;
    args.where.name = "x";
    args.how.mode = UNCHECKED;
    return run(rpc, rpc_nfs3_create_task(rpc, status_cb, &args, &op), &op, what);
}

/* requests libnfs cannot send: they act on handles it would never use so */
static int raw(struct nfs_context *nfs, const char *cmd, int argc, char **argv)
{
    struct rpc_context *rpc = nfs_get_rpc_context(nfs);
    struct nfsfh *root;
    nfs_fh3 root_fh;
    struct call link = { 0 }, op = { 0 };
    LOOKUP3args lookup = { 0 };
    SETATTR3args setattr = { 0 };
    READDIR3args readdir = { 0 };
    GETATTR3args getattr = { 0 };
    RMDIR3args rmdir = { 0 };

    if (nfs_open(nfs, "/", O_RDONLY, &root) != 0)
        return fail(nfs, "open export root");
    root_fh.data.data_len = nfs_get_fh(root)->len;
    root_fh.data.data_val = nfs_get_fh(root)->val;

    if (strcmp(cmd, "rmdir-dot") == 0) {
        rmdir.object.dir = root_fh;
        rmdir.object.name = ".";
        return run(rpc, rpc_nfs3_rmdir_task(rpc, status_cb, &rmdir, &op), &op, cmd);
    }

    lookup.what.dir = root_fh;
    lookup.what.name = "l";
    if (run(rpc, rpc_nfs3_lookup_task(rpc, lookup_cb, &lookup, &link), &link,
            "lookup l") != 0 || link.nfs_status != NFS3_OK || link.type != NF3LNK) {
        fprintf(stderr, "hardening-client: no handle for symlink l\n");
        return 1;
    }

    if (strcmp(cmd, "link-truncate") == 0) {
        setattr.object.data.data_len = link.fh_len;
        setattr.object.data.data_val = (char *) link.fh;
        setattr.new_attributes.size.set_it = 1;
        setattr.new_attributes.size.set_size3_u.size = 0;
        return run(rpc, rpc_nfs3_setattr_task(rpc, status_cb, &setattr, &op), &op, cmd);
    }
    if (strcmp(cmd, "link-dir") == 0)
        return create_in(rpc, &link, cmd);
    if (strcmp(cmd, "link-readdir") == 0) {
        readdir.dir.data.data_len = link.fh_len;
        readdir.dir.data.data_val = (char *) link.fh;
        readdir.count = 4096;
        return run(rpc, rpc_nfs3_readdir_task(rpc, readdir_cb, &readdir, &op), &op, cmd);
    }
    if (strcmp(cmd, "link-forge") == 0 && argc == 8) {
        forge_below(&link, strtoul(argv[6], NULL, 10), strtoull(argv[7], NULL, 10));
        getattr.object.data.data_len = link.fh_len;
        getattr.object.data.data_val = (char *) link.fh;
        if (run(rpc, rpc_nfs3_getattr_task(rpc, status_cb, &getattr, &op), &op,
                "link-forge getattr") != 0)
            return 1;
        return create_in(rpc, &link, "link-forge create");
    }
    fprintf(stderr, "hardening-client: bad command %s\n", cmd);
    return 2;
}

static int write_data(struct nfs_context *nfs, struct nfsfh *fh, const char *data)
{
    int res = nfs_pwrite(nfs, fh, data, strlen(data), 0);

    nfs_close(nfs, fh);
    return res;
}

int main(int argc, char **argv)
{
    if (argc < 6) {
        fprintf(stderr, "usage: %s <export> <nfs_port> <mount_port> <cmd> <args...>\n", argv[0]);
        return 2;
    }
    const char *export = argv[1], *cmd = argv[4], *arg = argv[5];
    struct nfs_context *nfs = nfs_init_context();
    struct nfsfh *fh;
    int res;

    if (nfs == NULL)
        return 1;
    nfs_set_nfsport(nfs, atoi(argv[2]));
    nfs_set_mountport(nfs, atoi(argv[3]));
    if (nfs_mount(nfs, "127.0.0.1", export) != 0)
        return fail(nfs, "mount");

    if (strncmp(cmd, "link-", 5) == 0 && nfs_symlink(nfs, arg, "l") != 0)
        return fail(nfs, "symlink");

    if (strcmp(cmd, "write") == 0 && argc == 7) {
        res = nfs_open(nfs, arg, O_WRONLY, &fh);
        if (res == 0)
            res = write_data(nfs, fh, argv[6]);
    } else if (strcmp(cmd, "create") == 0 && argc == 7) {
        res = nfs_creat(nfs, arg, 0644, &fh);
        if (res == 0)
            res = write_data(nfs, fh, argv[6]);
    } else if (strcmp(cmd, "create-mode") == 0 && argc == 7) {
        res = nfs_creat(nfs, arg, strtol(argv[6], NULL, 8), &fh);
        if (res == 0)
            nfs_close(nfs, fh);
    } else if (strcmp(cmd, "chmod") == 0 && argc == 7) {
        res = nfs_chmod(nfs, arg, strtol(argv[6], NULL, 8));
    } else if (strcmp(cmd, "link-chmod") == 0) {
        res = nfs_lchmod(nfs, "l", 0777);
    } else if (strcmp(cmd, "link-create") == 0) {
        res = nfs_creat(nfs, "l", 0644, &fh);
        if (res == 0)
            nfs_close(nfs, fh);
    } else {
        res = raw(nfs, cmd, argc, argv);
        nfs_destroy_context(nfs);
        return res;
    }

    report(nfs, cmd, res);
    nfs_destroy_context(nfs);
    return 0;
}
