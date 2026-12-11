/*
 * NFSv3 client for the unfs3 owner-write check. Replays what the macOS NFS
 * client does for `cp <0444 file> <dst>`: CREATE, SETATTR mode 0444, then the
 * buffered WRITE arrives after the mode no longer grants owner write.
 *
 * usage: owner-write-client <export> <nfs_port> <mount_port> <name> <data>
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <nfsc/libnfs.h>

static int fail(struct nfs_context *nfs, const char *what)
{
    fprintf(stderr, "owner-write-client: %s: %s\n", what, nfs_get_error(nfs));
    return 1;
}

int main(int argc, char **argv)
{
    if (argc != 6) {
        fprintf(stderr, "usage: %s <export> <nfs_port> <mount_port> <name> <data>\n", argv[0]);
        return 2;
    }
    const char *export = argv[1], *name = argv[4], *data = argv[5];
    struct nfs_context *nfs = nfs_init_context();
    struct nfsfh *fh;

    if (nfs == NULL)
        return 1;
    nfs_set_nfsport(nfs, atoi(argv[2]));
    nfs_set_mountport(nfs, atoi(argv[3]));
    if (nfs_mount(nfs, "127.0.0.1", export) != 0)
        return fail(nfs, "mount");
    if (nfs_creat(nfs, name, 0644, &fh) != 0)
        return fail(nfs, "create");
    if (nfs_chmod(nfs, name, 0444) != 0)
        return fail(nfs, "chmod");
    if (nfs_pwrite(nfs, fh, data, strlen(data), 0) != (int)strlen(data))
        return fail(nfs, "write");
    if (nfs_close(nfs, fh) != 0)
        return fail(nfs, "close");
    nfs_destroy_context(nfs);
    return 0;
}
