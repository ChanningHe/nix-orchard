/*
 * orchard-ifconfig: Minimal Darwin arm64 network interface configurator for
 * headless RestoreRamDisk environments (which lack /sbin/ifconfig, ipconfig,
 * and configd/InterfaceNamer).
 *
 * Uses pure libSystem.B.dylib (zero CoreFoundation/IOKit/libobjc dependencies):
 *  - If the target interface (e.g. en0) is not yet attached to BSD, sends 3 raw
 *    IOKit Mach MIG RPCs to IONetworkStack (kIONetworkStackRegisterInterfaceAll)
 *    using the embedded com.apple.networking.ionetworkstack.user-client
 *    entitlement.
 *  - Attaches AF_INET via SIOCPROTOATTACH, assigns IP/netmask/broadcast via
 *    SIOCAIFADDR, and sets IFF_UP via SIOCSIFFLAGS.
 *
 * Usage:
 *   orchard-ifconfig <iface> <ip> <netmask> [<broadcast>]
 */
#include <stdint.h>
#include <stddef.h>

extern void *__stderrp;
#define stderr __stderrp
extern int *__error(void);
#define errno (*__error())

int fprintf(void *, const char *, ...);
int printf(const char *, ...);
char *strerror(int);
void *memset(void *, int, size_t);
void *memcpy(void *, const void *, size_t);
size_t strlen(const char *);
size_t strlcpy(char *, const char *, size_t);
int socket(int, int, int);
int ioctl(int, unsigned long, ...);
int close(int);
int inet_pton(int, const char *, void *);
int usleep(unsigned int);

/* Pure libSystem Mach IPC declarations */
typedef uint32_t mach_port_t;
typedef int32_t  kern_return_t;
typedef int32_t  mach_msg_return_t;
typedef uint32_t mach_msg_bits_t;
typedef uint32_t mach_msg_size_t;
typedef int32_t  mach_msg_id_t;

extern mach_port_t mach_host_self(void);
extern kern_return_t host_get_io_master(mach_port_t host, mach_port_t *io_master);
extern mach_port_t mig_get_reply_port(void);
extern mach_msg_return_t mach_msg2_internal(void *data, uint64_t option64,
                                            uint64_t msgh_bits_and_send_size,
                                            uint64_t msgh_remote_and_local,
                                            uint64_t msgh_voucher_and_id,
                                            uint64_t desc_count_and_rcv_name,
                                            uint64_t rcv_size, uint64_t timeout);

#define MACH_SEND_MSG                0x00000001ULL
#define MACH_RCV_MSG                 0x00000002ULL
#define MACH64_SEND_KOBJECT_CALL     0x0000000200000000ULL
#define MACH_MSG_TYPE_COPY_SEND      19
#define MACH_MSG_TYPE_MAKE_SEND_ONCE 21
#define MACH_MSGH_BITS(r, l)         ((uint32_t)(r) | ((uint32_t)(l) << 8))
#define MACH_MSGH_BITS_COMPLEX       0x80000000U
#define MACH_MSG_OOL_DESCRIPTOR      1
#define MACH_MSG_PHYSICAL_COPY       0

static mach_msg_return_t kobject_rpc(void *buf, uint32_t bits, uint32_t send_size,
                                     mach_port_t remote, mach_port_t local,
                                     int32_t msgh_id, uint32_t desc_count, uint32_t rcv_size) {
    uint64_t opt = MACH64_SEND_KOBJECT_CALL | MACH_SEND_MSG | MACH_RCV_MSG;
    uint64_t x2 = (uint64_t)bits | ((uint64_t)send_size << 32);
    uint64_t x3 = (uint64_t)remote | ((uint64_t)local << 32);
    uint64_t x4 = (uint64_t)(uint32_t)msgh_id << 32;
    uint64_t x5 = (uint64_t)desc_count | ((uint64_t)local << 32);
    return mach_msg2_internal(buf, opt, x2, x3, x4, x5, rcv_size, 0);
}

#pragma pack(push, 4)
typedef struct {
    mach_msg_bits_t msgh_bits;
    mach_msg_size_t msgh_size;
    mach_port_t     msgh_remote_port;
    mach_port_t     msgh_local_port;
    mach_port_t     msgh_voucher_port;
    mach_msg_id_t   msgh_id;
} mach_msg_header_t;

typedef struct {
    uint32_t msgh_descriptor_count;
} mach_msg_body_t;

typedef struct {
    mach_port_t name;
    uint32_t    pad1;
    uint16_t    pad2;
    uint8_t     disposition;
    uint8_t     type;
} mach_msg_port_descriptor_t;

typedef struct {
    void       *address;
    uint8_t     deallocate;
    uint8_t     copy;
    uint8_t     pad1;
    uint8_t     type;
    uint32_t    size;
} mach_msg_ool_descriptor_t;

typedef struct {
    uint8_t mig_vers;
    uint8_t if_vers;
    uint8_t reserved1;
    uint8_t mig_encoding;
    uint8_t int_rep;
    uint8_t char_rep;
    uint8_t float_rep;
    uint8_t reserved2;
} NDR_record_t;

/* MIG 2804: io_service_get_matching_services */
typedef struct {
    mach_msg_header_t Head;
    NDR_record_t      NDR;
    uint32_t          matchingOffset;
    uint32_t          matchingCnt;
    char              matching[512];
} mig_get_matching_req_t;

typedef struct {
    mach_msg_header_t          Head;
    mach_msg_body_t            msgh_body;
    mach_msg_port_descriptor_t existing;
    uint8_t                    trailer[64];
} mig_port_reply_t;

/* MIG 2802: io_iterator_next */
typedef struct {
    mach_msg_header_t Head;
} mig_iter_next_req_t;

/* MIG 2828: io_registry_entry_set_properties */
typedef struct {
    mach_msg_header_t         Head;
    mach_msg_body_t           msgh_body;
    mach_msg_ool_descriptor_t properties;
    NDR_record_t              NDR;
    uint32_t                  propertiesCnt;
} mig_set_props_req_t;

typedef struct {
    mach_msg_header_t Head;
    NDR_record_t      NDR;
    kern_return_t     RetCode;
    kern_return_t     result;
    uint8_t           trailer[64];
} mig_set_props_reply_t;
#pragma pack(pop)

static const NDR_record_t kNDR = { 0, 0, 0, 0, 1, 0, 0, 0 };

static void register_iokit_network_interfaces(void) {
    mach_port_t io_master = 0;
    kern_return_t kr = host_get_io_master(mach_host_self(), &io_master);
    if (kr != 0 || io_master == 0) {
        fprintf(stderr, "orchard-ifconfig: host_get_io_master failed: 0x%x\n", (unsigned)kr);
        return;
    }

    /* 1. io_service_get_matching_services_ool (MIG 2857) -> iterator */
    const char *match_xml = "<dict><key>IOProviderClass</key><string>IONetworkStack</string></dict>";
    uint32_t match_len = (uint32_t)(strlen(match_xml) + 1);

    union {
        mig_set_props_req_t req;
        mig_port_reply_t    rep;
        uint8_t             raw[256];
    } m1;
    memset(&m1, 0, sizeof(m1));
    m1.req.Head.msgh_bits = MACH_MSGH_BITS_COMPLEX |
                            MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
    m1.req.Head.msgh_size = sizeof(m1.req);
    m1.req.Head.msgh_remote_port = io_master;
    m1.req.Head.msgh_local_port = mig_get_reply_port();
    m1.req.Head.msgh_id = 2857;
    m1.req.msgh_body.msgh_descriptor_count = 1;
    m1.req.properties.address = (void *)match_xml;
    m1.req.properties.deallocate = 0;
    m1.req.properties.copy = MACH_MSG_PHYSICAL_COPY;
    m1.req.properties.type = MACH_MSG_OOL_DESCRIPTOR;
    m1.req.properties.size = match_len;
    m1.req.NDR = kNDR;
    m1.req.propertiesCnt = match_len;

    mach_msg_return_t mr = kobject_rpc(&m1, m1.req.Head.msgh_bits, m1.req.Head.msgh_size,
                                       io_master, m1.req.Head.msgh_local_port, 2857, 1, sizeof(m1.rep));
    if (mr != 0 || !(m1.rep.Head.msgh_bits & MACH_MSGH_BITS_COMPLEX)) {
        int32_t rc = 0;
        memcpy(&rc, m1.raw + 32, sizeof(rc));
        fprintf(stderr, "orchard-ifconfig: io_service_get_matching_services_ool failed: mr=0x%x bits=0x%x rc=0x%x\n",
                (unsigned)mr, (unsigned)m1.rep.Head.msgh_bits, (unsigned)rc);
        return;
    }
    mach_port_t iter = m1.rep.existing.name;
    if (!iter) {
        fprintf(stderr, "orchard-ifconfig: IONetworkStack iterator is null\n");
        return;
    }

    /* 2. io_iterator_next(iter) -> IONetworkStack service port */
    union {
        mig_iter_next_req_t req;
        mig_port_reply_t    rep;
    } m2;
    memset(&m2, 0, sizeof(m2));
    m2.req.Head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
    m2.req.Head.msgh_size = sizeof(m2.req);
    m2.req.Head.msgh_remote_port = iter;
    m2.req.Head.msgh_local_port = mig_get_reply_port();
    m2.req.Head.msgh_id = 2802;

    mr = kobject_rpc(&m2, m2.req.Head.msgh_bits, m2.req.Head.msgh_size,
                     iter, m2.req.Head.msgh_local_port, 2802, 0, sizeof(m2.rep));
    if (mr != 0 || !(m2.rep.Head.msgh_bits & MACH_MSGH_BITS_COMPLEX) || !m2.rep.existing.name) {
        fprintf(stderr, "orchard-ifconfig: io_iterator_next failed: mr=0x%x bits=0x%x\n",
                (unsigned)mr, (unsigned)m2.rep.Head.msgh_bits);
        return;
    }
    mach_port_t stack_svc = m2.rep.existing.name;

    /* 3. io_registry_entry_set_properties(stack_svc, RegisterInterfaceAll=2) */
    const char *prop_xml = "<dict><key>IONetworkStackUserCommand</key><integer size=\"32\">2</integer></dict>";
    uint32_t prop_len = (uint32_t)(strlen(prop_xml) + 1);

    union {
        mig_set_props_req_t   req;
        mig_set_props_reply_t rep;
    } m3;
    memset(&m3, 0, sizeof(m3));
    m3.req.Head.msgh_bits = MACH_MSGH_BITS_COMPLEX |
                            MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
    m3.req.Head.msgh_size = sizeof(m3.req);
    m3.req.Head.msgh_remote_port = stack_svc;
    m3.req.Head.msgh_local_port = mig_get_reply_port();
    m3.req.Head.msgh_id = 2828;
    m3.req.msgh_body.msgh_descriptor_count = 1;
    m3.req.properties.address = (void *)prop_xml;
    m3.req.properties.deallocate = 0;
    m3.req.properties.copy = MACH_MSG_PHYSICAL_COPY;
    m3.req.properties.type = MACH_MSG_OOL_DESCRIPTOR;
    m3.req.properties.size = prop_len;
    m3.req.NDR = kNDR;
    m3.req.propertiesCnt = prop_len;

    mr = kobject_rpc(&m3, m3.req.Head.msgh_bits, m3.req.Head.msgh_size,
                     stack_svc, m3.req.Head.msgh_local_port, 2828, 1, sizeof(m3.rep));
    if (mr != 0 || m3.rep.RetCode != 0 || m3.rep.result != 0) {
        fprintf(stderr, "orchard-ifconfig: IONetworkStack setProperties failed: mr=0x%x rc=0x%x res=0x%x\n",
                (unsigned)mr, (unsigned)m3.rep.RetCode, (unsigned)m3.rep.result);
    } else {
        printf("orchard-ifconfig: IONetworkStack registered all BSD network interfaces\n");
    }
}

#define AF_INET      2
#define SOCK_DGRAM   2
#define IFNAMSIZ     16
#define IFF_UP       0x1

struct in_addr {
    uint32_t s_addr;
};

struct sockaddr_in {
    uint8_t  sin_len;
    uint8_t  sin_family;
    uint16_t sin_port;
    struct in_addr sin_addr;
    char     sin_zero[8];
};

struct ifreq {
    char ifr_name[IFNAMSIZ];
    union {
        struct sockaddr_in ifru_addr;
        int16_t            ifru_flags;
        uint8_t            pad[16];
    } ifr_ifru;
};

struct in_aliasreq {
    char               ifra_name[IFNAMSIZ];
    struct sockaddr_in ifra_addr;
    struct sockaddr_in ifra_broadaddr;
    struct sockaddr_in ifra_mask;
};

#define SIOCSIFFLAGS    0x80206910UL
#define SIOCGIFFLAGS    0xc0206911UL
#define SIOCAIFADDR     0x8040691aUL
#define SIOCPROTOATTACH 0xc0206950UL

static void fill_sin(struct sockaddr_in *sin, uint32_t addr_be) {
    memset(sin, 0, sizeof(*sin));
    sin->sin_len = sizeof(*sin);
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = addr_be;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <iface> <ip> <netmask> [broadcast]\n", argv[0]);
        return 2;
    }

    const char *iface = argv[1];
    struct in_addr ip, mask, bcast;
    if (inet_pton(AF_INET, argv[2], &ip) != 1) {
        fprintf(stderr, "orchard-ifconfig: invalid IP '%s'\n", argv[2]);
        return 2;
    }
    if (inet_pton(AF_INET, argv[3], &mask) != 1) {
        fprintf(stderr, "orchard-ifconfig: invalid netmask '%s'\n", argv[3]);
        return 2;
    }
    if (argc >= 5) {
        if (inet_pton(AF_INET, argv[4], &bcast) != 1) {
            fprintf(stderr, "orchard-ifconfig: invalid broadcast '%s'\n", argv[4]);
            return 2;
        }
    } else {
        bcast.s_addr = (ip.s_addr & mask.s_addr) | (~mask.s_addr);
    }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        fprintf(stderr, "orchard-ifconfig: socket: %s\n", strerror(errno));
        return 1;
    }

    /* 0. If interface is not yet attached to BSD, ask IONetworkStack to register all */
    struct ifreq pifr;
    memset(&pifr, 0, sizeof(pifr));
    strlcpy(pifr.ifr_name, iface, IFNAMSIZ);
    if (ioctl(fd, SIOCGIFFLAGS, &pifr) < 0 && errno == 6) {
        register_iokit_network_interfaces();
        for (int tries = 0; tries < 50; tries++) {
            memset(&pifr, 0, sizeof(pifr));
            strlcpy(pifr.ifr_name, iface, IFNAMSIZ);
            if (ioctl(fd, SIOCGIFFLAGS, &pifr) == 0) {
                break;
            }
            usleep(50000);
        }
    }

    /* 0b. Attach AF_INET protocol to Ethernet interfaces */
    memset(&pifr, 0, sizeof(pifr));
    strlcpy(pifr.ifr_name, iface, IFNAMSIZ);
    if (ioctl(fd, SIOCPROTOATTACH, &pifr) < 0) {
        if (errno != 17) {
            fprintf(stderr, "orchard-ifconfig: note: SIOCPROTOATTACH %s: %s (errno=%d)\n",
                    iface, strerror(errno), errno);
        }
    }

    /* 1. Assign IPv4 address + netmask + broadcast via SIOCAIFADDR */
    struct in_aliasreq ifra;
    memset(&ifra, 0, sizeof(ifra));
    strlcpy(ifra.ifra_name, iface, IFNAMSIZ);
    fill_sin(&ifra.ifra_addr, ip.s_addr);
    fill_sin(&ifra.ifra_mask, mask.s_addr);
    if (iface[0] != 'l' || iface[1] != 'o') {
        fill_sin(&ifra.ifra_broadaddr, bcast.s_addr);
    }

    if (ioctl(fd, SIOCAIFADDR, &ifra) < 0) {
        fprintf(stderr, "orchard-ifconfig: SIOCAIFADDR %s (%s): %s\n",
                iface, argv[2], strerror(errno));
        close(fd);
        return 1;
    }

    /* 2. Bring interface UP */
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strlcpy(ifr.ifr_name, iface, IFNAMSIZ);
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
        fprintf(stderr, "orchard-ifconfig: SIOCGIFFLAGS %s: %s\n",
                iface, strerror(errno));
        close(fd);
        return 1;
    }
    ifr.ifr_ifru.ifru_flags |= IFF_UP;
    if (ioctl(fd, SIOCSIFFLAGS, &ifr) < 0) {
        fprintf(stderr, "orchard-ifconfig: SIOCSIFFLAGS %s: %s\n",
                iface, strerror(errno));
        close(fd);
        return 1;
    }

    close(fd);
    printf("orchard-ifconfig: %s up (%s/%s)\n", iface, argv[2], argv[3]);
    return 0;
}
