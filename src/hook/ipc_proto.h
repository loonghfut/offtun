#ifndef OFFTUN_IPC_PROTO_H
#define OFFTUN_IPC_PROTO_H

#include <stdint.h>

#define OFFTUN_SHM_NAME_A "Local\\OffTunSharedV2"
#define OFFTUN_SHM_NAME_W L"Local\\OffTunSharedV2"

#define OFFTUN_MAGIC   0x4F46544Eu /* 'OFTN' */
#define OFFTUN_VERSION 2u

#define OFFTUN_MAX_BYPASS_CIDRS   64
#define OFFTUN_MAX_BYPASS_DOMAINS 128
#define OFFTUN_FAKEIP_CAPACITY    4096  /* power of 2; low 12 bits of fake IP = slot index */
#define OFFTUN_ROUTE_CAPACITY     1024  /* power of 2 */

/* Fake-IP range: 198.18.0.0/15 (RFC 2544 benchmark range, host byte order) */
#define OFFTUN_FAKEIP_NET  0xC6120000u
#define OFFTUN_FAKEIP_MASK 0xFFFE0000u

/* Fake-IPv6 prefix: fd00:0ff7::/32 (ULA) */
/* First 4 bytes in network order: fd 00 0f f7 */

#define ENTRY_EMPTY     0u
#define ENTRY_WRITING   1u
#define ENTRY_READY     2u
#define ENTRY_CONSUMING 3u

#define ADDR_TYPE_IPV4   1u
#define ADDR_TYPE_DOMAIN 3u
#define ADDR_TYPE_IPV6   4u

#pragma pack(push, 1)

typedef struct OffTunCidr {
    uint32_t net;   /* host byte order */
    uint32_t mask;  /* host byte order */
} OffTunCidr;       /* 8 bytes */

typedef struct OffTunDomain {
    char pattern[128]; /* lowercase, supports exact, *.suffix, *suffix, prefix*, or *mid* */
} OffTunDomain;        /* 128 bytes */

typedef struct OffTunFakeIpEntry {
    volatile uint32_t state;        /* ENTRY_EMPTY / WRITING / READY */
    volatile uint32_t seq;          /* seqlock: odd while writing, even when stable */
    uint32_t fake_ip_host;          /* 198.18.x.y in host byte order; low 12 bits = slot index */
    uint32_t hash;                  /* FNV-1a of lowercase hostname */
    char host[240];                 /* null-terminated lowercase hostname */
} OffTunFakeIpEntry;                /* 256 bytes (8-byte aligned) */

typedef struct OffTunRouteEntry {
    volatile uint32_t state;        /* ENTRY_EMPTY / WRITING / READY / CONSUMING */
    uint32_t pid;
    uint64_t timestamp_ms;          /* GetTickCount64(), 8-byte aligned */
    uint16_t src_port;              /* host byte order */
    uint16_t dst_port;              /* host byte order */
    uint8_t  is_v6;                 /* 0 = IPv4 bridge, 1 = IPv6 bridge */
    uint8_t  addr_type;             /* ADDR_TYPE_IPV4 / DOMAIN / IPV6 */
    uint8_t  reserved[2];
    uint8_t  raw_ip[16];
    char     host[240];             /* hostname or IP literal */
} OffTunRouteEntry;                 /* 280 bytes (8-byte aligned) */

typedef struct OffTunSharedMemory {
    uint32_t magic;                       /* offset 0 */
    uint32_t version;                     /* offset 4 */
    volatile uint32_t active;             /* offset 8: 1 = intercept, 0 = bypass all */
    volatile uint32_t bridge_pid;         /* offset 12: PID of offtun.exe */
    volatile uint16_t bridge_port_v4;     /* offset 16: host order */
    volatile uint16_t bridge_port_v6;     /* offset 18: host order */
    volatile uint32_t hook_dns;           /* offset 20: 1 = enable Fake-IP DNS hook */
    volatile uint32_t block_quic;         /* offset 24: 1 = block UDP:443 non-local */
    volatile uint32_t hook_children;      /* offset 28: 1 = propagate DLL to child processes */
    volatile uint32_t next_fakeip_gen;    /* offset 32: monotonic generation counter */
    uint32_t fakeip_net;                  /* offset 36 */
    uint32_t fakeip_mask;                 /* offset 40 */
    volatile uint32_t bypass_cidr_count;  /* offset 44 */
    volatile uint32_t bypass_domain_count;/* offset 48 */
    volatile uint32_t config_seq;         /* offset 52: seqlock for bypass list updates */
    volatile uint64_t total_hooked_conns; /* offset 56 (8-byte aligned) */
    volatile uint64_t total_fakeip_dns;   /* offset 64 (8-byte aligned) */
    uint16_t hook_dll_dir[260];           /* offset 72 (520 bytes) */
    OffTunCidr   bypass_cidrs[OFFTUN_MAX_BYPASS_CIDRS];     /* offset 592 (512 bytes) */
    OffTunDomain bypass_domains[OFFTUN_MAX_BYPASS_DOMAINS]; /* offset 1104 (16384 bytes) */
    OffTunFakeIpEntry fakeips[OFFTUN_FAKEIP_CAPACITY];      /* offset 17488 (1048576 bytes) */
    OffTunRouteEntry  routes[OFFTUN_ROUTE_CAPACITY];        /* offset 1066064 (286720 bytes) */
} OffTunSharedMemory;                     /* total 1352784 bytes */

#pragma pack(pop)

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(OffTunFakeIpEntry) == 256, "OffTunFakeIpEntry size mismatch");
_Static_assert(sizeof(OffTunRouteEntry) == 280, "OffTunRouteEntry size mismatch");
_Static_assert(sizeof(OffTunSharedMemory) == 1352784, "OffTunSharedMemory size mismatch");
#endif

#endif /* OFFTUN_IPC_PROTO_H */
