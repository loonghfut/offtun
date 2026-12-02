#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN

#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "ipc_proto.h"
#include "minihook.h"

#ifndef SIO_GET_EXTENSION_FUNCTION_POINTER
#define SIO_GET_EXTENSION_FUNCTION_POINTER 0xC8000006
#endif

static const GUID OFFTUN_WSAID_CONNECTEX = {
    0x25a207b9, 0xddf3, 0x4660, {0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e}
};

static const GUID OFFTUN_WSAID_WSASENDMSG = {
    0xa441e712, 0x754f, 0x43ca, {0x84, 0xa7, 0x0d, 0xee, 0x44, 0xcf, 0x60, 0x6d}
};

/* --- Global state --- */
static HANDLE g_shm_handle = NULL;
static OffTunSharedMemory* g_shm = NULL;
static CRITICAL_SECTION g_lock;
static volatile LONG g_initialized = 0;
static volatile LONG g_ws_hooked = 0;
static volatile LONG g_connectex_hooked = 0;
static volatile LONG g_wsasendmsg_hooked = 0;

static volatile LONG g_cached_bridge_pid = 0;
static volatile LONG64 g_last_alive_check = 0;
static volatile LONG g_bridge_alive = 0;

/* Compact, lazy-allocated open-addressing map for redirected socket peers (0 bytes when idle) */
typedef struct SockPeerEntry {
    SOCKET s;
    uint16_t addrlen;
    uint8_t used;
    uint8_t pad;
    union {
        struct sockaddr sa;
        struct sockaddr_in v4;
        struct sockaddr_in6 v6;
    } addr;
} SockPeerEntry; /* ~40 bytes vs 144 bytes previously */

static SockPeerEntry* g_sock_peers = NULL;
static uint32_t g_sock_cap = 0;
static uint32_t g_sock_count = 0;

/* Lazy-allocated, dynamically growing hash set for custom addrinfo pointers (no fixed cap) */
static void** g_ai_set = NULL;
static uint32_t g_ai_cap = 0;
static uint32_t g_ai_count = 0;

/* --- Original function pointers --- */
typedef int (WSAAPI *PFN_connect)(SOCKET, const struct sockaddr*, int);
typedef int (WSAAPI *PFN_WSAConnect)(SOCKET, const struct sockaddr*, int, LPWSABUF, LPWSABUF, LPQOS, LPQOS);
typedef BOOL (PASCAL *PFN_ConnectEx)(SOCKET, const struct sockaddr*, int, PVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef int (PASCAL *PFN_WSASendMsg)(SOCKET, LPWSAMSG, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef int (WSAAPI *PFN_WSAIoctl)(SOCKET, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef BOOL (WSAAPI *PFN_WSAConnectByNameW)(SOCKET, LPWSTR, LPWSTR, LPDWORD, LPSOCKADDR, LPDWORD, LPSOCKADDR, const struct timeval*, LPWSAOVERLAPPED);
typedef BOOL (WSAAPI *PFN_WSAConnectByNameA)(SOCKET, LPCSTR, LPCSTR, LPDWORD, LPSOCKADDR, LPDWORD, LPSOCKADDR, const struct timeval*, LPWSAOVERLAPPED);
typedef int (WSAAPI *PFN_getaddrinfo)(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA*);
typedef int (WSAAPI *PFN_GetAddrInfoW)(PCWSTR, PCWSTR, const ADDRINFOW*, PADDRINFOW*);
typedef int (WSAAPI *PFN_GetAddrInfoExW)(PCWSTR, PCWSTR, DWORD, LPGUID, const ADDRINFOEXW*, PADDRINFOEXW*, struct timeval*, LPOVERLAPPED, LPLOOKUPSERVICE_COMPLETION_ROUTINE, LPHANDLE);
typedef void (WSAAPI *PFN_freeaddrinfo)(PADDRINFOA);
typedef void (WSAAPI *PFN_FreeAddrInfoW)(PADDRINFOW);
typedef void (WSAAPI *PFN_FreeAddrInfoExW)(PADDRINFOEXW);
typedef int (WSAAPI *PFN_getpeername)(SOCKET, struct sockaddr*, int*);
typedef int (WSAAPI *PFN_closesocket)(SOCKET);
typedef int (WSAAPI *PFN_sendto)(SOCKET, const char*, int, int, const struct sockaddr*, int);
typedef int (WSAAPI *PFN_WSASendTo)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const struct sockaddr*, int, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);

typedef BOOL (WINAPI *PFN_CreateProcessW)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
typedef BOOL (WINAPI *PFN_CreateProcessA)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);
typedef HMODULE (WINAPI *PFN_LoadLibraryW)(LPCWSTR);
typedef HMODULE (WINAPI *PFN_LoadLibraryExW)(LPCWSTR, HANDLE, DWORD);
typedef HMODULE (WINAPI *PFN_LoadLibraryA)(LPCSTR);
typedef HMODULE (WINAPI *PFN_LoadLibraryExA)(LPCSTR, HANDLE, DWORD);

static PFN_connect           real_connect = NULL;
static PFN_WSAConnect        real_WSAConnect = NULL;
static PFN_ConnectEx         real_ConnectEx = NULL;
static PFN_WSASendMsg        real_WSASendMsg = NULL;
static PFN_WSAIoctl          real_WSAIoctl = NULL;
static PFN_WSAConnectByNameW real_WSAConnectByNameW = NULL;
static PFN_WSAConnectByNameA real_WSAConnectByNameA = NULL;
static PFN_getaddrinfo       real_getaddrinfo = NULL;
static PFN_GetAddrInfoW      real_GetAddrInfoW = NULL;
static PFN_GetAddrInfoExW    real_GetAddrInfoExW = NULL;
static PFN_freeaddrinfo      real_freeaddrinfo = NULL;
static PFN_FreeAddrInfoW     real_FreeAddrInfoW = NULL;
static PFN_FreeAddrInfoExW   real_FreeAddrInfoExW = NULL;
static PFN_getpeername       real_getpeername = NULL;
static PFN_closesocket       real_closesocket = NULL;
static PFN_sendto            real_sendto = NULL;
static PFN_WSASendTo         real_WSASendTo = NULL;

static PFN_CreateProcessW    real_CreateProcessW = NULL;
static PFN_CreateProcessA    real_CreateProcessA = NULL;
static PFN_LoadLibraryW      real_LoadLibraryW = NULL;
static PFN_LoadLibraryExW    real_LoadLibraryExW = NULL;
static PFN_LoadLibraryA      real_LoadLibraryA = NULL;
static PFN_LoadLibraryExA    real_LoadLibraryExA = NULL;

static void install_winsock_hooks(void);

/* --- Utilities --- */

static uint32_t fnv1a_lower(const char* s) {
    uint32_t h = 2166136261u;
    while (*s) {
        unsigned char c = (unsigned char)*s++;
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
        h ^= c;
        h *= 16777619u;
    }
    return h;
}

static void str_to_lower_trunc(const char* src, char* dst, size_t cap) {
    size_t i = 0;
    for (; i + 1 < cap && src[i]; i++) {
        char c = src[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c + ('a' - 'A'));
        dst[i] = c;
    }
    dst[i] = '\0';
}

static uint32_t hash_ptr(uintptr_t v) {
    v ^= v >> 16;
    v *= 0x45d9f3bu;
    v ^= v >> 16;
    return (uint32_t)v;
}

static OffTunSharedMemory* get_shm(void) {
    OffTunSharedMemory* cur = (OffTunSharedMemory*)InterlockedCompareExchangePointer((PVOID volatile*)&g_shm, NULL, NULL);
    if (cur) return cur;

    EnterCriticalSection(&g_lock);
    if (!g_shm) {
        wchar_t shm_name[128];
        DWORD env_len = GetEnvironmentVariableW(L"OFFTUN_SHM_NAME", shm_name, 127);
        const wchar_t* target_name = (env_len > 0 && env_len < 127) ? shm_name : OFFTUN_SHM_NAME_W;

        HANDLE h = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, target_name);
        if (h) {
            void* p = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(OffTunSharedMemory));
            if (p) {
                OffTunSharedMemory* shm = (OffTunSharedMemory*)p;
                if (shm->magic == OFFTUN_MAGIC && shm->version == OFFTUN_VERSION) {
                    g_shm_handle = h;
                    MemoryBarrier();
                    InterlockedExchangePointer((PVOID volatile*)&g_shm, shm);
                } else {
                    UnmapViewOfFile(p);
                    CloseHandle(h);
                }
            } else {
                CloseHandle(h);
            }
        }
    }
    cur = g_shm;
    LeaveCriticalSection(&g_lock);
    return cur;
}

static int is_offtun_active(OffTunSharedMemory** out_shm) {
    OffTunSharedMemory* shm = get_shm();
    if (!shm) return 0;
    if (shm->magic != OFFTUN_MAGIC || shm->version != OFFTUN_VERSION) return 0;
    if (!shm->active || shm->bridge_port_v4 == 0) return 0;
    DWORD pid = shm->bridge_pid;
    if (pid == 0 || pid == GetCurrentProcessId()) return 0;

    LONGLONG now = (LONGLONG)GetTickCount64();
    LONG cached_pid = InterlockedCompareExchange(&g_cached_bridge_pid, 0, 0);
    LONGLONG last_chk = InterlockedCompareExchange64(&g_last_alive_check, 0, 0);
    if ((DWORD)cached_pid != pid || (now - last_chk) > 1000) {
        HANDLE hProc = OpenProcess(SYNCHRONIZE, FALSE, pid);
        LONG alive = 0;
        if (hProc) {
            alive = (WaitForSingleObject(hProc, 0) == WAIT_TIMEOUT) ? 1 : 0;
            CloseHandle(hProc);
        }
        InterlockedExchange(&g_bridge_alive, alive);
        InterlockedExchange(&g_cached_bridge_pid, (LONG)pid);
        InterlockedExchange64(&g_last_alive_check, now);
    }

    if (!InterlockedCompareExchange(&g_bridge_alive, 0, 0)) return 0;
    if (out_shm) *out_shm = shm;
    return 1;
}

/* --- Fake-IP & Bypass helpers --- */

static int is_fake_ipv4_host(uint32_t ip_host, OffTunSharedMemory* shm) {
    return (ip_host & shm->fakeip_mask) == shm->fakeip_net;
}

static int is_fake_ipv6(const struct in6_addr* a6) {
    return a6->s6_addr[0] == 0xFD && a6->s6_addr[1] == 0x00 &&
           a6->s6_addr[2] == 0x0F && a6->s6_addr[3] == 0xF7;
}

static uint32_t extract_fake_ipv4_from_v6(const struct in6_addr* a6) {
    uint32_t net_ip;
    memcpy(&net_ip, &a6->s6_addr[12], 4);
    return ntohl(net_ip);
}

static int is_bypass_ipv4_host(uint32_t ip_host, OffTunSharedMemory* shm) {
    if (is_fake_ipv4_host(ip_host, shm)) return 0;
    if (ip_host == 0) return 1;
    if ((ip_host & 0xFF000000u) == 0x7F000000u) return 1; /* 127.0.0.0/8 */
    if ((ip_host & 0xFFFF0000u) == 0xA9FE0000u) return 1; /* 169.254.0.0/16 */
    if ((ip_host & 0xF0000000u) == 0xE0000000u) return 1; /* 224.0.0.0/4 multicast */
    if (ip_host == 0xFFFFFFFFu) return 1;

    /* Seqlock-protected read of bypass CIDRs */
    for (int retry = 0; retry < 4; retry++) {
        uint32_t seq1 = shm->config_seq;
        if (seq1 & 1u) { YieldProcessor(); continue; }
        MemoryBarrier();

        uint32_t cnt = shm->bypass_cidr_count;
        if (cnt > OFFTUN_MAX_BYPASS_CIDRS) cnt = OFFTUN_MAX_BYPASS_CIDRS;
        int matched = 0;
        for (uint32_t i = 0; i < cnt; i++) {
            if ((ip_host & shm->bypass_cidrs[i].mask) == shm->bypass_cidrs[i].net) {
                matched = 1;
                break;
            }
        }
        MemoryBarrier();
        if (shm->config_seq == seq1) return matched;
    }
    return 0;
}

static int is_ipv4_mapped_v6(const struct in6_addr* a6, uint32_t* out_ip_net) {
    static const uint8_t v4map[12] = {0,0,0,0,0,0,0,0,0,0,0xFF,0xFF};
    if (memcmp(a6->s6_addr, v4map, 12) == 0) {
        if (out_ip_net) memcpy(out_ip_net, &a6->s6_addr[12], 4);
        return 1;
    }
    return 0;
}

static int is_bypass_ipv6(const struct in6_addr* a6, OffTunSharedMemory* shm) {
    if (is_fake_ipv6(a6)) return 0;
    static const uint8_t lo[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    static const uint8_t unspec[16] = {0};
    if (memcmp(a6->s6_addr, lo, 16) == 0) return 1;
    if (memcmp(a6->s6_addr, unspec, 16) == 0) return 1;
    /* fe80::/10 link-local */
    if (a6->s6_addr[0] == 0xFE && (a6->s6_addr[1] & 0xC0) == 0x80) return 1;
    /* fc00::/7 ULA private (excluding fd00:0ff7::/32 handled above) */
    if ((a6->s6_addr[0] & 0xFE) == 0xFC) return 1;
    /* ff00::/8 multicast */
    if (a6->s6_addr[0] == 0xFF) return 1;
    uint32_t ip_net = 0;
    if (is_ipv4_mapped_v6(a6, &ip_net)) {
        return is_bypass_ipv4_host(ntohl(ip_net), shm);
    }
    return 0;
}

/* Iterative wildcard matcher supporting '*', '?' and '*.example.com' (matches apex too) */
static int wildcard_match(const char* str, const char* pat) {
    const char* s = str;
    const char* p = pat;
    const char* star = NULL;
    const char* ss = NULL;

    while (*s) {
        if (*p == '?' || *p == *s) {
            s++;
            p++;
        } else if (*p == '*') {
            star = p++;
            ss = s;
        } else if (star) {
            p = star + 1;
            s = ++ss;
        } else {
            return 0;
        }
    }
    while (*p == '*') p++;
    return *p == '\0';
}

static int domain_matches_pattern(const char* host, const char* pat) {
    if (!pat || !pat[0]) return 0;
    if (pat[0] == '*' && pat[1] == '.') {
        if (strcmp(host, pat + 2) == 0) return 1;
    }
    return wildcard_match(host, pat);
}

static int is_bypass_domain(const char* lower_host, OffTunSharedMemory* shm) {
    if (!lower_host || !lower_host[0]) return 1;
    if (strcmp(lower_host, "localhost") == 0) return 1;
    size_t len = strlen(lower_host);
    if (len >= 6 && strcmp(lower_host + len - 6, ".local") == 0) return 1;
    if (len >= 10 && strcmp(lower_host + len - 10, ".localhost") == 0) return 1;

    for (int retry = 0; retry < 4; retry++) {
        uint32_t seq1 = shm->config_seq;
        if (seq1 & 1u) { YieldProcessor(); continue; }
        MemoryBarrier();

        uint32_t cnt = shm->bypass_domain_count;
        if (cnt > OFFTUN_MAX_BYPASS_DOMAINS) cnt = OFFTUN_MAX_BYPASS_DOMAINS;
        int matched = 0;
        for (uint32_t i = 0; i < cnt; i++) {
            char pat[128];
            memcpy(pat, shm->bypass_domains[i].pattern, sizeof(pat));
            pat[127] = '\0';
            if (domain_matches_pattern(lower_host, pat)) {
                matched = 1;
                break;
            }
        }
        MemoryBarrier();
        if (shm->config_seq == seq1) return matched;
    }
    return 0;
}

/*
 * O(1) reversible Fake-IP encoding inside 198.18.0.0/15:
 *   low 12 bits  = slot index [0..4095]
 *   high 5 bits  = generation [1..30] (never 0, never 31)
 * Reverse lookup is a single O(1) index read protected by seqlock!
 */
static uint32_t make_fake_ip(OffTunSharedMemory* shm, uint32_t idx) {
    uint32_t gen = (uint32_t)InterlockedIncrement((volatile LONG*)&shm->next_fakeip_gen);
    uint32_t hi = (gen % 30u) + 1u; /* 1..30 */
    uint32_t offset = (hi << 12) | (idx & (OFFTUN_FAKEIP_CAPACITY - 1));
    return shm->fakeip_net | offset;
}

static uint32_t alloc_or_find_fakeip(OffTunSharedMemory* shm, const char* lower_host) {
    uint32_t h = fnv1a_lower(lower_host);
    uint32_t start = h & (OFFTUN_FAKEIP_CAPACITY - 1);

    for (uint32_t probe = 0; probe < 64; probe++) {
        uint32_t idx = (start + probe) & (OFFTUN_FAKEIP_CAPACITY - 1);
        OffTunFakeIpEntry* e = &shm->fakeips[idx];

        /* Wait briefly if another thread is currently populating this slot */
        uint32_t st = e->state;
        int spins = 0;
        while (st == ENTRY_WRITING && spins < 64) {
            YieldProcessor();
            st = e->state;
            spins++;
        }

        if (st == ENTRY_READY) {
            uint32_t s1 = e->seq;
            if ((s1 & 1u) == 0) {
                MemoryBarrier();
                uint32_t eh = e->hash;
                uint32_t fip = e->fake_ip_host;
                int eq = (eh == h && strncmp(e->host, lower_host, sizeof(e->host)) == 0);
                MemoryBarrier();
                if (e->seq == s1 && eq) {
                    return fip;
                }
            }
        } else if (st == ENTRY_EMPTY) {
            if (InterlockedCompareExchange((volatile LONG*)&e->state, ENTRY_WRITING, ENTRY_EMPTY) == ENTRY_EMPTY) {
                uint32_t cur_seq = e->seq;
                e->seq = (cur_seq + 1u) | 1u; /* odd = writing */
                MemoryBarrier();

                uint32_t fip = make_fake_ip(shm, idx);
                e->fake_ip_host = fip;
                e->hash = h;
                strncpy(e->host, lower_host, sizeof(e->host) - 1);
                e->host[sizeof(e->host) - 1] = '\0';

                MemoryBarrier();
                e->seq = (e->seq + 1u) & ~1u; /* even = stable */
                MemoryBarrier();
                e->state = ENTRY_READY;
                InterlockedIncrement64((volatile LONGLONG*)&shm->total_fakeip_dns);
                return fip;
            }
            /* Someone else grabbed the slot; re-evaluate this same slot */
            probe--;
            YieldProcessor();
        }
    }

    /* Cluster full: safely claim a slot via CAS (ENTRY_READY -> ENTRY_WRITING) */
    for (uint32_t probe = 0; probe < 64; probe++) {
        uint32_t idx = (start + probe) & (OFFTUN_FAKEIP_CAPACITY - 1);
        OffTunFakeIpEntry* e = &shm->fakeips[idx];
        if (InterlockedCompareExchange((volatile LONG*)&e->state, ENTRY_WRITING, ENTRY_READY) == ENTRY_READY) {
            uint32_t cur_seq = e->seq;
            e->seq = (cur_seq + 1u) | 1u;
            MemoryBarrier();

            uint32_t fip = make_fake_ip(shm, idx);
            e->fake_ip_host = fip;
            e->hash = h;
            strncpy(e->host, lower_host, sizeof(e->host) - 1);
            e->host[sizeof(e->host) - 1] = '\0';

            MemoryBarrier();
            e->seq = (e->seq + 1u) & ~1u;
            MemoryBarrier();
            e->state = ENTRY_READY;
            InterlockedIncrement64((volatile LONGLONG*)&shm->total_fakeip_dns);
            return fip;
        }
    }
    return make_fake_ip(shm, start);
}

/* O(1) reverse Fake-IP lookup using direct slot index + seqlock */
static int lookup_fakeip_host(OffTunSharedMemory* shm, uint32_t fake_ip_host, char* out_host, size_t cap) {
    uint32_t idx = fake_ip_host & (OFFTUN_FAKEIP_CAPACITY - 1);
    OffTunFakeIpEntry* e = &shm->fakeips[idx];

    for (int retry = 0; retry < 8; retry++) {
        uint32_t s1 = e->seq;
        if (s1 & 1u) { YieldProcessor(); continue; }
        MemoryBarrier();
        if (e->state != ENTRY_READY || e->fake_ip_host != fake_ip_host) {
            return 0;
        }
        size_t copy_len = (cap - 1 < sizeof(e->host) - 1) ? (cap - 1) : (sizeof(e->host) - 1);
        memcpy(out_host, e->host, copy_len);
        out_host[copy_len] = '\0';
        MemoryBarrier();
        if (e->seq == s1) {
            return out_host[0] != '\0';
        }
    }
    return 0;
}

static void register_route(
    OffTunSharedMemory* shm,
    uint16_t src_port,
    uint16_t dst_port,
    uint8_t is_v6,
    uint8_t addr_type,
    const uint8_t* raw_ip,
    const char* host)
{
    uint32_t start = ((uint32_t)src_port * 2654435761u + (uint32_t)is_v6) & (OFFTUN_ROUTE_CAPACITY - 1);
    ULONGLONG now = GetTickCount64();
    DWORD pid = GetCurrentProcessId();

    for (uint32_t pass = 0; pass < 2; pass++) {
        for (uint32_t probe = 0; probe < 32; probe++) {
            uint32_t idx = (start + probe) & (OFFTUN_ROUTE_CAPACITY - 1);
            OffTunRouteEntry* r = &shm->routes[idx];
            uint32_t st = r->state;
            int steal = 0;
            if (st == ENTRY_EMPTY) {
                steal = 1;
            } else if (st == ENTRY_READY) {
                if (pass == 1 || (r->src_port == src_port && r->is_v6 == is_v6) ||
                    (now >= r->timestamp_ms && (now - r->timestamp_ms) > 15000ULL)) {
                    steal = 1;
                }
            }

            if (steal) {
                LONG prev = (LONG)st;
                if (InterlockedCompareExchange((volatile LONG*)&r->state, ENTRY_WRITING, prev) == prev) {
                    r->pid = pid;
                    r->timestamp_ms = now;
                    r->src_port = src_port;
                    r->dst_port = dst_port;
                    r->is_v6 = is_v6;
                    r->addr_type = addr_type;
                    r->reserved[0] = 0;
                    r->reserved[1] = 0;
                    if (raw_ip) memcpy(r->raw_ip, raw_ip, 16);
                    else memset(r->raw_ip, 0, 16);
                    strncpy(r->host, host, sizeof(r->host) - 1);
                    r->host[sizeof(r->host) - 1] = '\0';
                    MemoryBarrier();
                    r->state = ENTRY_READY;
                    InterlockedIncrement64((volatile LONGLONG*)&shm->total_hooked_conns);
                    return;
                }
            }
        }
    }
}

/* --- Compact, lazy-allocated per-process socket peer hash map --- */

static int sock_map_grow(uint32_t new_cap) {
    SockPeerEntry* tbl = (SockPeerEntry*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, new_cap * sizeof(SockPeerEntry));
    if (!tbl) return 0;
    if (g_sock_peers) {
        uint32_t mask = new_cap - 1;
        for (uint32_t i = 0; i < g_sock_cap; i++) {
            if (!g_sock_peers[i].used) continue;
            uint32_t idx = hash_ptr((uintptr_t)g_sock_peers[i].s) & mask;
            while (tbl[idx].used) idx = (idx + 1) & mask;
            tbl[idx] = g_sock_peers[i];
        }
        HeapFree(GetProcessHeap(), 0, g_sock_peers);
    }
    g_sock_peers = tbl;
    g_sock_cap = new_cap;
    return 1;
}

static void track_sock_peer(SOCKET s, const struct sockaddr* addr, int addrlen) {
    if (!addr || addrlen <= 0 || addrlen > (int)sizeof(g_sock_peers[0].addr)) return;
    EnterCriticalSection(&g_lock);
    if (g_sock_cap == 0) {
        if (!sock_map_grow(64)) { LeaveCriticalSection(&g_lock); return; }
    } else if (g_sock_count * 2 >= g_sock_cap && g_sock_cap < 16384) {
        sock_map_grow(g_sock_cap * 2);
    }

    uint32_t mask = g_sock_cap - 1;
    uint32_t idx = hash_ptr((uintptr_t)s) & mask;
    for (uint32_t i = 0; i < g_sock_cap; i++) {
        uint32_t slot = (idx + i) & mask;
        if (!g_sock_peers[slot].used) {
            g_sock_peers[slot].used = 1;
            g_sock_peers[slot].s = s;
            g_sock_peers[slot].addrlen = (uint16_t)addrlen;
            memcpy(&g_sock_peers[slot].addr, addr, (size_t)addrlen);
            g_sock_count++;
            break;
        }
        if (g_sock_peers[slot].s == s) {
            g_sock_peers[slot].addrlen = (uint16_t)addrlen;
            memcpy(&g_sock_peers[slot].addr, addr, (size_t)addrlen);
            break;
        }
    }
    LeaveCriticalSection(&g_lock);
}

static int get_tracked_peer(SOCKET s, struct sockaddr* addr, int* addrlen) {
    int found = 0;
    EnterCriticalSection(&g_lock);
    if (g_sock_peers && g_sock_count > 0) {
        uint32_t mask = g_sock_cap - 1;
        uint32_t idx = hash_ptr((uintptr_t)s) & mask;
        for (uint32_t i = 0; i < g_sock_cap; i++) {
            uint32_t slot = (idx + i) & mask;
            if (!g_sock_peers[slot].used) break;
            if (g_sock_peers[slot].s == s) {
                int need = (int)g_sock_peers[slot].addrlen;
                if (*addrlen < need) {
                    *addrlen = need;
                    found = -1;
                } else {
                    memcpy(addr, &g_sock_peers[slot].addr, (size_t)need);
                    *addrlen = need;
                    found = 1;
                }
                break;
            }
        }
    }
    LeaveCriticalSection(&g_lock);
    return found;
}

static void untrack_sock_peer(SOCKET s) {
    EnterCriticalSection(&g_lock);
    if (g_sock_peers && g_sock_count > 0) {
        uint32_t mask = g_sock_cap - 1;
        uint32_t idx = hash_ptr((uintptr_t)s) & mask;
        for (uint32_t i = 0; i < g_sock_cap; i++) {
            uint32_t slot = (idx + i) & mask;
            if (!g_sock_peers[slot].used) break;
            if (g_sock_peers[slot].s == s) {
                /* Backward-shift deletion preserves linear-probing invariants with zero tombstones */
                g_sock_peers[slot].used = 0;
                g_sock_count--;
                uint32_t hole = slot;
                uint32_t cur = (hole + 1) & mask;
                while (g_sock_peers[cur].used) {
                    uint32_t home = hash_ptr((uintptr_t)g_sock_peers[cur].s) & mask;
                    uint32_t dist_cur = (cur - home) & mask;
                    uint32_t dist_hole = (hole - home) & mask;
                    if (dist_hole < dist_cur) {
                        g_sock_peers[hole] = g_sock_peers[cur];
                        g_sock_peers[cur].used = 0;
                        hole = cur;
                    }
                    cur = (cur + 1) & mask;
                }
                break;
            }
        }
    }
    LeaveCriticalSection(&g_lock);
}

/* --- Dynamic hash set for custom addrinfo pointers (unlimited capacity) --- */

static int ai_set_grow(uint32_t new_cap) {
    void** tbl = (void**)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, new_cap * sizeof(void*));
    if (!tbl) return 0;
    if (g_ai_set) {
        uint32_t mask = new_cap - 1;
        for (uint32_t i = 0; i < g_ai_cap; i++) {
            if (!g_ai_set[i]) continue;
            uint32_t idx = hash_ptr((uintptr_t)g_ai_set[i]) & mask;
            while (tbl[idx]) idx = (idx + 1) & mask;
            tbl[idx] = g_ai_set[i];
        }
        HeapFree(GetProcessHeap(), 0, g_ai_set);
    }
    g_ai_set = tbl;
    g_ai_cap = new_cap;
    return 1;
}

static int track_ai_ptr(void* p) {
    if (!p) return 0;
    int ok = 0;
    EnterCriticalSection(&g_lock);
    if (g_ai_cap == 0) {
        if (!ai_set_grow(64)) { LeaveCriticalSection(&g_lock); return 0; }
    } else if (g_ai_count * 2 >= g_ai_cap) {
        if (!ai_set_grow(g_ai_cap * 2)) { LeaveCriticalSection(&g_lock); return 0; }
    }
    uint32_t mask = g_ai_cap - 1;
    uint32_t idx = hash_ptr((uintptr_t)p) & mask;
    for (uint32_t i = 0; i < g_ai_cap; i++) {
        uint32_t slot = (idx + i) & mask;
        if (!g_ai_set[slot]) {
            g_ai_set[slot] = p;
            g_ai_count++;
            ok = 1;
            break;
        }
        if (g_ai_set[slot] == p) {
            ok = 1;
            break;
        }
    }
    LeaveCriticalSection(&g_lock);
    return ok;
}

static int untrack_ai_ptr(void* p) {
    if (!p) return 0;
    int found = 0;
    EnterCriticalSection(&g_lock);
    if (g_ai_set && g_ai_count > 0) {
        uint32_t mask = g_ai_cap - 1;
        uint32_t idx = hash_ptr((uintptr_t)p) & mask;
        for (uint32_t i = 0; i < g_ai_cap; i++) {
            uint32_t slot = (idx + i) & mask;
            if (!g_ai_set[slot]) break;
            if (g_ai_set[slot] == p) {
                g_ai_set[slot] = NULL;
                g_ai_count--;
                uint32_t hole = slot;
                uint32_t cur = (hole + 1) & mask;
                while (g_ai_set[cur]) {
                    uint32_t home = hash_ptr((uintptr_t)g_ai_set[cur]) & mask;
                    uint32_t dist_cur = (cur - home) & mask;
                    uint32_t dist_hole = (hole - home) & mask;
                    if (dist_hole < dist_cur) {
                        g_ai_set[hole] = g_ai_set[cur];
                        g_ai_set[cur] = NULL;
                        hole = cur;
                    }
                    cur = (cur + 1) & mask;
                }
                found = 1;
                break;
            }
        }
    }
    LeaveCriticalSection(&g_lock);
    return found;
}

/* --- Core socket redirect preparation --- */

static int is_v6_any_or_loopback(const struct in6_addr* a6) {
    static const uint8_t unspec[16] = {0};
    static const uint8_t lo[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    if (memcmp(a6->s6_addr, unspec, 16) == 0) return 1;
    if (memcmp(a6->s6_addr, lo, 16) == 0) return 1;
    uint32_t v4_net = 0;
    if (is_ipv4_mapped_v6(a6, &v4_net)) {
        uint32_t h = ntohl(v4_net);
        return h == 0 || (h & 0xFF000000u) == 0x7F000000u;
    }
    return 0;
}

/*
 * Returns:
 *   1 if redirected (redirect_sa & redirect_len populated),
 *   0 if should pass through directly,
 *  -1 if blocked (e.g. QUIC UDP:443 -> WSAEACCES),
 *  -2 if stale Fake-IP missing from table (-> WSAEHOSTUNREACH)
 */
static int prepare_redirect(
    SOCKET s,
    const struct sockaddr* name,
    int namelen,
    const char* override_host,
    struct sockaddr_storage* redirect_sa,
    int* redirect_len)
{
    OffTunSharedMemory* shm = NULL;
    if (!is_offtun_active(&shm)) return 0;
    if (!name || namelen < (int)sizeof(struct sockaddr_in)) return 0;

    int sock_type = 0;
    int optlen = sizeof(sock_type);
    if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char*)&sock_type, &optlen) != 0) {
        return 0;
    }

    char target_host[240];
    target_host[0] = '\0';
    uint16_t dst_port = 0;
    uint8_t addr_type = ADDR_TYPE_IPV4;
    uint8_t raw_ip[16] = {0};

    if (name->sa_family == AF_INET && namelen >= (int)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in* sin = (const struct sockaddr_in*)name;
        dst_port = ntohs(sin->sin_port);
        uint32_t ip_host = ntohl(sin->sin_addr.s_addr);

        if (sock_type == SOCK_DGRAM) {
            if (shm->block_quic && dst_port == 443 && !is_bypass_ipv4_host(ip_host, shm)) {
                return -1;
            }
            return 0;
        }
        if (sock_type != SOCK_STREAM) return 0;
        if (dst_port == 0) return 0;
        if (is_bypass_ipv4_host(ip_host, shm)) return 0;

        if (override_host && override_host[0]) {
            addr_type = ADDR_TYPE_DOMAIN;
            strncpy(target_host, override_host, sizeof(target_host) - 1);
            target_host[sizeof(target_host) - 1] = '\0';
        } else if (is_fake_ipv4_host(ip_host, shm)) {
            if (!lookup_fakeip_host(shm, ip_host, target_host, sizeof(target_host))) {
                return -2; /* Never leak reserved 198.18.x.y to upstream proxy */
            }
            addr_type = ADDR_TYPE_DOMAIN;
        } else {
            addr_type = ADDR_TYPE_IPV4;
            memcpy(raw_ip, &sin->sin_addr.s_addr, 4);
            snprintf(target_host, sizeof(target_host), "%u.%u.%u.%u",
                (ip_host >> 24) & 0xFF, (ip_host >> 16) & 0xFF,
                (ip_host >> 8) & 0xFF, ip_host & 0xFF);
        }
    } else if (name->sa_family == AF_INET6 && namelen >= (int)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6* sin6 = (const struct sockaddr_in6*)name;
        dst_port = ntohs(sin6->sin6_port);

        if (sock_type == SOCK_DGRAM) {
            if (shm->block_quic && dst_port == 443 && !is_bypass_ipv6(&sin6->sin6_addr, shm)) {
                return -1;
            }
            return 0;
        }
        if (sock_type != SOCK_STREAM) return 0;
        if (dst_port == 0) return 0;
        if (is_bypass_ipv6(&sin6->sin6_addr, shm)) return 0;

        uint32_t v4_net = 0;
        if (override_host && override_host[0]) {
            addr_type = ADDR_TYPE_DOMAIN;
            strncpy(target_host, override_host, sizeof(target_host) - 1);
            target_host[sizeof(target_host) - 1] = '\0';
        } else if (is_fake_ipv6(&sin6->sin6_addr)) {
            uint32_t fip = extract_fake_ipv4_from_v6(&sin6->sin6_addr);
            if (!lookup_fakeip_host(shm, fip, target_host, sizeof(target_host))) {
                return -2;
            }
            addr_type = ADDR_TYPE_DOMAIN;
        } else if (is_ipv4_mapped_v6(&sin6->sin6_addr, &v4_net)) {
            uint32_t ip_host = ntohl(v4_net);
            if (is_fake_ipv4_host(ip_host, shm)) {
                if (!lookup_fakeip_host(shm, ip_host, target_host, sizeof(target_host))) {
                    return -2;
                }
                addr_type = ADDR_TYPE_DOMAIN;
            } else {
                addr_type = ADDR_TYPE_IPV4;
                memcpy(raw_ip, &v4_net, 4);
                snprintf(target_host, sizeof(target_host), "%u.%u.%u.%u",
                    (ip_host >> 24) & 0xFF, (ip_host >> 16) & 0xFF,
                    (ip_host >> 8) & 0xFF, ip_host & 0xFF);
            }
        } else {
            addr_type = ADDR_TYPE_IPV6;
            memcpy(raw_ip, &sin6->sin6_addr, 16);
            inet_ntop(AF_INET6, &sin6->sin6_addr, target_host, sizeof(target_host));
        }
    } else {
        return 0;
    }

    /* Inspect local bound address / family of socket s */
    struct sockaddr_storage local_sa;
    int local_len = sizeof(local_sa);
    memset(&local_sa, 0, sizeof(local_sa));
    int is_bound = (getsockname(s, (struct sockaddr*)&local_sa, &local_len) == 0);

    int sock_family = AF_INET;
    if (is_bound) {
        sock_family = local_sa.ss_family;
    } else {
        WSAPROTOCOL_INFOW pinfo;
        int plen = sizeof(pinfo);
        if (getsockopt(s, SOL_SOCKET, SO_PROTOCOL_INFOW, (char*)&pinfo, &plen) == 0) {
            sock_family = pinfo.iAddressFamily;
        } else {
            sock_family = name->sa_family;
        }
    }

    uint16_t src_port = 0;
    uint8_t use_v6_bridge = 0;

    if (sock_family == AF_INET) {
        if (is_bound) {
            uint32_t lip = ntohl(((struct sockaddr_in*)&local_sa)->sin_addr.s_addr);
            /* If explicitly bound to a non-wildcard, non-loopback NIC IP, cannot connect to 127.0.0.1 */
            if (lip != 0 && (lip & 0xFF000000u) != 0x7F000000u) {
                return 0;
            }
        }
        if (!is_bound || ((struct sockaddr_in*)&local_sa)->sin_port == 0) {
            struct sockaddr_in bsa;
            memset(&bsa, 0, sizeof(bsa));
            bsa.sin_family = AF_INET;
            bsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            bsa.sin_port = 0;
            if (bind(s, (struct sockaddr*)&bsa, sizeof(bsa)) != 0) {
                return 0;
            }
            local_len = sizeof(local_sa);
            if (getsockname(s, (struct sockaddr*)&local_sa, &local_len) != 0) return 0;
        }
        src_port = ntohs(((struct sockaddr_in*)&local_sa)->sin_port);
        use_v6_bridge = 0;

        struct sockaddr_in* r4 = (struct sockaddr_in*)redirect_sa;
        memset(r4, 0, sizeof(*r4));
        r4->sin_family = AF_INET;
        r4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        r4->sin_port = htons(shm->bridge_port_v4);
        *redirect_len = sizeof(*r4);
    } else if (sock_family == AF_INET6) {
        if (is_bound) {
            struct sockaddr_in6* l6_chk = (struct sockaddr_in6*)&local_sa;
            if (!is_v6_any_or_loopback(&l6_chk->sin6_addr)) {
                return 0;
            }
        }

        /* Determine whether we can use IPv6 bridge or IPv4-mapped bridge BEFORE calling bind() */
        int use_v4_mapped = 0;
        if (is_bound && is_ipv4_mapped_v6(&((struct sockaddr_in6*)&local_sa)->sin6_addr, NULL)) {
            use_v4_mapped = 1;
        } else if (shm->bridge_port_v6 == 0) {
            DWORD v6only = 1;
            int v6len = sizeof(v6only);
            if (getsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (char*)&v6only, &v6len) == 0 && v6only == 0) {
                use_v4_mapped = 1;
            } else {
                return 0; /* IPv6 bridge unavailable and socket is IPv6-only; do NOT bind! */
            }
        }

        if (!is_bound || ((struct sockaddr_in6*)&local_sa)->sin6_port == 0) {
            struct sockaddr_in6 bsa6;
            memset(&bsa6, 0, sizeof(bsa6));
            bsa6.sin6_family = AF_INET6;
            if (!use_v4_mapped) {
                bsa6.sin6_addr.s6_addr[15] = 1; /* ::1 */
            }
            /* else [::]:0 works for ::ffff:127.0.0.1 on dual-stack sockets */
            bsa6.sin6_port = 0;
            if (bind(s, (struct sockaddr*)&bsa6, sizeof(bsa6)) != 0) {
                return 0;
            }
            local_len = sizeof(local_sa);
            if (getsockname(s, (struct sockaddr*)&local_sa, &local_len) != 0) return 0;
        }
        src_port = ntohs(((struct sockaddr_in6*)&local_sa)->sin6_port);

        struct sockaddr_in6* r6 = (struct sockaddr_in6*)redirect_sa;
        memset(r6, 0, sizeof(*r6));
        r6->sin6_family = AF_INET6;
        if (use_v4_mapped) {
            use_v6_bridge = 0;
            r6->sin6_addr.s6_addr[10] = 0xFF;
            r6->sin6_addr.s6_addr[11] = 0xFF;
            r6->sin6_addr.s6_addr[12] = 127;
            r6->sin6_addr.s6_addr[15] = 1;
            r6->sin6_port = htons(shm->bridge_port_v4);
        } else {
            use_v6_bridge = 1;
            r6->sin6_addr.s6_addr[15] = 1; /* ::1 */
            r6->sin6_port = htons(shm->bridge_port_v6);
        }
        *redirect_len = sizeof(*r6);
    } else {
        return 0;
    }

    if (src_port == 0) return 0;

    register_route(shm, src_port, dst_port, use_v6_bridge, addr_type, raw_ip, target_host);
    track_sock_peer(s, name, namelen);
    return 1;
}

/* --- Hooked Winsock functions --- */

static int WSAAPI hook_connect(SOCKET s, const struct sockaddr* name, int namelen) {
    struct sockaddr_storage redir;
    int redir_len = 0;
    int act = prepare_redirect(s, name, namelen, NULL, &redir, &redir_len);
    if (act < 0) {
        WSASetLastError(act == -2 ? WSAEHOSTUNREACH : WSAEACCES);
        return SOCKET_ERROR;
    }
    if (act > 0) {
        return real_connect(s, (const struct sockaddr*)&redir, redir_len);
    }
    return real_connect(s, name, namelen);
}

static int WSAAPI hook_WSAConnect(
    SOCKET s, const struct sockaddr* name, int namelen,
    LPWSABUF lpCallerData, LPWSABUF lpCalleeData, LPQOS lpSQOS, LPQOS lpGQOS)
{
    struct sockaddr_storage redir;
    int redir_len = 0;
    int act = prepare_redirect(s, name, namelen, NULL, &redir, &redir_len);
    if (act < 0) {
        WSASetLastError(act == -2 ? WSAEHOSTUNREACH : WSAEACCES);
        return SOCKET_ERROR;
    }
    if (act > 0) {
        return real_WSAConnect(s, (const struct sockaddr*)&redir, redir_len,
                               lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
    }
    return real_WSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
}

static BOOL PASCAL hook_ConnectEx(
    SOCKET s, const struct sockaddr* name, int namelen,
    PVOID lpSendBuffer, DWORD dwSendDataLength, LPDWORD lpdwBytesSent, LPOVERLAPPED lpOverlapped)
{
    struct sockaddr_storage redir;
    int redir_len = 0;
    int act = prepare_redirect(s, name, namelen, NULL, &redir, &redir_len);
    if (act < 0) {
        WSASetLastError(act == -2 ? WSAEHOSTUNREACH : WSAEACCES);
        return FALSE;
    }
    if (act > 0) {
        return real_ConnectEx(s, (const struct sockaddr*)&redir, redir_len,
                              lpSendBuffer, dwSendDataLength, lpdwBytesSent, lpOverlapped);
    }
    return real_ConnectEx(s, name, namelen, lpSendBuffer, dwSendDataLength, lpdwBytesSent, lpOverlapped);
}

static int should_block_udp(const struct sockaddr* to, int tolen) {
    OffTunSharedMemory* shm = NULL;
    if (!to || !is_offtun_active(&shm) || !shm->block_quic) return 0;
    if (to->sa_family == AF_INET && tolen >= (int)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in* s4 = (const struct sockaddr_in*)to;
        if (ntohs(s4->sin_port) == 443 && !is_bypass_ipv4_host(ntohl(s4->sin_addr.s_addr), shm)) {
            return 1;
        }
    } else if (to->sa_family == AF_INET6 && tolen >= (int)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6* s6 = (const struct sockaddr_in6*)to;
        if (ntohs(s6->sin6_port) == 443 && !is_bypass_ipv6(&s6->sin6_addr, shm)) {
            return 1;
        }
    }
    return 0;
}

static int PASCAL hook_WSASendMsg(
    SOCKET s, LPWSAMSG lpMsg, DWORD dwFlags, LPDWORD lpNumberOfBytesSent,
    LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
    if (lpMsg && lpMsg->name && should_block_udp(lpMsg->name, lpMsg->namelen)) {
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    return real_WSASendMsg(s, lpMsg, dwFlags, lpNumberOfBytesSent, lpOverlapped, lpCompletionRoutine);
}

static void try_hook_connectex_ptr(void* pConnectEx) {
    if (!pConnectEx || pConnectEx == (void*)hook_ConnectEx) return;
    if (InterlockedCompareExchange(&g_connectex_hooked, 1, 0) != 0) return;
    EnterCriticalSection(&g_lock);
    if (!mh_create_and_enable(pConnectEx, (void*)hook_ConnectEx, (void**)&real_ConnectEx)) {
        InterlockedExchange(&g_connectex_hooked, 0);
    }
    LeaveCriticalSection(&g_lock);
}

static void try_hook_wsasendmsg_ptr(void* pSendMsg) {
    if (!pSendMsg || pSendMsg == (void*)hook_WSASendMsg) return;
    if (InterlockedCompareExchange(&g_wsasendmsg_hooked, 1, 0) != 0) return;
    EnterCriticalSection(&g_lock);
    if (!mh_create_and_enable(pSendMsg, (void*)hook_WSASendMsg, (void**)&real_WSASendMsg)) {
        InterlockedExchange(&g_wsasendmsg_hooked, 0);
    }
    LeaveCriticalSection(&g_lock);
}

static int WSAAPI hook_WSAIoctl(
    SOCKET s, DWORD dwIoControlCode, LPVOID lpvInBuffer, DWORD cbInBuffer,
    LPVOID lpvOutBuffer, DWORD cbOutBuffer, LPDWORD lpcbBytesReturned,
    LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
    int ret = real_WSAIoctl(s, dwIoControlCode, lpvInBuffer, cbInBuffer,
                            lpvOutBuffer, cbOutBuffer, lpcbBytesReturned,
                            lpOverlapped, lpCompletionRoutine);
    if (ret == 0 && dwIoControlCode == SIO_GET_EXTENSION_FUNCTION_POINTER &&
        lpvInBuffer && cbInBuffer >= sizeof(GUID) &&
        lpvOutBuffer && cbOutBuffer >= sizeof(void*))
    {
        if (memcmp(lpvInBuffer, &OFFTUN_WSAID_CONNECTEX, sizeof(GUID)) == 0) {
            void* got = *(void**)lpvOutBuffer;
            if (got && got != (void*)hook_ConnectEx) {
                try_hook_connectex_ptr(got);
                if (!g_connectex_hooked) {
                    real_ConnectEx = (PFN_ConnectEx)got;
                    *(PFN_ConnectEx*)lpvOutBuffer = hook_ConnectEx;
                }
            }
        } else if (memcmp(lpvInBuffer, &OFFTUN_WSAID_WSASENDMSG, sizeof(GUID)) == 0) {
            void* got = *(void**)lpvOutBuffer;
            if (got && got != (void*)hook_WSASendMsg) {
                try_hook_wsasendmsg_ptr(got);
                if (!g_wsasendmsg_hooked) {
                    real_WSASendMsg = (PFN_WSASendMsg)got;
                    *(PFN_WSASendMsg*)lpvOutBuffer = hook_WSASendMsg;
                }
            }
        }
    }
    return ret;
}

static int parse_port_str(const char* svc) {
    if (!svc || !svc[0]) return 0;
    int all_digits = 1;
    for (int i = 0; svc[i]; i++) {
        if (svc[i] < '0' || svc[i] > '9') { all_digits = 0; break; }
    }
    if (all_digits) {
        int p = atoi(svc);
        return (p >= 0 && p <= 65535) ? p : -1;
    }
    if (_stricmp(svc, "https") == 0 || _stricmp(svc, "wss") == 0) return 443;
    if (_stricmp(svc, "http") == 0 || _stricmp(svc, "ws") == 0) return 80;
    if (_stricmp(svc, "ssh") == 0) return 22;
    if (_stricmp(svc, "ftp") == 0) return 21;
    return -1;
}

static int is_ip_literal_a(const char* host) {
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, host, &a4) == 1) return 1;
    if (inet_pton(AF_INET6, host, &a6) == 1) return 1;
    return 0;
}

static BOOL connect_by_name_common(
    SOCKET s, const char* lower_host, int port,
    OffTunSharedMemory* shm,
    LPDWORD LocalAddressLength, LPSOCKADDR LocalAddress,
    LPDWORD RemoteAddressLength, LPSOCKADDR RemoteAddress,
    int* handled)
{
    *handled = 0;
    uint32_t fip = alloc_or_find_fakeip(shm, lower_host);

    struct sockaddr_in fake_dst;
    memset(&fake_dst, 0, sizeof(fake_dst));
    fake_dst.sin_family = AF_INET;
    fake_dst.sin_port = htons((uint16_t)port);
    fake_dst.sin_addr.s_addr = htonl(fip);

    struct sockaddr_storage redir;
    int redir_len = 0;
    int act = prepare_redirect(s, (struct sockaddr*)&fake_dst, sizeof(fake_dst), lower_host, &redir, &redir_len);
    if (act <= 0) return FALSE;

    *handled = 1;
    if (real_connect(s, (struct sockaddr*)&redir, redir_len) == 0) {
        if (RemoteAddress && RemoteAddressLength && *RemoteAddressLength >= (DWORD)sizeof(fake_dst)) {
            memcpy(RemoteAddress, &fake_dst, sizeof(fake_dst));
            *RemoteAddressLength = sizeof(fake_dst);
        }
        if (LocalAddress && LocalAddressLength) {
            int ll = (int)*LocalAddressLength;
            getsockname(s, LocalAddress, &ll);
            *LocalAddressLength = (DWORD)ll;
        }
        return TRUE;
    }
    return FALSE;
}

static BOOL WSAAPI hook_WSAConnectByNameA(
    SOCKET s, LPCSTR nodename, LPCSTR servicename,
    LPDWORD LocalAddressLength, LPSOCKADDR LocalAddress,
    LPDWORD RemoteAddressLength, LPSOCKADDR RemoteAddress,
    const struct timeval* timeout, LPWSAOVERLAPPED Reserved)
{
    OffTunSharedMemory* shm = NULL;
    if (is_offtun_active(&shm) && nodename && nodename[0] && !is_ip_literal_a(nodename)) {
        char lower[240];
        str_to_lower_trunc(nodename, lower, sizeof(lower));
        if (!is_bypass_domain(lower, shm)) {
            int port = parse_port_str(servicename);
            if (port > 0) {
                int handled = 0;
                BOOL ok = connect_by_name_common(s, lower, port, shm,
                    LocalAddressLength, LocalAddress, RemoteAddressLength, RemoteAddress, &handled);
                if (handled) return ok;
            }
        }
    }
    return real_WSAConnectByNameA(s, nodename, servicename, LocalAddressLength, LocalAddress,
                                  RemoteAddressLength, RemoteAddress, timeout, Reserved);
}

static BOOL WSAAPI hook_WSAConnectByNameW(
    SOCKET s, LPWSTR nodename, LPWSTR servicename,
    LPDWORD LocalAddressLength, LPSOCKADDR LocalAddress,
    LPDWORD RemoteAddressLength, LPSOCKADDR RemoteAddress,
    const struct timeval* timeout, LPWSAOVERLAPPED Reserved)
{
    OffTunSharedMemory* shm = NULL;
    if (is_offtun_active(&shm) && nodename && nodename[0]) {
        char node_a[240] = {0};
        char svc_a[64] = {0};
        WideCharToMultiByte(CP_UTF8, 0, nodename, -1, node_a, sizeof(node_a) - 1, NULL, NULL);
        if (servicename) {
            WideCharToMultiByte(CP_UTF8, 0, servicename, -1, svc_a, sizeof(svc_a) - 1, NULL, NULL);
        }
        if (node_a[0] && !is_ip_literal_a(node_a)) {
            char lower[240];
            str_to_lower_trunc(node_a, lower, sizeof(lower));
            if (!is_bypass_domain(lower, shm)) {
                int port = parse_port_str(svc_a);
                if (port > 0) {
                    int handled = 0;
                    BOOL ok = connect_by_name_common(s, lower, port, shm,
                        LocalAddressLength, LocalAddress, RemoteAddressLength, RemoteAddress, &handled);
                    if (handled) return ok;
                }
            }
        }
    }
    return real_WSAConnectByNameW(s, nodename, servicename, LocalAddressLength, LocalAddress,
                                  RemoteAddressLength, RemoteAddress, timeout, Reserved);
}

static void fill_fake_sockaddr(struct sockaddr* sa, uint32_t fake_ip_host, int port, int use_v6) {
    if (use_v6) {
        struct sockaddr_in6* s6 = (struct sockaddr_in6*)sa;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons((uint16_t)port);
        s6->sin6_addr.s6_addr[0] = 0xFD;
        s6->sin6_addr.s6_addr[1] = 0x00;
        s6->sin6_addr.s6_addr[2] = 0x0F;
        s6->sin6_addr.s6_addr[3] = 0xF7;
        uint32_t net_ip = htonl(fake_ip_host);
        memcpy(&s6->sin6_addr.s6_addr[12], &net_ip, 4);
    } else {
        struct sockaddr_in* s4 = (struct sockaddr_in*)sa;
        s4->sin_family = AF_INET;
        s4->sin_port = htons((uint16_t)port);
        s4->sin_addr.s_addr = htonl(fake_ip_host);
    }
}

static int build_fake_addrinfo_a(
    uint32_t fake_ip_host, int port, int family, int socktype, int proto,
    int want_canon, const char* canon_a, PADDRINFOA* ppResult)
{
    int use_v6 = (family == AF_INET6);
    size_t sa_size = use_v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    size_t canon_bytes = (want_canon && canon_a) ? (strlen(canon_a) + 1) : 0;
    size_t total = sizeof(ADDRINFOA) + sa_size + canon_bytes;
    uint8_t* mem = (uint8_t*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, total);
    if (!mem) return WSA_NOT_ENOUGH_MEMORY;

    PADDRINFOA ai = (PADDRINFOA)mem;
    struct sockaddr* sa = (struct sockaddr*)(mem + sizeof(ADDRINFOA));
    fill_fake_sockaddr(sa, fake_ip_host, port, use_v6);
    ai->ai_family = use_v6 ? AF_INET6 : AF_INET;
    ai->ai_socktype = socktype ? socktype : SOCK_STREAM;
    ai->ai_protocol = proto ? proto : IPPROTO_TCP;
    ai->ai_addrlen = sa_size;
    ai->ai_addr = sa;
    if (canon_bytes > 0) {
        char* cn = (char*)(mem + sizeof(ADDRINFOA) + sa_size);
        memcpy(cn, canon_a, canon_bytes);
        ai->ai_canonname = cn;
    }
    if (!track_ai_ptr(ai)) {
        HeapFree(GetProcessHeap(), 0, mem);
        return WSA_NOT_ENOUGH_MEMORY;
    }
    *ppResult = ai;
    return 0;
}

static int build_fake_addrinfo_w(
    uint32_t fake_ip_host, int port, int family, int socktype, int proto,
    int want_canon, LPCWSTR canon_w, PADDRINFOW* ppResult)
{
    int use_v6 = (family == AF_INET6);
    size_t sa_size = use_v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    size_t canon_bytes = (want_canon && canon_w) ? ((wcslen(canon_w) + 1) * sizeof(wchar_t)) : 0;
    size_t total = sizeof(ADDRINFOW) + sa_size + canon_bytes;
    uint8_t* mem = (uint8_t*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, total);
    if (!mem) return WSA_NOT_ENOUGH_MEMORY;

    PADDRINFOW ai = (PADDRINFOW)mem;
    struct sockaddr* sa = (struct sockaddr*)(mem + sizeof(ADDRINFOW));
    fill_fake_sockaddr(sa, fake_ip_host, port, use_v6);
    ai->ai_family = use_v6 ? AF_INET6 : AF_INET;
    ai->ai_socktype = socktype ? socktype : SOCK_STREAM;
    ai->ai_protocol = proto ? proto : IPPROTO_TCP;
    ai->ai_addrlen = sa_size;
    ai->ai_addr = sa;
    if (canon_bytes > 0) {
        wchar_t* cn = (wchar_t*)(mem + sizeof(ADDRINFOW) + sa_size);
        memcpy(cn, canon_w, canon_bytes);
        ai->ai_canonname = cn;
    }
    if (!track_ai_ptr(ai)) {
        HeapFree(GetProcessHeap(), 0, mem);
        return WSA_NOT_ENOUGH_MEMORY;
    }
    *ppResult = ai;
    return 0;
}

static int WSAAPI hook_getaddrinfo(PCSTR pNodeName, PCSTR pServiceName, const ADDRINFOA* pHints, PADDRINFOA* ppResult) {
    OffTunSharedMemory* shm = NULL;
    if (ppResult && is_offtun_active(&shm) && shm->hook_dns && pNodeName && pNodeName[0]) {
        int flags = pHints ? pHints->ai_flags : 0;
        int socktype = pHints ? pHints->ai_socktype : 0;
        int family = pHints ? pHints->ai_family : AF_UNSPEC;
        int proto = pHints ? pHints->ai_protocol : 0;
        if (!(flags & AI_PASSIVE) && !(flags & AI_NUMERICHOST) && socktype != SOCK_DGRAM &&
            (family == AF_UNSPEC || family == AF_INET || family == AF_INET6) &&
            !is_ip_literal_a(pNodeName))
        {
            char lower[240];
            str_to_lower_trunc(pNodeName, lower, sizeof(lower));
            if (!is_bypass_domain(lower, shm)) {
                int port = parse_port_str(pServiceName);
                if (port >= 0) {
                    uint32_t fip = alloc_or_find_fakeip(shm, lower);
                    return build_fake_addrinfo_a(fip, port, family, socktype, proto,
                        (flags & AI_CANONNAME) != 0, lower, ppResult);
                }
            }
        }
    }
    return real_getaddrinfo(pNodeName, pServiceName, pHints, ppResult);
}

static int WSAAPI hook_GetAddrInfoW(PCWSTR pNodeName, PCWSTR pServiceName, const ADDRINFOW* pHints, PADDRINFOW* ppResult) {
    OffTunSharedMemory* shm = NULL;
    if (ppResult && is_offtun_active(&shm) && shm->hook_dns && pNodeName && pNodeName[0]) {
        int flags = pHints ? pHints->ai_flags : 0;
        int socktype = pHints ? pHints->ai_socktype : 0;
        int family = pHints ? pHints->ai_family : AF_UNSPEC;
        int proto = pHints ? pHints->ai_protocol : 0;
        if (!(flags & AI_PASSIVE) && !(flags & AI_NUMERICHOST) && socktype != SOCK_DGRAM &&
            (family == AF_UNSPEC || family == AF_INET || family == AF_INET6))
        {
            char node_a[240] = {0};
            char svc_a[64] = {0};
            WideCharToMultiByte(CP_UTF8, 0, pNodeName, -1, node_a, sizeof(node_a) - 1, NULL, NULL);
            if (pServiceName) WideCharToMultiByte(CP_UTF8, 0, pServiceName, -1, svc_a, sizeof(svc_a) - 1, NULL, NULL);
            if (node_a[0] && !is_ip_literal_a(node_a)) {
                char lower[240];
                str_to_lower_trunc(node_a, lower, sizeof(lower));
                if (!is_bypass_domain(lower, shm)) {
                    int port = parse_port_str(svc_a);
                    if (port >= 0) {
                        uint32_t fip = alloc_or_find_fakeip(shm, lower);
                        return build_fake_addrinfo_w(fip, port, family, socktype, proto,
                            (flags & AI_CANONNAME) != 0, pNodeName, ppResult);
                    }
                }
            }
        }
    }
    return real_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
}

static int WSAAPI hook_GetAddrInfoExW(
    PCWSTR pName, PCWSTR pServiceName, DWORD dwNameSpace, LPGUID lpNspId,
    const ADDRINFOEXW* hints, PADDRINFOEXW* ppResult, struct timeval* timeout,
    LPOVERLAPPED overlapped, LPLOOKUPSERVICE_COMPLETION_ROUTINE completionRoutine, LPHANDLE lpHandle)
{
    OffTunSharedMemory* shm = NULL;
    /* Handles both sync and async (completing synchronously with NO_ERROR per MSDN) */
    if (ppResult && is_offtun_active(&shm) && shm->hook_dns && pName && pName[0]) {
        int flags = hints ? hints->ai_flags : 0;
        int socktype = hints ? hints->ai_socktype : 0;
        int family = hints ? hints->ai_family : AF_UNSPEC;
        int proto = hints ? hints->ai_protocol : 0;
        if (!(flags & AI_PASSIVE) && !(flags & AI_NUMERICHOST) && socktype != SOCK_DGRAM &&
            (family == AF_UNSPEC || family == AF_INET || family == AF_INET6))
        {
            char node_a[240] = {0};
            char svc_a[64] = {0};
            WideCharToMultiByte(CP_UTF8, 0, pName, -1, node_a, sizeof(node_a) - 1, NULL, NULL);
            if (pServiceName) WideCharToMultiByte(CP_UTF8, 0, pServiceName, -1, svc_a, sizeof(svc_a) - 1, NULL, NULL);
            if (node_a[0] && !is_ip_literal_a(node_a)) {
                char lower[240];
                str_to_lower_trunc(node_a, lower, sizeof(lower));
                if (!is_bypass_domain(lower, shm)) {
                    int port = parse_port_str(svc_a);
                    if (port >= 0) {
                        uint32_t fip = alloc_or_find_fakeip(shm, lower);
                        int use_v6 = (family == AF_INET6);
                        size_t sa_size = use_v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
                        int want_canon = (flags & AI_CANONNAME) != 0;
                        size_t canon_bytes = want_canon ? ((wcslen(pName) + 1) * sizeof(wchar_t)) : 0;
                        size_t total = sizeof(ADDRINFOEXW) + sa_size + canon_bytes;
                        uint8_t* mem = (uint8_t*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, total);
                        if (!mem) return WSA_NOT_ENOUGH_MEMORY;

                        PADDRINFOEXW ai = (PADDRINFOEXW)mem;
                        struct sockaddr* sa = (struct sockaddr*)(mem + sizeof(ADDRINFOEXW));
                        fill_fake_sockaddr(sa, fip, port, use_v6);
                        ai->ai_family = use_v6 ? AF_INET6 : AF_INET;
                        ai->ai_socktype = socktype ? socktype : SOCK_STREAM;
                        ai->ai_protocol = proto ? proto : IPPROTO_TCP;
                        ai->ai_addrlen = sa_size;
                        ai->ai_addr = sa;
                        if (canon_bytes > 0) {
                            wchar_t* cn = (wchar_t*)(mem + sizeof(ADDRINFOEXW) + sa_size);
                            memcpy(cn, pName, canon_bytes);
                            ai->ai_canonname = cn;
                        }
                        if (!track_ai_ptr(ai)) {
                            HeapFree(GetProcessHeap(), 0, mem);
                            return WSA_NOT_ENOUGH_MEMORY;
                        }
                        if (lpHandle) *lpHandle = NULL;
                        *ppResult = ai;
                        return NO_ERROR;
                    }
                }
            }
        }
    }
    return real_GetAddrInfoExW(pName, pServiceName, dwNameSpace, lpNspId, hints, ppResult,
                               timeout, overlapped, completionRoutine, lpHandle);
}

static void WSAAPI hook_freeaddrinfo(PADDRINFOA pAddrInfo) {
    if (untrack_ai_ptr(pAddrInfo)) {
        HeapFree(GetProcessHeap(), 0, pAddrInfo);
        return;
    }
    real_freeaddrinfo(pAddrInfo);
}

static void WSAAPI hook_FreeAddrInfoW(PADDRINFOW pAddrInfo) {
    if (untrack_ai_ptr(pAddrInfo)) {
        HeapFree(GetProcessHeap(), 0, pAddrInfo);
        return;
    }
    real_FreeAddrInfoW(pAddrInfo);
}

static void WSAAPI hook_FreeAddrInfoExW(PADDRINFOEXW pAddrInfo) {
    if (untrack_ai_ptr(pAddrInfo)) {
        HeapFree(GetProcessHeap(), 0, pAddrInfo);
        return;
    }
    real_FreeAddrInfoExW(pAddrInfo);
}

static int WSAAPI hook_getpeername(SOCKET s, struct sockaddr* name, int* namelen) {
    if (name && namelen) {
        int res = get_tracked_peer(s, name, namelen);
        if (res == 1) return 0;
        if (res < 0) {
            WSASetLastError(WSAEFAULT);
            return SOCKET_ERROR;
        }
    }
    return real_getpeername(s, name, namelen);
}

static int WSAAPI hook_closesocket(SOCKET s) {
    untrack_sock_peer(s);
    return real_closesocket(s);
}

static int WSAAPI hook_sendto(SOCKET s, const char* buf, int len, int flags, const struct sockaddr* to, int tolen) {
    if (should_block_udp(to, tolen)) {
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    return real_sendto(s, buf, len, flags, to, tolen);
}

static int WSAAPI hook_WSASendTo(
    SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesSent,
    DWORD dwFlags, const struct sockaddr* lpTo, int iTolen,
    LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
    if (should_block_udp(lpTo, iTolen)) {
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    return real_WSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags,
                          lpTo, iTolen, lpOverlapped, lpCompletionRoutine);
}

/* --- Child process propagation --- */

static int contains_ci_w(const wchar_t* hay, const wchar_t* needle) {
    if (!hay || !needle || !needle[0]) return 0;
    size_t nlen = wcslen(needle);
    for (const wchar_t* p = hay; *p; p++) {
        if (_wcsnicmp(p, needle, nlen) == 0) return 1;
    }
    return 0;
}

static int should_skip_child_w(LPCWSTR app, LPCWSTR cmd) {
    const wchar_t* s = (app && app[0]) ? app : cmd;
    if (!s) return 0;
    if (contains_ci_w(s, L"offtun.exe") ||
        contains_ci_w(s, L"offtun-tray.exe") ||
        contains_ci_w(s, L"offtun_inject32.exe") ||
        contains_ci_w(s, L"conhost.exe") ||
        contains_ci_w(s, L"WerFault.exe") ||
        contains_ci_w(s, L"csrss.exe")) {
        return 1;
    }
    return 0;
}

static int should_skip_child_a(LPCSTR app, LPCSTR cmd) {
    const char* s = (app && app[0]) ? app : cmd;
    if (!s) return 0;
    wchar_t buf[320] = {0};
    MultiByteToWideChar(CP_ACP, 0, s, -1, buf, 319);
    return should_skip_child_w(buf, NULL);
}

static void inject_child_process(HANDLE hProcess, DWORD childPid) {
    OffTunSharedMemory* shm = get_shm();
    if (!shm || !shm->hook_children || shm->hook_dll_dir[0] == 0) return;

    BOOL is_wow64 = FALSE;
    typedef BOOL (WINAPI *PFN_IsWow64Process)(HANDLE, PBOOL);
    PFN_IsWow64Process pIsWow64 = (PFN_IsWow64Process)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process");
    if (pIsWow64) pIsWow64(hProcess, &is_wow64);

    SYSTEM_INFO si;
    GetNativeSystemInfo(&si);
    int target_is_32 = (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL) || is_wow64;

#ifdef _WIN64
    if (target_is_32) {
        /* 64-bit parent spawning 32-bit child: use offtun_inject32.exe via real_CreateProcessW */
        if (!real_CreateProcessW || childPid == 0) return;
        wchar_t helper[320];
        wchar_t dll32[320];
        _snwprintf(helper, 319, L"%ls\\offtun_inject32.exe", (const wchar_t*)shm->hook_dll_dir);
        helper[319] = L'\0';
        _snwprintf(dll32, 319, L"%ls\\offtun_hook32.dll", (const wchar_t*)shm->hook_dll_dir);
        dll32[319] = L'\0';
        if (GetFileAttributesW(helper) == INVALID_FILE_ATTRIBUTES ||
            GetFileAttributesW(dll32) == INVALID_FILE_ATTRIBUTES) return;

        wchar_t cmdline[700];
        _snwprintf(cmdline, 699, L"\"%ls\" %lu \"%ls\"", helper, (unsigned long)childPid, dll32);
        cmdline[699] = L'\0';
        STARTUPINFOW si_h;
        PROCESS_INFORMATION pi_h;
        memset(&si_h, 0, sizeof(si_h));
        si_h.cb = sizeof(si_h);
        if (real_CreateProcessW(helper, cmdline, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si_h, &pi_h)) {
            WaitForSingleObject(pi_h.hProcess, 3000);
            CloseHandle(pi_h.hThread);
            CloseHandle(pi_h.hProcess);
        }
        return;
    }
    const wchar_t* dll_name = L"offtun_hook64.dll";
#else
    (void)childPid;
    if (!target_is_32) return;
    const wchar_t* dll_name = L"offtun_hook32.dll";
#endif

    wchar_t full_path[320];
    _snwprintf(full_path, 319, L"%ls\\%ls", (const wchar_t*)shm->hook_dll_dir, dll_name);
    full_path[319] = L'\0';

    if (GetFileAttributesW(full_path) == INVALID_FILE_ATTRIBUTES) return;

    size_t bytes = (wcslen(full_path) + 1) * sizeof(wchar_t);
    void* remote = VirtualAllocEx(hProcess, NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) return;

    int can_free = 1;
    if (WriteProcessMemory(hProcess, remote, full_path, bytes, NULL)) {
        LPTHREAD_START_ROUTINE pLoadLib = (LPTHREAD_START_ROUTINE)GetProcAddress(
            GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
        if (pLoadLib) {
            HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, pLoadLib, remote, 0, NULL);
            if (hThread) {
                if (WaitForSingleObject(hThread, 2500) != WAIT_OBJECT_0) {
                    /* Avoid freeing memory still referenced by running LoadLibraryW thread */
                    can_free = 0;
                }
                CloseHandle(hThread);
            }
        }
    }
    if (can_free) {
        VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
    }
}

static BOOL WINAPI hook_CreateProcessW(
    LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo, LPPROCESS_INFORMATION lpProcessInformation)
{
    OffTunSharedMemory* shm = NULL;
    int do_inject = is_offtun_active(&shm) && shm->hook_children &&
                    lpProcessInformation != NULL &&
                    !should_skip_child_w(lpApplicationName, lpCommandLine);

    if (!do_inject) {
        return real_CreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes,
                                   lpThreadAttributes, bInheritHandles, dwCreationFlags,
                                   lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
    }

    int orig_suspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    DWORD flags = dwCreationFlags | CREATE_SUSPENDED;
    BOOL ok = real_CreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes,
                                  lpThreadAttributes, bInheritHandles, flags,
                                  lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
    if (ok) {
        inject_child_process(lpProcessInformation->hProcess, lpProcessInformation->dwProcessId);
        if (!orig_suspended) {
            ResumeThread(lpProcessInformation->hThread);
        }
    }
    return ok;
}

static BOOL WINAPI hook_CreateProcessA(
    LPCSTR lpApplicationName, LPSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCSTR lpCurrentDirectory, LPSTARTUPINFOA lpStartupInfo, LPPROCESS_INFORMATION lpProcessInformation)
{
    OffTunSharedMemory* shm = NULL;
    int do_inject = is_offtun_active(&shm) && shm->hook_children &&
                    lpProcessInformation != NULL &&
                    !should_skip_child_a(lpApplicationName, lpCommandLine);
    if (!do_inject) {
        return real_CreateProcessA(lpApplicationName, lpCommandLine, lpProcessAttributes,
                                   lpThreadAttributes, bInheritHandles, dwCreationFlags,
                                   lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
    }

    int orig_suspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    DWORD flags = dwCreationFlags | CREATE_SUSPENDED;
    BOOL ok = real_CreateProcessA(lpApplicationName, lpCommandLine, lpProcessAttributes,
                                  lpThreadAttributes, bInheritHandles, flags,
                                  lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
    if (ok) {
        inject_child_process(lpProcessInformation->hProcess, lpProcessInformation->dwProcessId);
        if (!orig_suspended) {
            ResumeThread(lpProcessInformation->hThread);
        }
    }
    return ok;
}

static HMODULE WINAPI hook_LoadLibraryW(LPCWSTR lpLibFileName) {
    HMODULE h = real_LoadLibraryW(lpLibFileName);
    if (h && !g_ws_hooked && GetModuleHandleW(L"ws2_32.dll")) {
        install_winsock_hooks();
    }
    return h;
}

static HMODULE WINAPI hook_LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    HMODULE h = real_LoadLibraryExW(lpLibFileName, hFile, dwFlags);
    if (h && !g_ws_hooked && GetModuleHandleW(L"ws2_32.dll")) {
        install_winsock_hooks();
    }
    return h;
}

static HMODULE WINAPI hook_LoadLibraryA(LPCSTR lpLibFileName) {
    HMODULE h = real_LoadLibraryA(lpLibFileName);
    if (h && !g_ws_hooked && GetModuleHandleW(L"ws2_32.dll")) {
        install_winsock_hooks();
    }
    return h;
}

static HMODULE WINAPI hook_LoadLibraryExA(LPCSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    HMODULE h = real_LoadLibraryExA(lpLibFileName, hFile, dwFlags);
    if (h && !g_ws_hooked && GetModuleHandleW(L"ws2_32.dll")) {
        install_winsock_hooks();
    }
    return h;
}

/* --- Hook installation --- */

#define HOOK_PROC(mod, name) do { \
    void* p = (void*)GetProcAddress((mod), #name); \
    if (p) mh_create_and_enable(p, (void*)hook_##name, (void**)&real_##name); \
} while (0)

static void install_winsock_hooks(void) {
    if (InterlockedCompareExchange(&g_ws_hooked, 1, 0) != 0) return;

    HMODULE hWs2 = GetModuleHandleW(L"ws2_32.dll");
    if (!hWs2) {
        InterlockedExchange(&g_ws_hooked, 0);
        return;
    }

    EnterCriticalSection(&g_lock);
    HOOK_PROC(hWs2, connect);
    HOOK_PROC(hWs2, WSAConnect);
    HOOK_PROC(hWs2, WSAIoctl);
    HOOK_PROC(hWs2, WSAConnectByNameW);
    HOOK_PROC(hWs2, WSAConnectByNameA);
    HOOK_PROC(hWs2, getaddrinfo);
    HOOK_PROC(hWs2, GetAddrInfoW);
    HOOK_PROC(hWs2, GetAddrInfoExW);
    HOOK_PROC(hWs2, freeaddrinfo);
    HOOK_PROC(hWs2, FreeAddrInfoW);
    HOOK_PROC(hWs2, FreeAddrInfoExW);
    HOOK_PROC(hWs2, getpeername);
    HOOK_PROC(hWs2, closesocket);
    HOOK_PROC(hWs2, sendto);
    HOOK_PROC(hWs2, WSASendTo);
    LeaveCriticalSection(&g_lock);
}

static DWORD WINAPI winsock_ext_probe_thread(LPVOID param) {
    (void)param;
    if (g_connectex_hooked && g_wsasendmsg_hooked) return 0;
    HMODULE hWs2 = GetModuleHandleW(L"ws2_32.dll");
    if (!hWs2) return 0;

    PFN_WSAIoctl fn = real_WSAIoctl ? real_WSAIoctl : WSAIoctl;

    /* Probe ConnectEx on TCP socket */
    if (!g_connectex_hooked) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s != INVALID_SOCKET) {
            GUID guid = OFFTUN_WSAID_CONNECTEX;
            void* pConnectEx = NULL;
            DWORD bytes = 0;
            if (fn(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid, sizeof(guid),
                   &pConnectEx, sizeof(pConnectEx), &bytes, NULL, NULL) == 0 && pConnectEx)
            {
                try_hook_connectex_ptr(pConnectEx);
            }
            closesocket(s);
        }
    }

    /* Probe WSASendMsg on UDP socket for QUIC blocking */
    if (!g_wsasendmsg_hooked) {
        SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (u != INVALID_SOCKET) {
            GUID guid = OFFTUN_WSAID_WSASENDMSG;
            void* pSendMsg = NULL;
            DWORD bytes = 0;
            if (fn(u, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid, sizeof(guid),
                   &pSendMsg, sizeof(pSendMsg), &bytes, NULL, NULL) == 0 && pSendMsg)
            {
                try_hook_wsasendmsg_ptr(pSendMsg);
            }
            closesocket(u);
        }
    }
    return 0;
}

static void init_hooks(void) {
    if (InterlockedCompareExchange(&g_initialized, 1, 0) != 0) return;
    InitializeCriticalSection(&g_lock);

    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    if (hK32) {
        HOOK_PROC(hK32, CreateProcessW);
        HOOK_PROC(hK32, CreateProcessA);
        HOOK_PROC(hK32, LoadLibraryW);
        HOOK_PROC(hK32, LoadLibraryExW);
        HOOK_PROC(hK32, LoadLibraryA);
        HOOK_PROC(hK32, LoadLibraryExA);
    }

    if (GetModuleHandleW(L"ws2_32.dll")) {
        install_winsock_hooks();
        HANDLE hTh = CreateThread(NULL, 0, winsock_ext_probe_thread, NULL, 0, NULL);
        if (hTh) CloseHandle(hTh);
    }

    /* Warm up shared memory mapping */
    get_shm();
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        init_hooks();
    } else if (ul_reason_for_call == DLL_PROCESS_DETACH) {
        /* Only unhook and free on dynamic FreeLibrary (lpReserved == NULL); on process exit OS cleans up safely */
        if (lpReserved == NULL) {
            mh_unhook_all();
            if (g_sock_peers) {
                HeapFree(GetProcessHeap(), 0, g_sock_peers);
                g_sock_peers = NULL;
            }
            if (g_ai_set) {
                HeapFree(GetProcessHeap(), 0, g_ai_set);
                g_ai_set = NULL;
            }
            if (g_shm) {
                UnmapViewOfFile(g_shm);
                g_shm = NULL;
            }
            if (g_shm_handle) {
                CloseHandle(g_shm_handle);
                g_shm_handle = NULL;
            }
            if (g_initialized) {
                DeleteCriticalSection(&g_lock);
            }
        }
    }
    return TRUE;
}
