#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const GUID TEST_WSAID_CONNECTEX = {
    0x25a207b9, 0xddf3, 0x4660, {0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e}
};

static const GUID TEST_WSAID_WSASENDMSG = {
    0xa441e712, 0x754f, 0x43ca, {0x84, 0xa7, 0x0d, 0xee, 0x44, 0xcf, 0x60, 0x6d}
};

static int test_connect_domain(const char* host, const char* port, int use_connectex) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_CANONNAME;

    int gai = getaddrinfo(host, port, &hints, &res);
    if (gai != 0 || !res) {
        printf("[FAIL] getaddrinfo(%s) failed: %d\n", host, gai);
        return 1;
    }

    if (!res->ai_canonname || _stricmp(res->ai_canonname, host) != 0) {
        printf("[FAIL] AI_CANONNAME mismatch: got %s\n", res->ai_canonname ? res->ai_canonname : "(null)");
        freeaddrinfo(res);
        return 1;
    }

    char ipstr[64] = {0};
    struct sockaddr_in* sin = (struct sockaddr_in*)res->ai_addr;
    inet_ntop(AF_INET, &sin->sin_addr, ipstr, sizeof(ipstr));
    printf("[INFO] %s resolved -> %s (canon=%s)\n", host, ipstr, res->ai_canonname);

    SOCKET s = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (s == INVALID_SOCKET) {
        printf("[FAIL] socket failed\n");
        freeaddrinfo(res);
        return 1;
    }

    if (use_connectex) {
        LPFN_CONNECTEX pConnectEx = NULL;
        DWORD bytes = 0;
        GUID guid = TEST_WSAID_CONNECTEX;
        if (WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid, sizeof(guid),
                     &pConnectEx, sizeof(pConnectEx), &bytes, NULL, NULL) != 0 || !pConnectEx) {
            printf("[FAIL] WSAIoctl ConnectEx failed\n");
            closesocket(s);
            freeaddrinfo(res);
            return 1;
        }
        struct sockaddr_in bsa;
        memset(&bsa, 0, sizeof(bsa));
        bsa.sin_family = AF_INET;
        bsa.sin_addr.s_addr = INADDR_ANY;
        bsa.sin_port = 0;
        if (bind(s, (struct sockaddr*)&bsa, sizeof(bsa)) != 0) {
            printf("[FAIL] bind before ConnectEx failed: %d\n", WSAGetLastError());
            closesocket(s);
            freeaddrinfo(res);
            return 1;
        }
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD sent = 0;
        BOOL ok = pConnectEx(s, res->ai_addr, (int)res->ai_addrlen, NULL, 0, &sent, &ov);
        if (!ok) {
            int err = WSAGetLastError();
            if (err != WSA_IO_PENDING) {
                printf("[FAIL] ConnectEx(%s) failed: %d\n", host, err);
                CloseHandle(ov.hEvent);
                closesocket(s);
                freeaddrinfo(res);
                return 1;
            }
            DWORD wait = WaitForSingleObject(ov.hEvent, 5000);
            DWORD tr = 0, fl = 0;
            if (wait != WAIT_OBJECT_0 || !WSAGetOverlappedResult(s, &ov, &tr, FALSE, &fl)) {
                printf("[FAIL] ConnectEx overlapped wait failed: %d\n", WSAGetLastError());
                CloseHandle(ov.hEvent);
                closesocket(s);
                freeaddrinfo(res);
                return 1;
            }
        }
        CloseHandle(ov.hEvent);
        setsockopt(s, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0);
    } else {
        if (connect(s, res->ai_addr, (int)res->ai_addrlen) != 0) {
            printf("[FAIL] connect(%s) failed: %d\n", host, WSAGetLastError());
            closesocket(s);
            freeaddrinfo(res);
            return 1;
        }
    }

    struct sockaddr_in peer;
    int plen = sizeof(peer);
    if (getpeername(s, (struct sockaddr*)&peer, &plen) == 0) {
        char peerStr[64] = {0};
        inet_ntop(AF_INET, &peer.sin_addr, peerStr, sizeof(peerStr));
        printf("[INFO] getpeername -> %s:%u\n", peerStr, ntohs(peer.sin_port));
    }

    const char* req = "GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n";
    send(s, req, (int)strlen(req), 0);

    char buf[512] = {0};
    int n = recv(s, buf, sizeof(buf) - 1, 0);
    closesocket(s);
    freeaddrinfo(res);

    if (n <= 0 || strstr(buf, "OFFTUN_PROXIED") == NULL) {
        printf("[FAIL] unexpected response (n=%d): %s\n", n, buf);
        return 1;
    }

    printf("[PASS] %s (%s) received OFFTUN_PROXIED\n", host, use_connectex ? "ConnectEx" : "connect");
    return 0;
}

static int test_connect_ip_literal(const char* ip, int port) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ip, &dst.sin_addr);

    if (connect(s, (struct sockaddr*)&dst, sizeof(dst)) != 0) {
        printf("[FAIL] direct IP connect(%s:%d) failed: %d\n", ip, port, WSAGetLastError());
        closesocket(s);
        return 1;
    }

    const char* req = "PING\r\n";
    send(s, req, (int)strlen(req), 0);
    char buf[512] = {0};
    int n = recv(s, buf, sizeof(buf) - 1, 0);
    closesocket(s);

    if (n <= 0 || strstr(buf, "OFFTUN_PROXIED") == NULL) {
        printf("[FAIL] direct IP unexpected response (n=%d): %s\n", n, buf);
        return 1;
    }
    printf("[PASS] direct IP literal %s:%d received OFFTUN_PROXIED\n", ip, port);
    return 0;
}

static int test_quic_block(void) {
    SOCKET u = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (u == INVALID_SOCKET) return 1;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(443);
    inet_pton(AF_INET, "203.0.113.99", &dst.sin_addr);

    const char* msg = "quic-init";
    int rc1 = sendto(u, msg, 9, 0, (struct sockaddr*)&dst, sizeof(dst));
    int err1 = WSAGetLastError();
    if (rc1 != SOCKET_ERROR || err1 != WSAEACCES) {
        printf("[FAIL] QUIC sendto was not blocked (rc=%d err=%d)\n", rc1, err1);
        closesocket(u);
        return 1;
    }

    LPFN_WSASENDMSG pSendMsg = NULL;
    DWORD bytes = 0;
    GUID guid = TEST_WSAID_WSASENDMSG;
    if (WSAIoctl(u, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid, sizeof(guid),
                 &pSendMsg, sizeof(pSendMsg), &bytes, NULL, NULL) == 0 && pSendMsg) {
        WSABUF wb;
        wb.buf = (CHAR*)msg;
        wb.len = 9;
        WSAMSG wmsg;
        memset(&wmsg, 0, sizeof(wmsg));
        wmsg.name = (LPSOCKADDR)&dst;
        wmsg.namelen = sizeof(dst);
        wmsg.lpBuffers = &wb;
        wmsg.dwBufferCount = 1;
        DWORD sent = 0;
        int rc2 = pSendMsg(u, &wmsg, 0, &sent, NULL, NULL);
        int err2 = WSAGetLastError();
        if (rc2 != SOCKET_ERROR || err2 != WSAEACCES) {
            printf("[FAIL] QUIC WSASendMsg was not blocked (rc=%d err=%d)\n", rc2, err2);
            closesocket(u);
            return 1;
        }
    }

    closesocket(u);
    printf("[PASS] QUIC UDP:443 blocked on sendto and WSASendMsg\n");
    return 0;
}

static int test_addrinfo_stress_650(void) {
    /* Hold 650 simultaneous Fake-IP addrinfo allocations (exceeds old 512 limit!) */
    struct addrinfo* list[650];
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    for (int i = 0; i < 650; i++) {
        char host[64];
        snprintf(host, sizeof(host), "stress-%d.offtun.test", i);
        list[i] = NULL;
        if (getaddrinfo(host, "443", &hints, &list[i]) != 0 || !list[i]) {
            printf("[FAIL] stress getaddrinfo failed at %d\n", i);
            return 1;
        }
    }
    for (int i = 0; i < 650; i++) {
        freeaddrinfo(list[i]);
    }
    printf("[PASS] 650 concurrent Fake-IP addrinfo alloc/free succeeded (no heap corruption)\n");
    return 0;
}

int main(int argc, char** argv) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    if (argc > 1 && strcmp(argv[1], "--child") == 0) {
        int rc = test_connect_domain("child-proc.offtun.test", "80", 0);
        WSACleanup();
        return rc;
    }

    int failures = 0;
    failures += test_connect_domain("blocking-dns.offtun.test", "80", 0);
    failures += test_connect_domain("connectex-go.offtun.test", "443", 1);
    failures += test_connect_ip_literal("203.0.113.42", 8080);
    failures += test_quic_block();
    failures += test_addrinfo_stress_650();

    /* Spawn child process to verify CreateProcessW propagation */
    wchar_t selfPath[MAX_PATH];
    GetModuleFileNameW(NULL, selfPath, MAX_PATH);
    wchar_t cmdLine[MAX_PATH + 32];
    _snwprintf(cmdLine, MAX_PATH + 31, L"\"%ls\" --child", selfPath);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    if (CreateProcessW(NULL, cmdLine, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 10000);
        DWORD exitCode = 1;
        GetExitCodeProcess(pi.hProcess, &exitCode);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if (exitCode == 0) {
            printf("[PASS] child process auto-hook propagation succeeded\n");
        } else {
            printf("[FAIL] child process exited with %lu\n", exitCode);
            failures++;
        }
    } else {
        printf("[FAIL] CreateProcessW failed: %lu\n", GetLastError());
        failures++;
    }

    WSACleanup();
    return failures == 0 ? 0 : 1;
}
