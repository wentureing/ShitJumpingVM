// 模块 hooks/net_hooks（T5 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "hooks_api.h"
#include "../state/native_state.h"
#include "../diag/diag_api.h"
#include "../path/path_api.h"
#include "../procspoof/procspoof_api.h"
#include "../log.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <dlfcn.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ctime>

int64_t v148_wall_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int hooked_connect(int sockfd, const struct sockaddr* addr,
                          socklen_t addrlen) {
    if (real_connect == nullptr) {
        errno = ENOSYS;
        return -1;
    }
    int rc = real_connect(sockfd, addr, addrlen);
    if (rc < 0 && addr != nullptr &&
        g_spoofed_package_name ==
            "com.greenpoint.android.mc10086.activity") {
        // Internet sockets only; AF_UNIX noise is skipped.
        if (addr->sa_family == AF_INET || addr->sa_family == AF_INET6) {
            int e = errno;
            // v148: EINPROGRESS is NOT a failure. It is the normal
            // "in progress" return of a non-blocking connect — Android
            // timed Socket.connect takes this path for every attempt,
            // then resolves the outcome via poll + SO_ERROR. v147
            // recorded it and drowned real errors in noise. Pending
            // connects are skipped without consuming a ring slot;
            // only hard errors (refused, timeout, unreachable,
            // reset, ...) are recorded.
            if (e == EINPROGRESS) {
                return rc;
            }
            int slot = g_v148_ring.reserve();
            if (slot >= 0) {
                V148Event& ev = g_v148_ring.slot(slot);
                ev.wall_ms = v148_wall_ms();
                ev.kind = 0;
                ev.err = e;
                ev.port = 0;
                ev.ip[0] = '\0';
                ev.host[0] = '\0';
                if (addr->sa_family == AF_INET &&
                    addrlen >= static_cast<socklen_t>(sizeof(struct sockaddr_in))) {
                    const struct sockaddr_in* in =
                        reinterpret_cast<const struct sockaddr_in*>(addr);
                    ev.port = ntohs(in->sin_port);
                    inet_ntop(AF_INET, &in->sin_addr, ev.ip, sizeof(ev.ip));
                } else if (addr->sa_family == AF_INET6 &&
                           addrlen >= static_cast<socklen_t>(sizeof(struct sockaddr_in6))) {
                    const struct sockaddr_in6* in6 =
                        reinterpret_cast<const struct sockaddr_in6*>(addr);
                    ev.port = ntohs(in6->sin6_port);
                    inet_ntop(AF_INET6, &in6->sin6_addr, ev.ip,
                              sizeof(ev.ip));
                }
                g_v148_ring.publish(slot);
            }
        }
    }
    return rc;
}

int hooked_getaddrinfo(const char* node, const char* service,
                              const struct addrinfo* hints,
                              struct addrinfo** res) {
    if (real_getaddrinfo == nullptr) {
        return EAI_SYSTEM;
    }
    int rc = real_getaddrinfo(node, service, hints, res);
    if (rc != 0 &&
        g_spoofed_package_name ==
            "com.greenpoint.android.mc10086.activity") {
        int slot = g_v148_ring.reserve();
        if (slot >= 0) {
            V148Event& ev = g_v148_ring.slot(slot);
            ev.wall_ms = v148_wall_ms();
            ev.kind = 1;
            ev.err = rc;
            ev.port = 0;
            ev.ip[0] = '\0';
            if (node != nullptr) {
                strncpy(ev.host, node, sizeof(ev.host) - 1);
                ev.host[sizeof(ev.host) - 1] = '\0';
            } else {
                strncpy(ev.host, "(null)", sizeof(ev.host) - 1);
                ev.host[sizeof(ev.host) - 1] = '\0';
            }
            g_v148_ring.publish(slot);
        }
    }
    return rc;
}
