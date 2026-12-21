// SPDX-License-Identifier: GPL-3.0
// A private socket pair connects HEV to Android's active VPN process.
// Query only once at session creation, before the local SOCKS handshake.
// Never invoke Java on lwIP/HEV's small coroutine stacks.
#include "hev-flow-metadata.h"
#include "hev-socks5-session-tcp.h"
#include <hev-task-io-poll.h>
#include <lwip/tcp.h>
#include <lwip/udp.h>
#include <errno.h>
#include <sys/socket.h>

static int channel = -1;
static HevTaskMutex owner_lock;

// Called with no worker running. The service owns the descriptor until join.
void rp_init_owner(int fd) {
    channel = fd;
    hev_task_mutex_init(&owner_lock);
}

static int encode_ip(uint8_t *out, const ip_addr_t *ip) {
    if (IP_IS_V4(ip)) {
        memcpy(out, &ip_2_ip4(ip)->addr, 4);
        return 4;
    }
    memcpy(out, ip_2_ip6(ip)->addr, 16);
    return 16;
}

int rp_app_port(HevSocks5Session *session, int normal) {
    if (channel < 0) return normal;
    const ip_addr_t *src, *dst;
    uint16_t sport, dport;
    int tcp = HEV_SOCKS5(session)->type == HEV_SOCKS5_TYPE_TCP;
    if (tcp) {
        struct tcp_pcb *p = HEV_SOCKS5_SESSION_TCP(session)->pcb;
        if (!p) return 0;
        src = &p->remote_ip; sport = p->remote_port;
        dst = &p->local_ip; dport = p->local_port;
    } else {
        struct udp_pcb *p = HEV_SOCKS5_SESSION_UDP(session)->pcb;
        if (!p) return 0;
        src = &p->remote_ip; sport = p->remote_port;
        dst = &p->local_ip; dport = p->local_port;
    }
    // System DNS always goes to the existing resolver.
    if (dport == 53) return normal;
    uint8_t frame[38] = { tcp ? 6 : 17, 0, sport >> 8, sport & 255, dport >> 8, dport & 255 };
    frame[1] = encode_ip(frame + 6, src);
    if (encode_ip(frame + 22, dst) != frame[1]) return 0;

    // Serialize only the ownership lookup. The cooperative wait lets the
    // rest of HEV keep moving application data during a Binder call.
    int result = 0;
    hev_task_mutex_lock(&owner_lock);
    if (!hev_socks5_get_timeout(HEV_SOCKS5(session))) goto out;
    if (send(channel, frame, sizeof(frame), MSG_NOSIGNAL | MSG_DONTWAIT) != sizeof(frame)) goto broken;
    uint8_t answer[2];
    size_t offset = 0;
    while (offset < sizeof(answer)) {
        ssize_t len = recv(channel, answer + offset, sizeof(answer) - offset, MSG_DONTWAIT);
        if (len > 0) {
            offset += len;
            continue;
        }
        if (len < 0 && errno == EINTR) continue;
        if (len == 0 || errno != EAGAIN) goto broken;
        HevTaskIOPollFD fds[] = {{channel, POLLIN, 0}};
        int ready = hev_task_io_poll(fds, 1, 750);
        hev_task_del_fd(hev_task_self(), channel);
        if (ready <= 0 || !(fds[0].revents & POLLIN)) goto broken;
    }
    if (hev_socks5_get_timeout(HEV_SOCKS5(session))) result = (answer[0] << 8) | answer[1];
    goto out;
broken:
    // Never consume a late response as the owner of the next flow.
    shutdown(channel, SHUT_RDWR);
out:
    hev_task_mutex_unlock(&owner_lock);
    return result;
}
