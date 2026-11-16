#include "udp.h"
#include "trace.h"

#include <arpa/inet.h>
#include <poll.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

int udp_multicast_socket(const struct netinfo *net)
{
    struct sockaddr_in local = { .sin_family = AF_INET, .sin_addr = net->addr };
    unsigned char ttl = 2;
    int sock = socket(AF_INET, SOCK_DGRAM, 0);

    if (sock < 0) {
        perror("udp socket");
        return -1;
    }
    /* Bind to the interface address (port 0: the kernel picks one) so replies come back to us. */
    if (bind(sock, (struct sockaddr *)&local, sizeof(local)) < 0 ||
        setsockopt(sock, IPPROTO_IP, IP_MULTICAST_IF, &net->addr, sizeof(net->addr)) < 0 ||
        setsockopt(sock, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl)) < 0) {
        perror("udp setup");
        close(sock);
        return -1;
    }
    return sock;
}

void udp_send_probe(int sock, const char *group, unsigned short port, const void *buf, size_t len,
                    int copies, const char *what)
{
    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(port) };
    struct sockaddr_in self;
    socklen_t selflen = sizeof(self);

    inet_pton(AF_INET, group, &dst.sin_addr);
    getsockname(sock, (struct sockaddr *)&self, &selflen);
    for (int i = 0; i < copies; i++) {
        ssize_t n = sendto(sock, buf, len, 0, (struct sockaddr *)&dst, sizeof(dst));
        trace("UDP>", "%s: %zd-byte datagram from port %u to multicast %s:%u (copy %d/%d)", what, n,
              ntohs(self.sin_port), group, port, i + 1, copies);
    }
    trace("UDP", "no connection and no acknowledgement: every listener in the group gets the datagram,"
                 " and a lost one is never resent, so it is sent %d times", copies);
}

ssize_t udp_receive(int sock, long deadline, char *buf, size_t len, struct sockaddr_in *from, const char *what)
{
    for (;;) {
        struct pollfd pfd = { .fd = sock, .events = POLLIN };
        socklen_t fromlen = sizeof(*from);
        long left = deadline - now_ms();
        ssize_t n;

        if (left <= 0 || poll(&pfd, 1, (int)left) <= 0)
            return 0;
        n = recvfrom(sock, buf, len - 1, 0, (struct sockaddr *)from, &fromlen);
        if (n <= 0)
            continue;
        buf[n] = '\0';
        trace("UDP<", "%s: %zd-byte unicast reply from %s:%u", what, n, inet_ntoa(from->sin_addr),
              ntohs(from->sin_port));
        return n;
    }
}
