#include "portscan.h"
#include "trace.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const struct {
    unsigned short port;
    const char *service;
} PORTS[] = {
    { 21, "ftp" },        { 22, "ssh" },          { 23, "telnet" },     { 25, "smtp" },
    { 53, "dns" },        { 80, "http" },         { 110, "pop3" },      { 139, "netbios" },
    { 143, "imap" },      { 443, "https" },       { 445, "smb" },       { 515, "lpd" },
    { 548, "afp" },       { 554, "rtsp" },        { 631, "ipp" },       { 993, "imaps" },
    { 1883, "mqtt" },     { 3306, "mysql" },      { 3389, "rdp" },      { 5000, "nas" },
    { 5432, "postgres" }, { 5900, "vnc" },        { 7000, "airplay" },  { 8008, "chromecast" },
    { 8080, "http-alt" }, { 8443, "https-alt" },  { 9100, "jetdirect" }, { 49152, "upnp" },
};
#define PORT_COUNT ((int)(sizeof(PORTS) / sizeof(PORTS[0])))

const char *portscan_service(unsigned short port)
{
    for (int i = 0; i < PORT_COUNT; i++)
        if (PORTS[i].port == port)
            return PORTS[i].service;
    return NULL;
}

static void record(struct device *dev, int i, enum port_state state)
{
    static const char *why[] = {
        [PORT_OPEN] = "SYN -> SYN-ACK, handshake completed: open",
        [PORT_CLOSED] = "SYN -> RST: closed (nothing listens)",
        [PORT_FILTERED] = "SYN -> no reply: filtered (dropped by a firewall)",
    };

    if (state == PORT_OPEN && dev->open_count < MAX_PORTS)
        dev->open_ports[dev->open_count++] = PORTS[i].port;
    else if (state == PORT_CLOSED)
        dev->closed_count++;
    else if (state == PORT_FILTERED)
        dev->filtered_count++;
    if (state != PORT_CLOSED || g_explain > 1)
        trace("TCP", "%s:%-5u %-10s %s", inet_ntoa(dev->addr), PORTS[i].port, PORTS[i].service, why[state]);
}

int portscan_device(struct device *dev, int timeout_ms)
{
    struct pollfd pfd[PORT_COUNT];
    int pending = 0;
    long deadline;

    trace("TCP>", "%s: sending a SYN to %d ports at once (non-blocking connect)", inet_ntoa(dev->addr), PORT_COUNT);
    for (int i = 0; i < PORT_COUNT; i++) {
        struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(PORTS[i].port), .sin_addr = dev->addr };

        pfd[i].fd = socket(AF_INET, SOCK_STREAM, 0);
        pfd[i].events = POLLOUT;
        pfd[i].revents = 0;
        if (pfd[i].fd < 0)
            continue;
        fcntl(pfd[i].fd, F_SETFL, O_NONBLOCK);
        if (connect(pfd[i].fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
            record(dev, i, PORT_OPEN);
        } else if (errno == EINPROGRESS) {
            pending++;
            continue;
        } else {
            record(dev, i, errno == ECONNREFUSED ? PORT_CLOSED : PORT_FILTERED);
        }
        close(pfd[i].fd);
        pfd[i].fd = -1;
    }

    deadline = now_ms() + timeout_ms;
    while (pending > 0) {
        long left = deadline - now_ms();

        if (left <= 0 || poll(pfd, PORT_COUNT, (int)left) <= 0)
            break;
        for (int i = 0; i < PORT_COUNT; i++) {
            int err = 0;
            socklen_t len = sizeof(err);

            if (pfd[i].fd < 0 || !pfd[i].revents)
                continue;
            getsockopt(pfd[i].fd, SOL_SOCKET, SO_ERROR, &err, &len);
            record(dev, i, err == 0 ? PORT_OPEN : err == ECONNREFUSED ? PORT_CLOSED : PORT_FILTERED);
            close(pfd[i].fd);
            pfd[i].fd = -1;
            pending--;
        }
    }
    /* Whatever is still pending never got an answer. */
    for (int i = 0; i < PORT_COUNT; i++) {
        if (pfd[i].fd >= 0) {
            record(dev, i, PORT_FILTERED);
            close(pfd[i].fd);
        }
    }
    trace("TCP", "%s: %d open, %d closed, %d filtered", inet_ntoa(dev->addr), dev->open_count, dev->closed_count,
          dev->filtered_count);
    return dev->open_count;
}
