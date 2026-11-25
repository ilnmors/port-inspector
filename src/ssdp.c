/*
 * SSDP (UPnP): an HTTP-formatted M-SEARCH sent over UDP to 239.255.255.250:1900.
 * Every UPnP device answers with a unicast datagram whose headers carry LOCATION
 * (its description URL, fetched later over TCP) and SERVER (OS and UPnP stack).
 */
#include "discovery.h"
#include "trace.h"
#include "udp.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

static const char M_SEARCH[] =
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    "MAN: \"ssdp:discover\"\r\n"
    "MX: 2\r\n"
    "ST: ssdp:all\r\n"
    "\r\n";

/* Copy the value of header `name` (case-insensitive) into `out`. */
static void header_value(const char *msg, const char *name, char *out, size_t len)
{
    size_t n = strlen(name);

    for (const char *line = msg; line && *line; line = strchr(line, '\n') ? strchr(line, '\n') + 1 : NULL) {
        if (strncasecmp(line, name, n) == 0 && line[n] == ':') {
            const char *v = line + n + 1;
            size_t i = 0;

            while (*v == ' ' || *v == '\t')
                v++;
            while (v[i] && v[i] != '\r' && v[i] != '\n' && i + 1 < len) {
                out[i] = v[i];
                i++;
            }
            out[i] = '\0';
            return;
        }
    }
}

int ssdp_discover(const struct netinfo *net, struct device_list *devices, int timeout_ms)
{
    struct sockaddr_in from;
    char buf[2048];
    long deadline;
    int sock, found = 0;

    sock = udp_multicast_socket(net);
    if (sock < 0)
        return -1;
    udp_send_probe(sock, "239.255.255.250", 1900, M_SEARCH, sizeof(M_SEARCH) - 1, 2, "SSDP M-SEARCH ssdp:all");

    deadline = now_ms() + timeout_ms;
    while (udp_receive(sock, deadline, buf, sizeof(buf), &from, "SSDP") > 0) {
        struct device *dev = device_list_get(devices, from.sin_addr);
        char st[TEXT_LEN] = "";

        if (!dev)
            break;
        /* Every reply names one device or service type: keep them all, they tell what the device is. */
        header_value(buf, "ST", st, sizeof(st));
        if (strncmp(st, "uuid:", 5) != 0)
            text_add_word(dev->ssdp_types, sizeof(dev->ssdp_types), st);
        if (!device_mark(dev, "SSDP")) {
            trace("SSDP", "again from this device (another service, or the copy of our probe): UDP does not de-duplicate");
            continue;
        }
        found++;
        /* A device answers once per service it offers; keep the first description URL. */
        if (!dev->location[0])
            header_value(buf, "LOCATION", dev->location, sizeof(dev->location));
        if (!dev->server[0])
            header_value(buf, "SERVER", dev->server, sizeof(dev->server));
        trace("SSDP", "ST=%s LOCATION=%s", st, dev->location);
    }
    close(sock);
    return found;
}
