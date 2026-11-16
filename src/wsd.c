/*
 * WS-Discovery: a SOAP/XML Probe sent over UDP to 239.255.255.250:3702.
 * Printers, scanners, Windows PCs and ONVIF cameras answer with a unicast
 * ProbeMatches message listing their Types and XAddrs (metadata endpoint).
 */
#include "discovery.h"
#include "trace.h"
#include "udp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* Copy the text of the first element whose local name is `tag` (any namespace prefix). */
static void xml_local_text(const char *xml, const char *tag, char *out, size_t len)
{
    const char *p = xml;
    size_t tlen = strlen(tag);

    while ((p = strchr(p, '<')) != NULL) {
        const char *name = p + 1, *colon, *gt = strchr(p, '>');

        if (!gt)
            return;
        colon = memchr(name, ':', (size_t)(gt - name));
        if (colon)
            name = colon + 1;
        if (*(p + 1) != '/' && strncmp(name, tag, tlen) == 0 && (name[tlen] == '>' || name[tlen] == ' ')) {
            const char *start = gt + 1, *end = strchr(start, '<');
            size_t n;

            if (!end)
                return;
            n = (size_t)(end - start);
            if (n >= len)
                n = len - 1;
            memcpy(out, start, n);
            out[n] = '\0';
            return;
        }
        p = gt;
    }
}

int wsd_discover(const struct netinfo *net, struct device_list *devices, int timeout_ms)
{
    char probe[1024], buf[8192];
    struct sockaddr_in from;
    long deadline;
    int sock, found = 0, len;

    srand((unsigned)time(NULL));
    len = snprintf(probe, sizeof(probe),
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
        "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
        " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
        " xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\">"
        "<soap:Header>"
        "<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>"
        "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>"
        "<wsa:MessageID>urn:uuid:%08x-0000-4000-8000-%012x</wsa:MessageID>"
        "</soap:Header>"
        "<soap:Body><wsd:Probe/></soap:Body>"
        "</soap:Envelope>",
        (unsigned)rand(), (unsigned)rand());

    sock = udp_multicast_socket(net);
    if (sock < 0)
        return -1;
    udp_send_probe(sock, "239.255.255.250", 3702, probe, (size_t)len, 2, "WS-Discovery Probe (SOAP)");

    deadline = now_ms() + timeout_ms;
    while (udp_receive(sock, deadline, buf, sizeof(buf), &from, "WS-Discovery") > 0) {
        struct device *dev;

        if (!strstr(buf, "ProbeMatch"))
            continue;
        dev = device_list_get(devices, from.sin_addr);
        if (!dev)
            break;
        if (!device_mark(dev, "WS-Discovery")) {
            trace("WSD", "same ProbeMatch again (to the copy of our probe): UDP does not de-duplicate");
            continue;
        }
        found++;
        xml_local_text(buf, "Types", dev->wsd_types, sizeof(dev->wsd_types));
        xml_local_text(buf, "XAddrs", dev->wsd_xaddrs, sizeof(dev->wsd_xaddrs));
        trace("WSD", "ProbeMatch Types=%s XAddrs=%s", dev->wsd_types, dev->wsd_xaddrs);
    }
    close(sock);
    return found;
}
