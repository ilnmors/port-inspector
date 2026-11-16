/*
 * mDNS / DNS-SD (RFC 6762, 6763): a binary DNS query sent over UDP to 224.0.0.251:5353.
 * Because the query does not come from port 5353 it is a "legacy unicast" query, and
 * responders answer straight to our port. Answers carry PTR records (service types and
 * instances), SRV records (host and port of a service) and A records (host -> IPv4).
 */
#include "discovery.h"
#include "trace.h"
#include "udp.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define TYPE_A 1
#define TYPE_PTR 12
#define TYPE_SRV 33
#define CLASS_IN 1

/* Service types asked for directly, besides the DNS-SD enumeration of every type. */
static const char *QUESTIONS[] = {
    "_services._dns-sd._udp.local", "_workstation._tcp.local", "_ssh._tcp.local", "_smb._tcp.local",
    "_http._tcp.local", "_ipp._tcp.local", "_printer._tcp.local", "_airplay._tcp.local",
    "_googlecast._tcp.local",
};

/* Encode a dotted name as DNS labels. */
static size_t put_name(unsigned char *p, const char *name)
{
    size_t off = 0;

    while (*name) {
        const char *dot = strchr(name, '.');
        size_t n = dot ? (size_t)(dot - name) : strlen(name);

        p[off++] = (unsigned char)n;
        memcpy(p + off, name, n);
        off += n;
        name += n + (dot ? 1 : 0);
    }
    p[off++] = 0;
    return off;
}

static size_t build_query(unsigned char *pkt)
{
    size_t off = 12;
    int count = (int)(sizeof(QUESTIONS) / sizeof(QUESTIONS[0]));

    memset(pkt, 0, 12);          /* ID 0, standard query */
    pkt[4] = 0;
    pkt[5] = (unsigned char)count; /* QDCOUNT */
    for (int i = 0; i < count; i++) {
        off += put_name(pkt + off, QUESTIONS[i]);
        pkt[off++] = 0;
        pkt[off++] = TYPE_PTR;
        pkt[off++] = 0;
        pkt[off++] = CLASS_IN;
    }
    return off;
}

/* Decode a (possibly compressed) name at `off`; returns the offset after it in the record, or 0. */
static size_t get_name(const unsigned char *pkt, size_t len, size_t off, char *out, size_t outlen)
{
    size_t pos = off, end = 0, used = 0;
    int jumps = 0;

    out[0] = '\0';
    while (pos < len) {
        unsigned char n = pkt[pos];

        if (n == 0) {
            if (!end)
                end = pos + 1;
            return end;
        }
        if ((n & 0xC0) == 0xC0) { /* compression pointer */
            if (pos + 1 >= len || ++jumps > 16)
                return 0;
            if (!end)
                end = pos + 2;
            pos = ((size_t)(n & 0x3F) << 8) | pkt[pos + 1];
            continue;
        }
        if (pos + 1 + n > len || used + n + 2 > outlen)
            return 0;
        if (used)
            out[used++] = '.';
        memcpy(out + used, pkt + pos + 1, n);
        used += n;
        out[used] = '\0';
        pos += 1 + n;
    }
    return 0;
}

static unsigned short get16(const unsigned char *p) { return (unsigned short)(p[0] << 8 | p[1]); }

/* "_ssh._tcp.local" -> "_ssh._tcp"; instance names are skipped. */
static void add_service(struct device *dev, const char *name)
{
    char svc[TEXT_LEN];
    const char *local = strstr(name, ".local");
    size_t n;

    if (name[0] != '_' || !local || strstr(name, "_dns-sd"))
        return;
    n = (size_t)(local - name);
    if (n >= sizeof(svc))
        return;
    memcpy(svc, name, n);
    svc[n] = '\0';
    text_add_word(dev->services, sizeof(dev->services), svc);
}

static void parse_response(const unsigned char *pkt, size_t len, struct device *dev)
{
    unsigned short qd, records;
    size_t off = 12;
    char name[256], data[256];

    if (len < 12)
        return;
    qd = get16(pkt + 4);
    records = (unsigned short)(get16(pkt + 6) + get16(pkt + 8) + get16(pkt + 10));
    for (int i = 0; i < qd; i++) { /* skip echoed questions */
        off = get_name(pkt, len, off, name, sizeof(name));
        if (!off || off + 4 > len)
            return;
        off += 4;
    }
    for (int i = 0; i < records; i++) {
        unsigned short type, rdlen;

        off = get_name(pkt, len, off, name, sizeof(name));
        if (!off || off + 10 > len)
            return;
        type = get16(pkt + off);
        rdlen = get16(pkt + off + 8);
        off += 10;
        if (off + rdlen > len)
            return;

        if (type == TYPE_PTR && get_name(pkt, len, off, data, sizeof(data))) {
            trace("mDNS", "PTR %s -> %s", name, data);
            add_service(dev, name);
            add_service(dev, data);
        } else if (type == TYPE_SRV && rdlen > 6 && get_name(pkt, len, off + 6, data, sizeof(data))) {
            trace("mDNS", "SRV %s -> %s port %u", name, data, get16(pkt + off + 4));
            if (!dev->hostname[0])
                snprintf(dev->hostname, sizeof(dev->hostname), "%.*s", (int)sizeof(dev->hostname) - 1, data);
        } else if (type == TYPE_A && rdlen == 4) {
            struct in_addr a;

            memcpy(&a, pkt + off, 4);
            trace("mDNS", "A %s -> %s", name, inet_ntoa(a));
            snprintf(dev->hostname, sizeof(dev->hostname), "%.*s", (int)sizeof(dev->hostname) - 1, name);
        }
        off += rdlen;
    }
}

int mdns_discover(const struct netinfo *net, struct device_list *devices, int timeout_ms)
{
    unsigned char query[512];
    char buf[4096];
    struct sockaddr_in from;
    size_t qlen = build_query(query);
    long deadline;
    int sock, found = 0;

    sock = udp_multicast_socket(net);
    if (sock < 0)
        return -1;
    udp_send_probe(sock, "224.0.0.251", 5353, query, qlen, 2, "mDNS query (PTR for 9 service types)");

    deadline = now_ms() + timeout_ms;
    for (;;) {
        ssize_t n = udp_receive(sock, deadline, buf, sizeof(buf), &from, "mDNS");
        struct device *dev;

        if (n <= 0)
            break;
        dev = device_list_get(devices, from.sin_addr);
        if (!dev)
            break;
        if (!device_mark(dev, "mDNS")) {
            trace("mDNS", "same answer again (to the copy of our query): UDP does not de-duplicate");
            continue;
        }
        found++;
        parse_response((const unsigned char *)buf, (size_t)n, dev);
    }
    close(sock);
    return found;
}
