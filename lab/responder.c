/*
 * responder: a fake network device for the podman lab.
 * It answers SSDP M-SEARCH (and serves its UPnP description over HTTP), mDNS / DNS-SD
 * queries and WS-Discovery Probes, and listens on the given TCP ports.
 *
 *   responder --name NAME [--ssdp DEVICETYPE --manufacturer M --model M]
 *             [--mdns HOST --service _ssh._tcp ...] [--wsd TYPES] [--tcp 22,80,...]
 */
#include <arpa/inet.h>
#include <getopt.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define HTTP_PORT 49152
#define MAX_SOCKS 40
#define MAX_SERVICES 8

static struct {
    const char *name, *ssdp_type, *manufacturer, *model, *mdns_host, *wsd_types;
    const char *services[MAX_SERVICES];
    int service_count;
    struct in_addr ip;
    char ipstr[INET_ADDRSTRLEN];
} cfg = { .name = "device", .manufacturer = "Lab", .model = "Virtual" };

static struct in_addr own_address(void)
{
    struct ifaddrs *list, *ifa;
    struct in_addr a = { 0 };

    if (getifaddrs(&list) < 0)
        return a;
    for (ifa = list; ifa; ifa = ifa->ifa_next)
        if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_INET && !(ifa->ifa_flags & IFF_LOOPBACK)) {
            a = ((struct sockaddr_in *)ifa->ifa_addr)->sin_addr;
            break;
        }
    freeifaddrs(list);
    return a;
}

static int multicast_socket(const char *group, unsigned short port)
{
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_ANY) };
    struct ip_mreq mreq = { .imr_interface = cfg.ip };
    int one = 1, s = socket(AF_INET, SOCK_DGRAM, 0);

    inet_pton(AF_INET, group, &mreq.imr_multiaddr);
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) < 0 ||
        setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        perror(group);
        exit(1);
    }
    return s;
}

static int tcp_listener(unsigned short port)
{
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_ANY) };
    int one = 1, s = socket(AF_INET, SOCK_STREAM, 0);

    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(s, 16) < 0) {
        perror("tcp listen");
        exit(1);
    }
    return s;
}

/* ---- SSDP and the UPnP description ---- */

static void ssdp_reply(int s, const struct sockaddr_in *to)
{
    char msg[512];
    int n = snprintf(msg, sizeof(msg),
                     "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\n"
                     "LOCATION: http://%s:%d/description.xml\r\n"
                     "SERVER: Linux/6 UPnP/1.1 lab-responder/1.0\r\n"
                     "ST: upnp:rootdevice\r\nUSN: uuid:lab-%s::upnp:rootdevice\r\n\r\n",
                     cfg.ipstr, HTTP_PORT, cfg.name);
    sendto(s, msg, (size_t)n, 0, (const struct sockaddr *)to, sizeof(*to));
}

static void http_serve(int listener)
{
    char req[1024], body[1024], resp[1536];
    int c = accept(listener, NULL, NULL), n;

    if (c < 0)
        return;
    recv(c, req, sizeof(req) - 1, 0);
    n = snprintf(body, sizeof(body),
                 "<?xml version=\"1.0\"?>\n<root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device>"
                 "<deviceType>urn:schemas-upnp-org:device:%s:1</deviceType>"
                 "<friendlyName>%s</friendlyName><manufacturer>%s</manufacturer>"
                 "<modelName>%s</modelName></device></root>\n",
                 cfg.ssdp_type, cfg.name, cfg.manufacturer, cfg.model);
    n = snprintf(resp, sizeof(resp), "HTTP/1.0 200 OK\r\nContent-Type: text/xml\r\nContent-Length: %d\r\n\r\n%s", n,
                 body);
    send(c, resp, (size_t)n, 0);
    close(c);
}

/* ---- mDNS / DNS-SD ---- */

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

static size_t put_record(unsigned char *p, const char *name, unsigned short type, const unsigned char *rdata,
                         unsigned short rdlen)
{
    size_t off = put_name(p, name);

    p[off++] = (unsigned char)(type >> 8);
    p[off++] = (unsigned char)type;
    p[off++] = 0;
    p[off++] = 1;                       /* class IN */
    p[off++] = 0;
    p[off++] = 0;
    p[off++] = 0x0e;
    p[off++] = 0x10;                    /* TTL 3600 */
    p[off++] = (unsigned char)(rdlen >> 8);
    p[off++] = (unsigned char)rdlen;
    memcpy(p + off, rdata, rdlen);
    return off + rdlen;
}

static void mdns_reply(int s, const unsigned char *query, size_t qlen, const struct sockaddr_in *to)
{
    unsigned char pkt[2048], rd[256];
    char host[128], type[128], inst[192];
    size_t off = 12;
    unsigned short count = 0;

    if (qlen < 12 || (query[2] & 0x80)) /* ignore responses */
        return;
    snprintf(host, sizeof(host), "%s.local", cfg.mdns_host);
    memset(pkt, 0, 12);
    pkt[0] = query[0];
    pkt[1] = query[1];
    pkt[2] = 0x84;                      /* response, authoritative */

    for (int i = 0; i < cfg.service_count; i++) {
        unsigned short port = 0, rdlen;

        snprintf(type, sizeof(type), "%s.local", cfg.services[i]);
        snprintf(inst, sizeof(inst), "%s.%s", cfg.name, type);
        rdlen = (unsigned short)put_name(rd, type);
        off += put_record(pkt + off, "_services._dns-sd._udp.local", 12, rd, rdlen);
        rdlen = (unsigned short)put_name(rd, inst);
        off += put_record(pkt + off, type, 12, rd, rdlen);
        if (strstr(type, "_ssh"))
            port = 22;
        else if (strstr(type, "_smb"))
            port = 445;
        else if (strstr(type, "_ipp"))
            port = 631;
        else
            port = 80;
        memset(rd, 0, 6);               /* priority, weight */
        rd[4] = (unsigned char)(port >> 8);
        rd[5] = (unsigned char)port;
        rdlen = (unsigned short)(6 + put_name(rd + 6, host));
        off += put_record(pkt + off, inst, 33, rd, rdlen);
        count += 3;
    }
    off += put_record(pkt + off, host, 1, (const unsigned char *)&cfg.ip, 4);
    count++;
    pkt[6] = (unsigned char)(count >> 8);
    pkt[7] = (unsigned char)count;      /* ANCOUNT */
    sendto(s, pkt, off, 0, (const struct sockaddr *)to, sizeof(*to));
}

/* ---- WS-Discovery ---- */

static void wsd_reply(int s, const struct sockaddr_in *to)
{
    char msg[1536];
    int n = snprintf(msg, sizeof(msg),
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
        "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
        " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
        " xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\">"
        "<soap:Header><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action>"
        "</soap:Header><soap:Body><wsd:ProbeMatches><wsd:ProbeMatch>"
        "<wsa:EndpointReference><wsa:Address>urn:uuid:lab-%s</wsa:Address></wsa:EndpointReference>"
        "<wsd:Types>%s</wsd:Types><wsd:XAddrs>http://%s:5357/%s</wsd:XAddrs>"
        "<wsd:MetadataVersion>1</wsd:MetadataVersion>"
        "</wsd:ProbeMatch></wsd:ProbeMatches></soap:Body></soap:Envelope>",
        cfg.name, cfg.wsd_types, cfg.ipstr, cfg.name);
    sendto(s, msg, (size_t)n, 0, (const struct sockaddr *)to, sizeof(*to));
}

int main(int argc, char **argv)
{
    static const struct option options[] = {
        { "name", required_argument, NULL, 'n' },        { "ssdp", required_argument, NULL, 's' },
        { "manufacturer", required_argument, NULL, 'm' }, { "model", required_argument, NULL, 'M' },
        { "mdns", required_argument, NULL, 'd' },        { "service", required_argument, NULL, 'S' },
        { "wsd", required_argument, NULL, 'w' },         { "tcp", required_argument, NULL, 't' },
        { NULL, 0, NULL, 0 },
    };
    struct pollfd pfd[MAX_SOCKS];
    enum { SSDP, MDNS, WSD, HTTP, TCP } kind[MAX_SOCKS];
    char *tcp_ports = NULL;
    int nfd = 0, opt;

    while ((opt = getopt_long(argc, argv, "", options, NULL)) != -1) {
        switch (opt) {
        case 'n': cfg.name = optarg; break;
        case 's': cfg.ssdp_type = optarg; break;
        case 'm': cfg.manufacturer = optarg; break;
        case 'M': cfg.model = optarg; break;
        case 'd': cfg.mdns_host = optarg; break;
        case 'S': if (cfg.service_count < MAX_SERVICES) cfg.services[cfg.service_count++] = optarg; break;
        case 'w': cfg.wsd_types = optarg; break;
        case 't': tcp_ports = optarg; break;
        default: return 2;
        }
    }
    /* PID 1 in a container gets no default SIGTERM action: exit explicitly so podman stops it at once. */
    signal(SIGTERM, exit);
    signal(SIGINT, exit);
    cfg.ip = own_address();
    inet_ntop(AF_INET, &cfg.ip, cfg.ipstr, sizeof(cfg.ipstr));

    if (cfg.ssdp_type) {
        pfd[nfd].fd = multicast_socket("239.255.255.250", 1900); kind[nfd++] = SSDP;
        pfd[nfd].fd = tcp_listener(HTTP_PORT); kind[nfd++] = HTTP;
    }
    if (cfg.mdns_host) {
        pfd[nfd].fd = multicast_socket("224.0.0.251", 5353); kind[nfd++] = MDNS;
    }
    if (cfg.wsd_types) {
        pfd[nfd].fd = multicast_socket("239.255.255.250", 3702); kind[nfd++] = WSD;
    }
    for (char *p = tcp_ports ? strtok(tcp_ports, ",") : NULL; p && nfd < MAX_SOCKS; p = strtok(NULL, ",")) {
        pfd[nfd].fd = tcp_listener((unsigned short)atoi(p)); kind[nfd++] = TCP;
    }
    for (int i = 0; i < nfd; i++)
        pfd[i].events = POLLIN;
    printf("%s at %s: SSDP=%s mDNS=%s WSD=%s TCP=%s\n", cfg.name, cfg.ipstr, cfg.ssdp_type ? cfg.ssdp_type : "-",
           cfg.mdns_host ? cfg.mdns_host : "-", cfg.wsd_types ? cfg.wsd_types : "-", tcp_ports ? "yes" : "-");
    fflush(stdout);

    for (;;) {
        if (poll(pfd, (nfds_t)nfd, -1) <= 0)
            continue;
        for (int i = 0; i < nfd; i++) {
            unsigned char buf[2048];
            struct sockaddr_in from;
            socklen_t fl = sizeof(from);
            ssize_t n;

            if (!(pfd[i].revents & POLLIN))
                continue;
            if (kind[i] == HTTP) {
                http_serve(pfd[i].fd);
                continue;
            }
            if (kind[i] == TCP) {
                int c = accept(pfd[i].fd, NULL, NULL);
                if (c >= 0)
                    close(c);
                continue;
            }
            n = recvfrom(pfd[i].fd, buf, sizeof(buf) - 1, 0, (struct sockaddr *)&from, &fl);
            if (n <= 0 || from.sin_addr.s_addr == cfg.ip.s_addr)
                continue;
            buf[n] = '\0';
            if (kind[i] == SSDP && strstr((char *)buf, "M-SEARCH"))
                ssdp_reply(pfd[i].fd, &from);
            else if (kind[i] == MDNS)
                mdns_reply(pfd[i].fd, buf, (size_t)n, &from);
            else if (kind[i] == WSD && strstr((char *)buf, "Probe"))
                wsd_reply(pfd[i].fd, &from);
        }
    }
}
