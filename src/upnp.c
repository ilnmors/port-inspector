#include "upnp.h"
#include "trace.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#define BODY_MAX 65536

/* Split http://host[:port]/path. Only literal IPv4 hosts are accepted: SSDP replies use them. */
static int parse_url(const char *url, struct sockaddr_in *sa, char *path, size_t pathlen)
{
    char host[64];
    const char *p, *slash, *colon;
    size_t hlen;

    if (strncasecmp(url, "http://", 7) != 0)
        return -1;
    p = url + 7;
    slash = strchr(p, '/');
    hlen = slash ? (size_t)(slash - p) : strlen(p);
    if (hlen == 0 || hlen >= sizeof(host))
        return -1;
    memcpy(host, p, hlen);
    host[hlen] = '\0';
    snprintf(path, pathlen, "%s", slash ? slash : "/");

    memset(sa, 0, sizeof(*sa));
    sa->sin_family = AF_INET;
    sa->sin_port = htons(80);
    colon = strchr(host, ':');
    if (colon) {
        sa->sin_port = htons((unsigned short)atoi(colon + 1));
        host[colon - host] = '\0';
    }
    return inet_pton(AF_INET, host, &sa->sin_addr) == 1 ? 0 : -1;
}

static int wait_fd(int fd, short events, int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = events };

    return poll(&pfd, 1, timeout_ms) == 1 ? 0 : -1;
}

/* HTTP GET over a TCP connection; returns the body in a malloc'd buffer or NULL. */
static char *http_get(const char *url, int timeout_ms)
{
    struct sockaddr_in sa;
    char path[URL_LEN], req[512], *buf, *body;
    size_t used = 0;
    int sock, err = 0;
    socklen_t errlen = sizeof(err);

    if (parse_url(url, &sa, path, sizeof(path)) < 0)
        return NULL;
    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0)
        return NULL;
    fcntl(sock, F_SETFL, O_NONBLOCK);
    if (connect(sock, (struct sockaddr *)&sa, sizeof(sa)) < 0 && errno != EINPROGRESS)
        goto fail;
    if (wait_fd(sock, POLLOUT, timeout_ms) < 0 ||
        getsockopt(sock, SOL_SOCKET, SO_ERROR, &err, &errlen) < 0 || err)
        goto fail;
    trace("TCP", "connected to %s:%u (SYN, SYN-ACK, ACK) to read the UPnP description", inet_ntoa(sa.sin_addr),
          ntohs(sa.sin_port));

    snprintf(req, sizeof(req),
             "GET %s HTTP/1.0\r\nHost: %s:%u\r\nUser-Agent: port-inspector\r\nConnection: close\r\n\r\n",
             path, inet_ntoa(sa.sin_addr), ntohs(sa.sin_port));
    if (send(sock, req, strlen(req), 0) < 0)
        goto fail;
    trace("TCP>", "HTTP GET %s (%zu bytes, delivered in order and retransmitted if lost)", path, strlen(req));

    buf = malloc(BODY_MAX + 1);
    if (!buf)
        goto fail;
    while (used < BODY_MAX && wait_fd(sock, POLLIN, timeout_ms) == 0) {
        ssize_t n = recv(sock, buf + used, BODY_MAX - used, 0);
        if (n <= 0)
            break;
        used += (size_t)n;
    }
    close(sock);
    buf[used] = '\0';
    trace("TCP<", "%zu bytes of byte stream until the server closed the connection (FIN)", used);

    body = strstr(buf, "\r\n\r\n");
    if (!body) {
        free(buf);
        return NULL;
    }
    memmove(buf, body + 4, strlen(body + 4) + 1);
    return buf;

fail:
    trace("TCP", "could not fetch %s", url);
    close(sock);
    return NULL;
}

/* Replace the XML entities (&quot; &amp; &lt; &gt; &apos; and ASCII &#NN; / &#xNN;) in place. */
static void xml_unescape(char *s)
{
    static const struct {
        const char *name;
        char c;
    } ent[] = { { "&quot;", '"' }, { "&amp;", '&' }, { "&lt;", '<' }, { "&gt;", '>' }, { "&apos;", '\'' } };
    char *r = s, *w = s;

    while (*r) {
        size_t i, n = 0;

        if (*r == '&') {
            for (i = 0; i < sizeof(ent) / sizeof(ent[0]); i++) {
                n = strlen(ent[i].name);
                if (strncmp(r, ent[i].name, n) == 0) {
                    *w++ = ent[i].c;
                    r += n;
                    break;
                }
            }
            if (i < sizeof(ent) / sizeof(ent[0]))
                continue;
            if (r[1] == '#') {
                char *end;
                long v = (r[2] == 'x' || r[2] == 'X') ? strtol(r + 3, &end, 16) : strtol(r + 2, &end, 10);

                if (*end == ';' && v > 0 && v < 128) {
                    *w++ = (char)v;
                    r = end + 1;
                    continue;
                }
            }
        }
        *w++ = *r++;
    }
    *w = '\0';
}

/* Copy the text of the first <tag>...</tag> (UPnP descriptions use no prefixes). */
static void xml_text(const char *xml, const char *tag, char *out, size_t len)
{
    char open[64], close_tag[64];
    const char *start, *end;
    size_t n;

    snprintf(open, sizeof(open), "<%s>", tag);
    snprintf(close_tag, sizeof(close_tag), "</%s>", tag);
    start = strstr(xml, open);
    if (!start)
        return;
    start += strlen(open);
    end = strstr(start, close_tag);
    if (!end)
        return;
    n = (size_t)(end - start);
    if (n >= len)
        n = len - 1;
    memcpy(out, start, n);
    out[n] = '\0';
    xml_unescape(out);
}

int upnp_describe(struct device *dev, int timeout_ms)
{
    char *xml;

    if (!dev->location[0])
        return -1;
    xml = http_get(dev->location, timeout_ms);
    if (!xml)
        return -1;
    xml_text(xml, "deviceType", dev->device_type, sizeof(dev->device_type));
    xml_text(xml, "friendlyName", dev->friendly_name, sizeof(dev->friendly_name));
    xml_text(xml, "manufacturer", dev->manufacturer, sizeof(dev->manufacturer));
    xml_text(xml, "modelName", dev->model_name, sizeof(dev->model_name));
    free(xml);
    trace("UPnP", "%s / %s %s (%s)", dev->friendly_name, dev->manufacturer, dev->model_name, dev->device_type);
    return 0;
}
