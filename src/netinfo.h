#ifndef PORT_INSPECTOR_NETINFO_H
#define PORT_INSPECTOR_NETINFO_H

#include <net/if.h>
#include <netinet/in.h>
#include <stddef.h>

struct netinfo {
    char ifname[IF_NAMESIZE];
    struct in_addr addr;
    struct in_addr mask;
    int prefix;
};

/* IPv4 interface to scan: `ifname` if given, otherwise the one holding the default route. */
int netinfo_detect(struct netinfo *info, const char *ifname);

/* Format the network as a.b.c.d/prefix. */
void netinfo_cidr(const struct netinfo *info, char *buf, size_t len);

#endif
