#include "netinfo.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <stdio.h>
#include <string.h>

static int prefix_length(struct in_addr mask)
{
    unsigned int m = ntohl(mask.s_addr);
    int bits = 0;

    while (m & 0x80000000u) {
        bits++;
        m <<= 1;
    }
    return bits;
}

/* Interface of the IPv4 default route (/proc/net/route, destination 00000000). */
static int default_route_ifname(char *out, size_t len)
{
    FILE *f = fopen("/proc/net/route", "r");
    char line[256], ifname[IF_NAMESIZE];
    unsigned long dest, flags;
    int found = -1;

    if (!f)
        return -1;
    if (!fgets(line, sizeof(line), f)) { /* header */
        fclose(f);
        return -1;
    }
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%15s %lx %*x %lx", ifname, &dest, &flags) == 3 && dest == 0 && (flags & 1)) {
            snprintf(out, len, "%s", ifname);
            found = 0;
            break;
        }
    }
    fclose(f);
    return found;
}

int netinfo_detect(struct netinfo *info, const char *ifname)
{
    struct ifaddrs *list, *ifa;
    char route_if[IF_NAMESIZE];
    int found = -1;

    if (!ifname && default_route_ifname(route_if, sizeof(route_if)) == 0)
        ifname = route_if;
    if (getifaddrs(&list) < 0) {
        perror("getifaddrs");
        return -1;
    }
    for (ifa = list; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET || !ifa->ifa_netmask)
            continue;
        if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK))
            continue;
        if (ifname && strcmp(ifname, ifa->ifa_name) != 0)
            continue;

        snprintf(info->ifname, sizeof(info->ifname), "%s", ifa->ifa_name);
        info->addr = ((struct sockaddr_in *)ifa->ifa_addr)->sin_addr;
        info->mask = ((struct sockaddr_in *)ifa->ifa_netmask)->sin_addr;
        info->prefix = prefix_length(info->mask);
        found = 0;
        break;
    }
    freeifaddrs(list);
    return found;
}

void netinfo_cidr(const struct netinfo *info, char *buf, size_t len)
{
    struct in_addr net = { .s_addr = info->addr.s_addr & info->mask.s_addr };
    char ip[INET_ADDRSTRLEN];

    inet_ntop(AF_INET, &net, ip, sizeof(ip));
    snprintf(buf, len, "%s/%d", ip, info->prefix);
}
