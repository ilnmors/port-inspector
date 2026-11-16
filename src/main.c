/*
 * port-inspector: find the devices that announce themselves on the local network
 * over UDP (SSDP, mDNS, WS-Discovery), identify them (UPnP description over TCP/HTTP)
 * and check which well-known TCP ports they expose.
 * Scan only networks you own or are allowed to test.
 */
#include "device.h"
#include "discovery.h"
#include "netinfo.h"
#include "portscan.h"
#include "trace.h"
#include "upnp.h"

#include <arpa/inet.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const struct discovery DISCOVERIES[] = {
    { "SSDP", ssdp_discover },
    { "mDNS", mdns_discover },
    { "WS-Discovery", wsd_discover },
};
#define DISCOVERY_COUNT (sizeof(DISCOVERIES) / sizeof(DISCOVERIES[0]))

static void usage(const char *prog)
{
    fprintf(stderr,
            "usage: %s [options]\n"
            "  -i, --interface IF   interface to use (default: the one with the default route)\n"
            "  -d, --discovery MS   how long to collect UDP replies per protocol (default 2000)\n"
            "  -t, --timeout MS     TCP connect and HTTP timeout per device (default 800)\n"
            "  -e, --explain        narrate each UDP datagram and TCP connection (twice: closed ports too)\n"
            "  -h, --help\n",
            prog);
}

static int by_address(const void *a, const void *b)
{
    unsigned int x = ntohl(((const struct device *)a)->addr.s_addr);
    unsigned int y = ntohl(((const struct device *)b)->addr.s_addr);

    return (x > y) - (x < y);
}

static void section(const char *title)
{
    if (g_explain)
        printf("\n== %s ==\n", title);
}

static void print_device(int index, const struct device *dev)
{
    char ip[INET_ADDRSTRLEN];

    inet_ntop(AF_INET, &dev->addr, ip, sizeof(ip));
    printf("[%d] %s\n", index, ip);
    printf("    Device    : %s\n", device_category(dev));
    if (dev->friendly_name[0])
        printf("    Name      : %s\n", dev->friendly_name);
    if (dev->hostname[0])
        printf("    Hostname  : %s\n", dev->hostname);
    if (dev->manufacturer[0] || dev->model_name[0])
        printf("    Product   : %s %s\n", dev->manufacturer, dev->model_name);
    else if (dev->server[0])
        printf("    Server    : %s\n", dev->server);
    if (dev->services[0])
        printf("    Services  : %s\n", dev->services);
    if (dev->wsd_types[0])
        printf("    WSD types : %s\n", dev->wsd_types);
    printf("    Found by  : %s (UDP)\n", dev->protocols);
    printf("    TCP open  :");
    if (dev->open_count == 0)
        printf(" none");
    for (int i = 0; i < dev->open_count; i++) {
        const char *svc = portscan_service(dev->open_ports[i]);
        printf(" %u%s%s%s", dev->open_ports[i], svc ? "/" : "", svc ? svc : "", "");
    }
    printf("\n    TCP other : %d closed (RST), %d filtered (no reply)\n\n", dev->closed_count, dev->filtered_count);
}

int main(int argc, char **argv)
{
    static const struct option options[] = {
        { "interface", required_argument, NULL, 'i' },
        { "discovery", required_argument, NULL, 'd' },
        { "timeout", required_argument, NULL, 't' },
        { "explain", no_argument, NULL, 'e' },
        { "help", no_argument, NULL, 'h' },
        { NULL, 0, NULL, 0 },
    };
    const char *ifname = NULL;
    int discovery_ms = 2000, tcp_ms = 800, opt;
    struct netinfo net;
    struct device_list *devices;
    char cidr[32], ip[INET_ADDRSTRLEN];

    while ((opt = getopt_long(argc, argv, "i:d:t:eh", options, NULL)) != -1) {
        switch (opt) {
        case 'i': ifname = optarg; break;
        case 'd': discovery_ms = atoi(optarg); break;
        case 't': tcp_ms = atoi(optarg); break;
        case 'e': g_explain++; break;
        default: usage(argv[0]); return opt == 'h' ? 0 : 2;
        }
    }

    /* 1. Local network */
    if (netinfo_detect(&net, ifname) < 0) {
        fprintf(stderr, "no usable IPv4 interface%s%s\n", ifname ? ": " : "", ifname ? ifname : "");
        return 1;
    }
    netinfo_cidr(&net, cidr, sizeof(cidr));
    inet_ntop(AF_INET, &net.addr, ip, sizeof(ip));
    printf("Network: %s via %s (this host %s)\n\n", cidr, net.ifname, ip);

    devices = calloc(1, sizeof(*devices));
    if (!devices)
        return 1;

    /* 2. UDP discovery: one multicast question, many unicast answers */
    for (size_t i = 0; i < DISCOVERY_COUNT; i++) {
        int n;

        section(DISCOVERIES[i].name);
        n = DISCOVERIES[i].run(&net, devices, discovery_ms);
        printf("%s%-12s: %d device(s) answered\n", g_explain ? "\n" : "", DISCOVERIES[i].name, n < 0 ? 0 : n);
    }

    /* 3. Identification over TCP and 4. TCP port scan of every device that answered */
    for (int i = 0; i < devices->count; i++) {
        inet_ntop(AF_INET, &devices->items[i].addr, ip, sizeof(ip));
        if (g_explain)
            printf("\n== TCP %s ==\n", ip);
        upnp_describe(&devices->items[i], tcp_ms);
        portscan_device(&devices->items[i], tcp_ms);
    }

    /* 5. Report, in address order */
    qsort(devices->items, (size_t)devices->count, sizeof(devices->items[0]), by_address);
    printf("\n");
    for (int i = 0; i < devices->count; i++)
        print_device(i + 1, &devices->items[i]);
    printf("Discovered %d device%s\n", devices->count, devices->count == 1 ? "" : "s");

    free(devices);
    return 0;
}
