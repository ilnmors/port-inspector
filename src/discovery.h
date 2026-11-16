#ifndef PORT_INSPECTOR_DISCOVERY_H
#define PORT_INSPECTOR_DISCOVERY_H

#include "device.h"
#include "netinfo.h"

/*
 * A UDP discovery protocol: send a multicast probe from the selected interface,
 * collect the unicast replies for `timeout_ms`, add or update devices.
 * Returns the number of devices that answered this protocol.
 */
struct discovery {
    const char *name;
    int (*run)(const struct netinfo *net, struct device_list *devices, int timeout_ms);
};

int ssdp_discover(const struct netinfo *net, struct device_list *devices, int timeout_ms);
int mdns_discover(const struct netinfo *net, struct device_list *devices, int timeout_ms);
int wsd_discover(const struct netinfo *net, struct device_list *devices, int timeout_ms);

#endif
