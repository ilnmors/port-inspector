#ifndef PORT_INSPECTOR_DEVICE_H
#define PORT_INSPECTOR_DEVICE_H

#include <netinet/in.h>

#define MAX_DEVICES 64
#define MAX_PORTS 64
#define TEXT_LEN 128
#define URL_LEN 256
#define TYPES_LEN 512

enum port_state { PORT_OPEN, PORT_CLOSED, PORT_FILTERED };

/* One device found on the local network, filled in step by step. */
struct device {
    struct in_addr addr;
    char protocols[32];          /* discovery protocols that found it: "SSDP mDNS WS-Discovery" */

    /* SSDP / UPnP */
    char location[URL_LEN];      /* LOCATION: UPnP description URL */
    char server[TEXT_LEN];       /* SERVER header */
    char ssdp_types[TYPES_LEN];  /* ST of every reply: "upnp:rootdevice urn:...:device:MediaRenderer:1 ..." */
    char device_type[TEXT_LEN];  /* UPnP deviceType URN */
    char friendly_name[TEXT_LEN];
    char manufacturer[TEXT_LEN];
    char model_name[TEXT_LEN];

    /* mDNS / DNS-SD */
    char hostname[TEXT_LEN];
    char services[TEXT_LEN];     /* advertised service types: "_ssh._tcp _smb._tcp" */

    /* WS-Discovery */
    char wsd_types[TEXT_LEN];    /* <Types>: "wsdp:Device wprt:PrintDeviceType" */
    char wsd_xaddrs[URL_LEN];    /* <XAddrs>: metadata endpoint */

    /* TCP connect scan */
    unsigned short open_ports[MAX_PORTS];
    int open_count, closed_count, filtered_count;
};

struct device_list {
    struct device items[MAX_DEVICES];
    int count;
};

/* Return the device with this address, adding it when it is new (NULL when the list is full). */
struct device *device_list_get(struct device_list *list, struct in_addr addr);

/* Record that `protocol` found the device; returns 1 the first time for this protocol. */
int device_mark(struct device *dev, const char *protocol);

/* Append `word` to a space-separated list unless it is already there. */
void text_add_word(char *list, size_t len, const char *word);

/* Best guess at what the device is, from everything its announcements said. */
const char *device_category(const struct device *dev);

#endif
