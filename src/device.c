#include "device.h"

#include <stdio.h>
#include <string.h>

struct device *device_list_get(struct device_list *list, struct in_addr addr)
{
    for (int i = 0; i < list->count; i++)
        if (list->items[i].addr.s_addr == addr.s_addr)
            return &list->items[i];
    if (list->count >= MAX_DEVICES)
        return NULL;
    memset(&list->items[list->count], 0, sizeof(list->items[0]));
    list->items[list->count].addr = addr;
    return &list->items[list->count++];
}

static int has_word(const char *list, const char *word)
{
    size_t n = strlen(word);
    const char *p = list;

    while ((p = strstr(p, word)) != NULL) {
        if ((p == list || p[-1] == ' ') && (p[n] == '\0' || p[n] == ' '))
            return 1;
        p += n;
    }
    return 0;
}

void text_add_word(char *list, size_t len, const char *word)
{
    size_t used = strlen(list);

    if (!word[0] || has_word(list, word))
        return;
    snprintf(list + used, len - used, "%s%s", used ? " " : "", word);
}

int device_mark(struct device *dev, const char *protocol)
{
    if (has_word(dev->protocols, protocol))
        return 0;
    text_add_word(dev->protocols, sizeof(dev->protocols), protocol);
    return 1;
}

const char *device_category(const struct device *dev)
{
    /*
     * Ordered: the first hint found in any announcement decides, so the specific hints come first.
     * TVs, Chromecasts and Windows PCs all announce a UPnP MediaRenderer, and Macs announce AirPlay:
     * their own hints (DIAL receiver, vendor TV types, SERVER header, host name) are checked before those.
     */
    static const struct {
        const char *needle, *category;
    } map[] = {
        { "InternetGatewayDevice", "Router" },
        { "WANDevice", "Router" },
        { "Print", "Printer" },
        { "_ipp._tcp", "Printer" },
        { "_printer._tcp", "Printer" },
        { "NetworkVideoTransmitter", "IP camera" },
        { "urn:lge:device:tv", "Smart TV" },            /* LG webOS */
        { "webOS", "Smart TV" },
        { "device:dialreceiver", "Smart TV" },          /* Samsung TVs and displays */
        { "Chromecast", "Streaming device" },           /* SERVER: ... Chromecast/1.6 */
        { "_googlecast._tcp", "Streaming device" },
        { "dial-multiscreen-org:device:dial:", "Streaming device" },
        { "Microsoft-Windows", "Computer" },           /* SERVER of a Windows PC */
        { "Computer", "Computer" },
        { "_workstation._tcp", "Computer" },
        { "_rfb._tcp", "Computer" },                   /* screen sharing */
        { "_ssh._tcp", "Computer" },
        { "MacBook", "Computer" },
        { "iMac", "Computer" },
        { "MacStudio", "Computer" },
        { "Mac-mini", "Computer" },
        { "MediaRenderer", "Media player" },
        { "_airplay._tcp", "Media player" },
        { "_raop._tcp", "Media player" },               /* AirPlay speaker */
        { "MediaServer", "Media server" },
        { "_smb._tcp", "File server" },
        { "_afpovertcp._tcp", "File server" },
        { "_homekit._tcp", "Smart home device" },
        { "_hap._tcp", "Smart home device" },
        { "_companion-link._tcp", "Apple device" },     /* iPhone, iPad, Mac, Apple TV */
    };
    const char *fields[] = { dev->device_type, dev->ssdp_types, dev->wsd_types, dev->services, dev->server,
                             dev->hostname };

    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++)
        for (size_t f = 0; f < sizeof(fields) / sizeof(fields[0]); f++)
            if (strstr(fields[f], map[i].needle))
                return map[i].category;
    return "Unknown";
}
