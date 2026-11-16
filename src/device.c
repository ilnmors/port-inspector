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
    /* Ordered: the first hint found in any announcement decides. */
    static const struct {
        const char *needle, *category;
    } map[] = {
        { "InternetGatewayDevice", "Router" },
        { "WANDevice", "Router" },
        { "Print", "Printer" },
        { "_ipp._tcp", "Printer" },
        { "_printer._tcp", "Printer" },
        { "NetworkVideoTransmitter", "IP camera" },
        { "MediaRenderer", "Media player" },
        { "_airplay._tcp", "Media player" },
        { "_googlecast._tcp", "Media player" },
        { "MediaServer", "Media server" },
        { "_smb._tcp", "File server" },
        { "_afpovertcp._tcp", "File server" },
        { "Computer", "Computer" },
        { "_workstation._tcp", "Computer" },
        { "_ssh._tcp", "Computer" },
    };
    const char *fields[] = { dev->device_type, dev->wsd_types, dev->services };

    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++)
        for (size_t f = 0; f < sizeof(fields) / sizeof(fields[0]); f++)
            if (strstr(fields[f], map[i].needle))
                return map[i].category;
    return "Unknown";
}
