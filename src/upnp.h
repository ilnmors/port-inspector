#ifndef PORT_INSPECTOR_UPNP_H
#define PORT_INSPECTOR_UPNP_H

#include "device.h"

/*
 * Fetch the UPnP device description at dev->location over TCP (plain HTTP GET)
 * and fill in friendlyName, manufacturer, modelName and deviceType.
 */
int upnp_describe(struct device *dev, int timeout_ms);

#endif
