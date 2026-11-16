#ifndef PORT_INSPECTOR_PORTSCAN_H
#define PORT_INSPECTOR_PORTSCAN_H

#include "device.h"

/*
 * TCP connect scan of the well-known ports: one non-blocking connect() per port,
 * all in flight at once, then poll() until each finishes or the timeout passes.
 *   open     - SYN answered by SYN-ACK: the handshake completes (SO_ERROR 0)
 *   closed   - SYN answered by RST: nothing listens (ECONNREFUSED)
 *   filtered - no answer before the timeout: a firewall dropped the SYN
 */
int portscan_device(struct device *dev, int timeout_ms);

/* Service name for a scanned port, or NULL. */
const char *portscan_service(unsigned short port);

#endif
