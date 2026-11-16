#ifndef PORT_INSPECTOR_UDP_H
#define PORT_INSPECTOR_UDP_H

#include "netinfo.h"

#include <netinet/in.h>
#include <sys/types.h>

/* UDP socket bound to the scanned interface, set up to send to a multicast group. */
int udp_multicast_socket(const struct netinfo *net);

/* Send `len` bytes to group:port `copies` times (UDP has no retransmission of its own). */
void udp_send_probe(int sock, const char *group, unsigned short port, const void *buf, size_t len,
                    int copies, const char *what);

/*
 * Wait for the next datagram until `deadline` (now_ms() based).
 * Returns its length, 0 when the deadline passed.
 */
ssize_t udp_receive(int sock, long deadline, char *buf, size_t len, struct sockaddr_in *from, const char *what);

#endif
