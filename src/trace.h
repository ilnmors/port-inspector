#ifndef PORT_INSPECTOR_TRACE_H
#define PORT_INSPECTOR_TRACE_H

/* --explain: narrate every datagram and connection while the scan runs. */
extern int g_explain;

void trace(const char *tag, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

/* Milliseconds from a monotonic clock. */
long now_ms(void);

#endif
