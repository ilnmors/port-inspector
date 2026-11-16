#include "trace.h"

#include <stdarg.h>
#include <stdio.h>
#include <time.h>

int g_explain;

void trace(const char *tag, const char *fmt, ...)
{
    va_list ap;

    if (!g_explain)
        return;
    printf("  %-5s| ", tag);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
    fflush(stdout);
}

long now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}
