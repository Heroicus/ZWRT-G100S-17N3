// SPDX-License-Identifier: GPL-2.0-only
// AF_PACKET capture helper for verify_751_transport_matrix.py.
// Prints IPv4 fields and a hex prefix for both IPv4 and IPv6/other frames.
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
int main(int argc, char **argv) {
    double dur = argc > 1 ? atof(argv[1]) : 3.0;
    const char *ifn = argc > 2 ? argv[2] : "fttr0";
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    struct sockaddr_ll s = {0};
    s.sll_family = AF_PACKET;
    s.sll_protocol = htons(ETH_P_ALL);
    s.sll_ifindex = (int)if_nametoindex(ifn);
    if (fd < 0 || !s.sll_ifindex || bind(fd, (void *)&s, sizeof(s)) < 0) {
        perror("bind");
        return 1;
    }
    double t0 = now_ms();
    while (now_ms() - t0 < dur) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, 100) <= 0) continue;
        unsigned char b[2048];
        struct sockaddr_ll f;
        socklen_t fl = sizeof(f);
        int n = (int)recvfrom(fd, b, sizeof(b), 0, (void *)&f, &fl);
        if (n <= 0) continue;
        unsigned et = ((unsigned)b[12] << 8) | b[13];
        printf("%8.3f RX=%d len=%d et=%04x ", now_ms() - t0, f.sll_pkttype == 3, n, et);
        if (et == 0x0800 && n >= 34) {
            unsigned proto = b[23];
            unsigned sp = 0, dp = 0;
            int has_ports = (proto == 6 || proto == 17) && n >= 38;
            if (has_ports) { sp = ((unsigned)b[34] << 8) | b[35]; dp = ((unsigned)b[36] << 8) | b[37]; }
            printf("proto=%u %u.%u.%u.%u->%u.%u.%u.%u ipck=%02x%02x ",
                   proto, b[26], b[27], b[28], b[29], b[30], b[31], b[32], b[33], b[24], b[25]);
            if (has_ports) printf("sp=%u dp=%u ", sp, dp);
            if (proto == 6 && n >= 48) printf("flags=%02x ck=%02x%02x ", b[47], b[50], b[51]);
            if (proto == 17 && n >= 42) printf("ck=%02x%02x ", b[40], b[41]);
        } else {
            for (int i = 0; i < 6; i++) printf("%s%02x", i ? ":" : "dst=", b[i]);
            for (int i = 0; i < 6; i++) printf("%s%02x", i ? ":" : " src=", b[6 + i]);
            printf(" ");
        }
        printf("hex=");
        int lim = n < 96 ? n : 96;
        for (int i = 0; i < lim; i++) printf("%02x", b[i]);
        printf("\n");
        fflush(stdout);
    }
    return 0;
}
