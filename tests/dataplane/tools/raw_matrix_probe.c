// SPDX-License-Identifier: GPL-2.0-only
// Minimal AF_PACKET probe for the ZX279133 FTTR RX 751-v2 transport matrix.
// Sends crafted IPv4/IPv6 TCP/UDP/ICMPv6/fragment frames on GM232 nbif3.
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const uint8_t SRC_MAC[6] = {0x2c, 0x33, 0x41, 0x17, 0x02, 0x8a};
static const uint8_t DST_MAC[6] = {0xd6, 0x5f, 0x2c, 0xfb, 0xa2, 0x88};
static const uint8_t SRC4[4] = {192, 168, 100, 105};
static const uint8_t DST4[4] = {192, 168, 100, 1};
static const uint8_t SRC6[16] = {
    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x2c, 0x33, 0x41, 0xff, 0xfe, 0x17, 0x02, 0x8a,
};
static const uint8_t DST6[16] = {
    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0xd4, 0x5f, 0x2c, 0xff, 0xfe, 0xfb, 0xa2, 0x88,
};

static uint16_t csum_add(const void *data, int len, uint32_t sum) {
    const uint8_t *p = (const uint8_t *)data;
    while (len > 1) {
        sum += ((uint16_t)p[0] << 8) | p[1];
        p += 2;
        len -= 2;
    }
    if (len) sum += (uint16_t)p[0] << 8;
    return (uint16_t)sum;
}
static uint16_t csum_finish(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}
static uint16_t ipv4_checksum(const uint8_t *ip) {
    return csum_finish(csum_add(ip, 20, 0));
}
static uint16_t l4_checksum4(const uint8_t *ip, const uint8_t *l4, int len, uint8_t proto) {
    uint32_t sum = csum_add(ip + 12, 8, 0);
    sum += proto;
    sum += (uint16_t)len;
    sum += csum_add(l4, len, 0);
    return csum_finish(sum);
}
static uint16_t l4_checksum6(const uint8_t *src, const uint8_t *dst, const uint8_t *l4,
                             int len, uint8_t proto) {
    uint32_t sum = csum_add(src, 16, 0);
    sum = csum_add(dst, 16, sum);
    sum += (uint16_t)(len >> 16);
    sum += (uint16_t)len;
    sum += proto;
    sum += csum_add(l4, len, 0);
    return csum_finish(sum);
}
static void put_eth(uint8_t *f) {
    memcpy(f, DST_MAC, 6);
    memcpy(f + 6, SRC_MAC, 6);
}
static int build_ipv4(uint8_t *f, uint8_t proto, uint16_t id, uint16_t frag_field,
                      int l4_len) {
    put_eth(f);
    f[12] = 0x08;
    f[13] = 0x00;
    uint8_t *ip = f + 14;
    memset(ip, 0, 20);
    ip[0] = 0x45;
    int total = 20 + l4_len;
    ip[2] = (uint8_t)(total >> 8);
    ip[3] = (uint8_t)total;
    ip[4] = (uint8_t)(id >> 8);
    ip[5] = (uint8_t)id;
    ip[6] = (uint8_t)(frag_field >> 8);
    ip[7] = (uint8_t)frag_field;
    ip[8] = 64;
    ip[9] = proto;
    memcpy(ip + 12, SRC4, 4);
    memcpy(ip + 16, DST4, 4);
    uint16_t c = ipv4_checksum(ip);
    ip[10] = (uint8_t)(c >> 8);
    ip[11] = (uint8_t)c;
    return 14 + total;
}
static int build_ipv6(uint8_t *f, uint8_t next_hdr, const uint8_t *payload, int plen) {
    put_eth(f);
    f[12] = 0x86;
    f[13] = 0xdd;
    uint8_t *ip = f + 14;
    memset(ip, 0, 40);
    ip[0] = 0x60;
    ip[4] = (uint8_t)(plen >> 8);
    ip[5] = (uint8_t)plen;
    ip[6] = next_hdr;
    ip[7] = 64;
    memcpy(ip + 8, SRC6, 16);
    memcpy(ip + 24, DST6, 16);
    memcpy(ip + 40, payload, (size_t)plen);
    return 14 + 40 + plen;
}
static int send_frames(int fd, const struct sockaddr_ll *sa, const char *mode,
                       const char *ifn, int count) {
    int sent = 0;
    unsigned long long bytes = 0;
    for (int seq = 0; seq < count; seq++) {
        uint8_t buf[2048];
        int len = 0;
        if (!strcmp(mode, "udp4_dns")) {
            uint8_t dns[] = {
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0,
                7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
                0, 1, 0, 1,
            };
            uint8_t *l4 = buf + 34;
            uint16_t sp = 53000, dp = 53;
            l4[0] = sp >> 8; l4[1] = sp;
            l4[2] = dp >> 8; l4[3] = dp;
            int ulen = 8 + (int)sizeof(dns);
            l4[4] = ulen >> 8; l4[5] = ulen;
            l4[6] = l4[7] = 0;
            memcpy(l4 + 8, dns, sizeof(dns));
            len = build_ipv4(buf, 17, (uint16_t)(0x1400 + seq), 0x4000, ulen);
            uint16_t c = l4_checksum4(buf + 14, l4, ulen, 17);
            if (c == 0) c = 0xffff;
            l4[6] = c >> 8; l4[7] = c;
        } else if (!strcmp(mode, "udp4_iperf_full")) {
            int flen = 1500, ulen = flen - 14 - 20;
            uint8_t *l4 = buf + 34;
            uint16_t sp = 50000, dp = 5201;
            l4[0] = sp >> 8; l4[1] = sp;
            l4[2] = dp >> 8; l4[3] = dp;
            l4[4] = ulen >> 8; l4[5] = ulen;
            l4[6] = l4[7] = 0;
            for (int i = 8; i < ulen; i++) l4[i] = (uint8_t)(0x40 + (i & 0x3f));
            memcpy(l4 + 8, "T14UDPFULL", 10);
            len = build_ipv4(buf, 17, (uint16_t)(0x1410 + seq), 0x4000, ulen);
            uint16_t c = l4_checksum4(buf + 14, l4, ulen, 17);
            if (c == 0) c = 0xffff;
            l4[6] = c >> 8; l4[7] = c;
        } else if (!strcmp(mode, "frag4")) {
            int total_l4 = 8 + 2000;
            uint8_t l4big[2008];
            l4big[0] = 0xc3; l4big[1] = 0x50; // src 50000
            l4big[2] = 0x14; l4big[3] = 0x51; // dst 5201
            l4big[4] = total_l4 >> 8; l4big[5] = total_l4;
            l4big[6] = l4big[7] = 0;
            for (int i = 8; i < total_l4; i++) l4big[i] = (uint8_t)(0x61 + (i & 0x3f));
            int first = 1480, second = total_l4 - first;
            uint16_t id = (uint16_t)(0x4400 + seq);
            uint8_t *l4 = buf + 34;
            memcpy(l4, l4big, first);
            len = build_ipv4(buf, 17, id, 0x2000, first); // MF=1 offset=0
            if (sendto(fd, buf, (size_t)len, 0, (const void *)sa, sizeof(*sa)) < 0) return -1;
            bytes += (unsigned long long)len; sent++;
            usleep(5000);
            memcpy(l4, l4big + first, second);
            len = build_ipv4(buf, 17, id, (uint16_t)(first / 8), second); // MF=0 offset=185
        } else if (!strcmp(mode, "udp6")) {
            uint8_t l4[8 + 24];
            uint16_t sp = 50001, dp = 5353;
            int plen = (int)sizeof(l4);
            l4[0] = sp >> 8; l4[1] = sp;
            l4[2] = dp >> 8; l4[3] = dp;
            l4[4] = plen >> 8; l4[5] = plen;
            l4[6] = l4[7] = 0;
            for (int i = 8; i < plen; i++) l4[i] = (uint8_t)(0x30 + i);
            memcpy(l4 + 8, "T14UDP6", 7);
            uint16_t c = l4_checksum6(SRC6, DST6, l4, plen, 17);
            if (c == 0) c = 0xffff;
            l4[6] = c >> 8; l4[7] = c;
            len = build_ipv6(buf, 17, l4, plen);
        } else if (!strcmp(mode, "udp6_full")) {
            uint8_t l4[1446];
            uint16_t sp = 50001, dp = 5201;
            int plen = (int)sizeof(l4);
            l4[0] = sp >> 8; l4[1] = sp;
            l4[2] = dp >> 8; l4[3] = dp;
            l4[4] = plen >> 8; l4[5] = plen;
            l4[6] = l4[7] = 0;
            for (int i = 8; i < plen; i++) l4[i] = (uint8_t)(0x55 + (i & 0x3f));
            memcpy(l4 + 8, "T14UDP6FULL", 11);
            uint16_t c = l4_checksum6(SRC6, DST6, l4, plen, 17);
            if (c == 0) c = 0xffff;
            l4[6] = c >> 8; l4[7] = c;
            len = build_ipv6(buf, 17, l4, plen);
        } else if (!strcmp(mode, "icmp6_ping")) {
            uint8_t l4[8 + 32];
            memset(l4, 0, sizeof(l4));
            l4[0] = 128; l4[1] = 0; // Echo Request
            l4[4] = 0x14; l4[5] = 0x14; l4[6] = 0x00; l4[7] = (uint8_t)seq;
            for (int i = 8; i < (int)sizeof(l4); i++) l4[i] = (uint8_t)(0x70 + i);
            uint16_t c = l4_checksum6(SRC6, DST6, l4, sizeof(l4), 58);
            l4[2] = c >> 8; l4[3] = c;
            len = build_ipv6(buf, 58, l4, sizeof(l4));
        } else if (!strcmp(mode, "tcp6")) {
            uint8_t l4[20];
            memset(l4, 0, sizeof(l4));
            l4[0] = 0xc3; l4[1] = 0x50; // src 50000
            l4[2] = 0x00; l4[3] = 0x50; // dst 80
            l4[4] = 0x10; l4[5] = 0x00; l4[6] = 0x00; l4[7] = (uint8_t)seq;
            l4[12] = 0x50; l4[13] = 0x02; // data offset 5 + SYN
            l4[14] = 0x72; l4[15] = 0x10;
            uint16_t c = l4_checksum6(SRC6, DST6, l4, sizeof(l4), 6);
            l4[16] = c >> 8; l4[17] = c;
            len = build_ipv6(buf, 6, l4, sizeof(l4));
        } else if (!strcmp(mode, "frag6")) {
            int total_l4 = 8 + 2000;
            uint8_t l4big[2008];
            l4big[0] = 0xc3; l4big[1] = 0x51; // src 50001
            l4big[2] = 0x14; l4big[3] = 0x51; // dst 5201
            l4big[4] = (uint8_t)(total_l4 >> 8); l4big[5] = (uint8_t)total_l4;
            l4big[6] = l4big[7] = 0;
            for (int i = 8; i < total_l4; i++) l4big[i] = (uint8_t)(0x22 + (i & 0x3f));
            int first = 1432, second = total_l4 - first;
            uint8_t payload[8 + 2008];
            uint32_t id = 0x11223300u + (uint32_t)seq;
            uint16_t off_field = 0x0001; // offset 0, M=1
            payload[0] = 17; payload[1] = 0;
            payload[2] = off_field >> 8; payload[3] = (uint8_t)off_field;
            payload[4] = id >> 24; payload[5] = id >> 16; payload[6] = id >> 8; payload[7] = id;
            memcpy(payload + 8, l4big, first);
            len = build_ipv6(buf, 44, payload, 8 + first);
            if (sendto(fd, buf, (size_t)len, 0, (const void *)sa, sizeof(*sa)) < 0) return -1;
            bytes += (unsigned long long)len; sent++;
            usleep(5000);
            off_field = (uint16_t)((first / 8) << 3); // M=0, offset in 8-byte units
            payload[2] = off_field >> 8; payload[3] = (uint8_t)off_field;
            memcpy(payload + 8, l4big + first, second);
            len = build_ipv6(buf, 44, payload, 8 + second);
        } else {
            fprintf(stderr, "unknown mode %s\n", mode);
            return -2;
        }
        if (sendto(fd, buf, (size_t)len, 0, (const void *)sa, sizeof(*sa)) < 0) {
            fprintf(stderr, "sendto %s: %s\n", mode, strerror(errno));
            return -1;
        }
        bytes += (unsigned long long)len;
        sent++;
        usleep(20000);
    }
    printf("sent mode=%s count=%d bytes=%llu iface=%s\n", mode, sent, bytes, ifn);
    return sent;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <iface> <mode> <count>\n", argv[0]);
        return 2;
    }
    const char *ifn = argv[1];
    const char *mode = argv[2];
    int count = atoi(argv[3]);
    if (count < 1) count = 1;
    if (count > 100) count = 100;
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) { perror("socket"); return 1; }
    int ifindex = (int)if_nametoindex(ifn);
    if (!ifindex) { fprintf(stderr, "bad iface %s\n", ifn); return 2; }
    struct sockaddr_ll sa;
    memset(&sa, 0, sizeof(sa));
    sa.sll_family = AF_PACKET;
    sa.sll_protocol = htons(ETH_P_ALL);
    sa.sll_ifindex = ifindex;
    sa.sll_halen = 6;
    memcpy(sa.sll_addr, DST_MAC, 6);
    int r = send_frames(fd, &sa, mode, ifn, count);
    close(fd);
    return r < 0 ? 1 : 0;
}
