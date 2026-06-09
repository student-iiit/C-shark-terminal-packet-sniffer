#include <stdio.h>
#include <arpa/inet.h>
#include "utils.h"
#include <string.h>

void print_hex_ascii_line(const u_char *payload, int len, int offset) {
    printf("%05d   ", offset);
    for (int i = 0; i < len; i++)
        printf("%02x ", payload[i]);
    for (int i = len; i < 16; i++)
        printf("   ");
    printf("  ");
    for (int i = 0; i < len; i++)
        printf("%c", (payload[i] >= 32 && payload[i] <= 126) ? payload[i] : '.');
    printf("\n");
}

void mac_address(const u_char *addr, char *str) {
    sprintf(str, "%02X:%02X:%02X:%02X:%02X:%02X",
            addr[0], addr[1], addr[2], addr[3], addr[4], addr[5]);
}

void ip_address(uint32_t ip, char *str) {
    struct in_addr addr;
    addr.s_addr = ip;
    strcpy(str, inet_ntoa(addr));
}
