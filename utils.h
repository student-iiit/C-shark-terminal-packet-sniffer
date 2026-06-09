#ifndef UTILS_H
#define UTILS_H

void print_hex_ascii_line(const u_char *payload, int len, int offset);
void mac_address(const u_char *addr, char *str);
void ip_address(uint32_t ip, char *str);

#endif
