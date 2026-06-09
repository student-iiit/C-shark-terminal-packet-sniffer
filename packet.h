#ifndef PACKET_H
#define PACKET_H

#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>

//void parse_ethernet(const u_char *data, int link_type);

void parse_ethernet_auto(const u_char *data, int len);
void parse_ipv4(const u_char *data);
void parse_ipv6(const u_char *data);
void parse_tcp(const u_char *data);
void parse_udp(const u_char *data);
void print_payload(const u_char *data, int length);

#endif
