#ifndef SESSION_H
#define SESSION_H

#include <pcap.h>
#include <stddef.h>

#define MAX_PACKETS 10000

extern struct pcap_pkthdr *session_packets[MAX_PACKETS];
extern const u_char *session_data[MAX_PACKETS];
extern size_t session_count;

void handle_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet);
void print_packet_summary(size_t id, struct pcap_pkthdr *pkt);
void inspect_packet(size_t id);
void free_session(void);

void session_init(void);
void inspect_session(void);

#endif
