#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "session.h"
#include "packet.h"

struct pcap_pkthdr *session_packets[MAX_PACKETS];
const u_char *session_data[MAX_PACKETS];
size_t session_count = 0;

void handle_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    if (session_count >= MAX_PACKETS) return;

    struct pcap_pkthdr *hdr_copy = malloc(sizeof(struct pcap_pkthdr));
    *hdr_copy = *header;
    session_packets[session_count] = hdr_copy;

    u_char *data_copy = malloc(header->caplen);
    memcpy(data_copy, packet, header->caplen);
    session_data[session_count] = data_copy;

    printf("\nCaptured Packet #%zu | Length: %d bytes\n", session_count + 1, header->len);
    parse_ethernet_auto(packet, header->caplen);

    // Detect IP version
    uint16_t eth_type = ntohs(((struct ether_header *)packet)->ether_type);
    if (eth_type == ETHERTYPE_IP) parse_ipv4(packet + sizeof(struct ether_header));
    else if (eth_type == ETHERTYPE_IPV6) parse_ipv6(packet + sizeof(struct ether_header));

    print_payload(packet, (header->caplen < 64) ? header->caplen : 64);
    session_count++;
}

void print_packet_summary(size_t id, struct pcap_pkthdr *pkt) {
    printf("Packet #%zu | Timestamp: %.6f | Length: %d bytes\n",
           id + 1,
           pkt->ts.tv_sec + pkt->ts.tv_usec / 1e6,
           pkt->len);
}

void inspect_packet(size_t id) {
    if (id >= session_count) { printf("Invalid Packet ID\n"); return; }
    struct pcap_pkthdr *pkt = session_packets[id];
    const u_char *data = session_data[id];

    printf("Hex Dump for Packet #%zu:\n", id + 1);
    print_payload(data, pkt->caplen);

    parse_ethernet_auto(data, pkt->caplen);
    uint16_t eth_type = ntohs(((struct ether_header *)data)->ether_type);
    if (eth_type == ETHERTYPE_IP)
        parse_ipv4(data + sizeof(struct ether_header));
    else if (eth_type == ETHERTYPE_IPV6)
        parse_ipv6(data + sizeof(struct ether_header));
}

void free_session(void) {
    for (size_t i = 0; i < session_count; i++) {
        free(session_packets[i]);
        free((u_char *)session_data[i]);
    }
    session_count = 0;
}

void session_init(void) {
    free_session();   
    printf("[Session] Initialized storage for new session.\n");
}


void inspect_session(void) {
    if (session_count == 0) {
        printf("[Session] No packets captured yet.\n");
        return;
    }

    printf("[Session] Last session had %zu packets:\n", session_count);
    for (size_t i = 0; i < session_count; i++) {
        print_packet_summary(i, session_packets[i]);
    }

    size_t id;
    printf("Enter Packet ID to inspect: ");
    scanf("%zu", &id);
    if (id == 0 || id > session_count) {
        printf("Invalid Packet ID\n");
        return;
    }
    inspect_packet(id - 1);
}
