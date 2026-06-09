#include <stdio.h>
#include <arpa/inet.h>
#include "packet.h"
#include "utils.h"
#include <pcap/dlt.h>

// void parse_ethernet(const u_char *data) {
//     struct ether_header *eth = (struct ether_header *)data;
//     char src[18], dst[18];
//     mac_address(eth->ether_shost, src);
//     mac_address(eth->ether_dhost, dst);
//     printf("L2 (Ethernet): Src MAC: %s | Dst MAC: %s | ", src, dst);

//     switch (ntohs(eth->ether_type)) {
//         case ETHERTYPE_IP: printf("EtherType: IPv4 (0x0800)\n"); break;
//         case ETHERTYPE_IPV6: printf("EtherType: IPv6 (0x86DD)\n"); break;
//         case ETHERTYPE_ARP: printf("EtherType: ARP (0x0806)\n"); break;
//         default: printf("EtherType: Unknown (0x%04x)\n", ntohs(eth->ether_type));
//     }
// }


int looks_like_ethernet(const u_char *data, int len) {
    if (len < sizeof(struct ether_header)) return 0;

    const struct ether_header *eth = (const struct ether_header *)data;
    unsigned short etype = ntohs(eth->ether_type);

    
    if (etype < 0x0600) return 0; 

    
    int all_zero_src = 1, all_zero_dst = 1;
    for (int i = 0; i < 6; i++) {
        if (eth->ether_shost[i] != 0) all_zero_src = 0;
        if (eth->ether_dhost[i] != 0) all_zero_dst = 0;
    }

    return !(all_zero_src && all_zero_dst);
}

void parse_ethernet_auto(const u_char *data, int len) {
    if (!looks_like_ethernet(data, len)) {
        printf("Not an Ethernet frame. Possibly raw IP or another link type.\n");
        return;
    }

    const struct ether_header *eth = (const struct ether_header *)data;
    char src[18], dst[18];
    mac_address(eth->ether_shost, src);
    mac_address(eth->ether_dhost, dst);

    printf("L2 (Ethernet): Src MAC: %s | Dst MAC: %s | ", src, dst);

    switch (ntohs(eth->ether_type)) {
        case ETHERTYPE_IP: printf("EtherType: IPv4 (0x0800)\n"); break;
        case ETHERTYPE_IPV6: printf("EtherType: IPv6 (0x86DD)\n"); break;
        case ETHERTYPE_ARP: printf("EtherType: ARP (0x0806)\n"); break;
        default: printf("EtherType: Unknown (0x%04x)\n", ntohs(eth->ether_type));
    }
}

void parse_ipv4(const u_char *data) {
    struct ip *ip_hdr = (struct ip *)data;
    char src[16], dst[16];
    ip_address(ip_hdr->ip_src.s_addr, src);
    ip_address(ip_hdr->ip_dst.s_addr, dst);
    printf("L3 (IPv4): Src IP: %s | Dst IP: %s | Protocol: %d | TTL: %d\n",
           src, dst, ip_hdr->ip_p, ip_hdr->ip_ttl);
}

void parse_ipv6(const u_char *data) {
    struct ip6_hdr *ip6 = (struct ip6_hdr *)data;
    char src[40], dst[40];
    inet_ntop(AF_INET6, &ip6->ip6_src, src, sizeof(src));
    inet_ntop(AF_INET6, &ip6->ip6_dst, dst, sizeof(dst));
    printf("L3 (IPv6): Src IP: %s | Dst IP: %s | Next Header: %d | Hop Limit: %d\n",
           src, dst, ip6->ip6_nxt, ip6->ip6_hlim);
}

void parse_tcp(const u_char *data) {
    struct tcphdr *tcp = (struct tcphdr *)data;
    printf("L4 (TCP): Src Port: %d | Dst Port: %d | Seq: %u | Ack: %u | Flags: %x | Window: %d\n",
           ntohs(tcp->source), ntohs(tcp->dest), ntohl(tcp->seq), ntohl(tcp->ack_seq),
           tcp->th_flags, ntohs(tcp->window));
}

void parse_udp(const u_char *data) {
    struct udphdr *udp = (struct udphdr *)data;
    printf("L4 (UDP): Src Port: %d | Dst Port: %d | Length: %d\n",
           ntohs(udp->source), ntohs(udp->dest), ntohs(udp->len));
}

void print_payload(const u_char *data, int length) {
    printf("Payload (%d bytes):\n", length);
    for (int i = 0; i < length; i += 16)
        print_hex_ascii_line(data + i, (length - i < 16) ? length - i : 16, i);
}
