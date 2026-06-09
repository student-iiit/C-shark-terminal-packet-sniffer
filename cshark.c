#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pcap.h>
#include <arpa/inet.h>
#include <signal.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <net/if_arp.h>
#include "cshark.h"
#include "packet.h"
#include "session.h"

#define MAX_IFACES 32

pcap_t *handle;
volatile int stop_sniff = 0;

void sigint_handler(int signo) {
    stop_sniff = 1;
    if (handle) pcap_breakloop(handle);
}

void start_sniff(int filtered) {
    char errbuf[PCAP_ERRBUF_SIZE];
    int choice;
    char iface_name[64];
    char filter_input[16];

    pcap_if_t *alldevs, *d;
    int i = 1;

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "Error finding devices: %s\n", errbuf);
        return;
    }

    printf("Available interfaces:\n");
    for (d = alldevs; d != NULL; d = d->next) {
        printf("%d. %s\n", i++, d->name);
    }
    printf("Select interface: "); scanf("%d", &choice);

    i = 1;
    for (d = alldevs; d != NULL; d = d->next, i++) {
        if (i == choice) {
            strcpy(iface_name, d->name);
            break;
        }
    }
    pcap_freealldevs(alldevs);

    handle = pcap_open_live(iface_name, BUFSIZ, 1, 1000, errbuf);
    if (!handle) {
        fprintf(stderr, "Could not open device %s: %s\n", iface_name, errbuf);
        return;
    }

    if (filtered) {
        printf("Enter filter (HTTP/HTTPS/DNS/ARP/TCP/UDP/ALL): ");
        scanf("%s", filter_input);

        if (strcmp(filter_input, "ALL") != 0) {
            struct bpf_program fp;
            char bpf_exp[64] = "";

            if (strcmp(filter_input, "HTTP") == 0) strcpy(bpf_exp, "tcp port 80");
            else if (strcmp(filter_input, "HTTPS") == 0) strcpy(bpf_exp, "tcp port 443");
            else if (strcmp(filter_input, "DNS") == 0) strcpy(bpf_exp, "udp port 53");
            else if (strcmp(filter_input, "ARP") == 0) strcpy(bpf_exp, "arp");
            else if (strcmp(filter_input, "TCP") == 0) strcpy(bpf_exp, "tcp");
            else if (strcmp(filter_input, "UDP") == 0) strcpy(bpf_exp, "udp");
            else strcpy(bpf_exp, "");

            if (pcap_compile(handle, &fp, bpf_exp, 0, PCAP_NETMASK_UNKNOWN) == -1) {
                fprintf(stderr, "Could not parse filter %s: %s\n", bpf_exp, pcap_geterr(handle));
            } else {
                pcap_setfilter(handle, &fp);
            }
        }
    }

    printf("Sniffing on %s... Press Ctrl+C to stop.\n", iface_name);
    signal(SIGINT, sigint_handler);

    session_init(); // initialize storage for this session

    pcap_loop(handle, 0, handle_packet, NULL);

    printf("\nSniffing stopped.\n");
    pcap_close(handle);
}

int main() {
    int choice;

    while (1) {
        printf("\n[C-Shark] Main Menu\n");
        printf("1. Start Sniffing (All Packets)\n");
        printf("2. Start Sniffing (With Filters)\n");
        printf("3. Inspect Last Session\n");
        printf("4. Exit C-Shark\n");
        printf("Enter choice: ");
        scanf("%d", &choice);

        if (choice == 1) start_sniff(0);
        else if (choice == 2) start_sniff(1);
        else if (choice == 3) inspect_session();
        else if (choice == 4) {
            free_session();
            printf("Exiting C-Shark.\n");
            break;
        } else printf("Invalid choice.\n");
    }

    return 0;
}
