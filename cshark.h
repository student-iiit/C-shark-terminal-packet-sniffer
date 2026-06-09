#ifndef CSHARK_H
#define CSHARK_H

#include <pcap.h>
#include <stdint.h>

#define MAX_PACKET_SIZE 65536


void start_sniff(int filtered);       
void sigint_handler(int signo);       

#endif 
