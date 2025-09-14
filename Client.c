#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/socket.h>

// Ethernet header
struct ethheader {
    u_char  ether_dhost[6];
    u_char  ether_shost[6];
    u_short ether_type;
};

// IP header
struct ipheader {
    unsigned char      iph_ihl:4, iph_ver:4;
    unsigned char      iph_tos;
    unsigned short int iph_len;
    unsigned short int iph_ident;
    unsigned short int iph_flag:3, iph_offset:13;
    unsigned char      iph_ttl;
    unsigned char      iph_protocol;
    unsigned short int iph_chksum;
    unsigned int       iph_sourceip;
    unsigned int       iph_destip;
};

// UDP header
struct udpheader {
    u_short udp_sport;
    u_short udp_dport;
    u_short udp_len;
    u_short udp_chksum;
};

void print_ip(unsigned int ip) {
    unsigned char bytes[4];
    bytes[0] = ip & 0xFF;
    bytes[1] = (ip >> 8) & 0xFF;
    bytes[2] = (ip >> 16) & 0xFF;
    bytes[3] = (ip >> 24) & 0xFF;
    printf("%d.%d.%d.%d", bytes[0], bytes[1], bytes[2], bytes[3]);
}

int query_id = 0;

struct context {
    int sock;
    struct sockaddr_in server_addr;
};

void packet_handler(u_char *user, const struct pcap_pkthdr *header, const u_char *packet) {
    struct context *ctx = (struct context*)user;
    const struct ethheader *eth = (struct ethheader *)packet;

    if (ntohs(eth->ether_type) == 0x0800) { // IPv4
        const struct ipheader *ip = (struct ipheader *)(packet + sizeof(struct ethheader));

        if (ip->iph_protocol == 17) { // UDP
            int ip_header_len = ip->iph_ihl * 4;
            const struct udpheader *udp = (struct udpheader *)((u_char *)ip + ip_header_len);
            int sport = ntohs(udp->udp_sport);
            int dport = ntohs(udp->udp_dport);

            if (sport == 53 || dport == 53) {
                printf("DNS packet: ");
                print_ip(ntohl(ip->iph_sourceip));
                printf(":%d -> ", sport);
                print_ip(ntohl(ip->iph_destip));
                printf(":%d\n", dport);

                // Build custom 8-byte header
                time_t t = time(NULL);
                struct tm *tm = localtime(&t);

                char custom_header[16];
                snprintf(custom_header, sizeof(custom_header), "%02d%02d%02d%02d",
                    tm->tm_hour, tm->tm_min, tm->tm_sec, query_id % 100);
                query_id++;

                // Build new packet: [8B header][original DNS packet]
                int ip_header_len = ip->iph_ihl * 4;
                const struct udpheader *udp = (struct udpheader *)((u_char *)ip + ip_header_len);
                int udp_header_len = 8;
                int dns_offset = sizeof(struct ethheader) + ip_header_len + udp_header_len;
                int dns_len = header->caplen - dns_offset;

                char *new_packet = malloc(8 + dns_len);
                memcpy(new_packet, custom_header, 8);
                memcpy(new_packet + 8, packet + dns_offset, dns_len);


                // Send to server
                sendto(ctx->sock, new_packet, 8 + dns_len, 0,
                       (struct sockaddr*)&ctx->server_addr, sizeof(ctx->server_addr));

                free(new_packet);
            }
        }
    }
}

int main() {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;

    // Open pcap file
    handle = pcap_open_offline("0.pcap", errbuf);
    if (!handle) {
        fprintf(stderr, "Couldn't open pcap file: %s\n", errbuf);
        return 1;
    }

    // Prepare UDP socket
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return 1;
    }

    struct context ctx;
    ctx.sock = sock;
    ctx.server_addr.sin_family = AF_INET;
    ctx.server_addr.sin_port = htons(9999); // your server port
    ctx.server_addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    // Start loop
    pcap_loop(handle, 0, packet_handler, (u_char*)&ctx);

    pcap_close(handle);
    close(sock);
    return 0;
}

