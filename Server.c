#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>   // socket, bind, recvfrom
#include <netinet/in.h>   // sockaddr_in, htons, INADDR_ANY

// Pool of IP addresses
const char *ip_pool[15] = {
    "192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5",
    "192.168.1.6", "192.168.1.7", "192.168.1.8", "192.168.1.9", "192.168.1.10",
    "192.168.1.11", "192.168.1.12", "192.168.1.13", "192.168.1.14", "192.168.1.15"
};

// Custom htons implementation (swap bytes if little-endian)
unsigned short my_htons(unsigned short x) {
    return (x >> 8) | (x << 8);
}

// Select IP based on timestamp + ID rules
const char* select_ip(const char *header) {
    char hh_str[3] = {header[0], header[1], '\0'};
    char id_str[3] = {header[6], header[7], '\0'};

    int hour = atoi(hh_str);
    int id   = atoi(id_str);
    int pool_start = 0;

    if (hour >= 4 && hour <= 11) {
        pool_start = 0;   // Morning
    } else if (hour >= 12 && hour <= 19) {
        pool_start = 5;   // Afternoon
    } else {
        pool_start = 10;  // Night
    }

    int index = pool_start + (id % 5);
    return ip_pool[index];
}

// Parse domain name from DNS query
void parse_domain_name(const unsigned char *dns_start, char *out, int out_size) {
    const unsigned char *ptr = dns_start + 12; // skip DNS header
    int pos = 0;

    while (*ptr != 0) {
        int len = *ptr++;
        for (int i = 0; i < len; i++) {
            if (pos < out_size - 1) {
                out[pos++] = *ptr++;
            }
        }
        if (pos < out_size - 1) {
            out[pos++] = '.';
        }
    }
    out[pos - 1] = '\0'; // replace last dot with null terminator
}

int main() {
    int sock;
    char domain[256];
    struct sockaddr_in server_addr, client_addr;
    socklen_t addr_len = sizeof(client_addr);
    char buffer[2048];

    // Create UDP socket
    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        exit(1);
    }

    // Configure server address
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = my_htons(9999);   // our custom htons

    // Bind
    if (bind(sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("bind");
        close(sock);
        exit(1);
    }

    printf("Server running... waiting for packets\n");

    while (1) {
        int len = recvfrom(sock, buffer, sizeof(buffer), 0,
                           (struct sockaddr *)&client_addr, &addr_len);
        if (len < 8) continue; // malformed packet

        // Extract custom header (first 8 bytes)
        char header[9];
        memcpy(header, buffer, 8);
        header[8] = '\0';

        // Select IP
        const char *resolved_ip = select_ip(header);
        parse_domain_name((unsigned char*)(buffer + 8), domain, sizeof(domain));

        printf("Custom header: %s | Domain: %s | Resolved IP: %s\n",
               header, domain, resolved_ip);
    }

    close(sock);
    return 0;
}
