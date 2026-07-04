#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include "myheader.h"

// HTTP 메시지 출력
void print_payload(const u_char *payload, int len)
{
    if (len <= 0) return;

    printf("    HTTP Message (%d bytes):\n    ", len);
    for (int i = 0; i < len; i++) {
        if (payload[i] >= 32 && payload[i] <= 126)
            printf("%c", payload[i]);
        else if (payload[i] == '\n')
            printf("\n    ");
        else if (payload[i] == '\r')
            continue;
        else
            printf(".");
    }
    printf("\n");
}

//패킷 도착 시 호출되는 콜백
void got_packet(u_char *args, const struct pcap_pkthdr *header,
                const u_char *packet)
{
    //1. Ethernet 헤더
    struct ethheader *eth = (struct ethheader *)packet;
    if (ntohs(eth->ether_type) != 0x0800) return;   //IPv4만 처리

    //2. IP 헤더 (Ethernet 14byte 뒤)
    struct ipheader *ip = (struct ipheader *)(packet + sizeof(struct ethheader));
    if (ip->iph_protocol != IPPROTO_TCP) return;     //TCP만, UDP 무시
    int ip_header_len = ip->iph_ihl * 4;             //IHL x4

    //3. TCP 헤더 (Ethernet + IP 헤더 뒤)
    struct tcpheader *tcp =
        (struct tcpheader *)(packet + sizeof(struct ethheader) + ip_header_len);
    int tcp_header_len = TH_OFF(tcp) * 4;

    printf("========================================\n");

    printf("[Ethernet Header]\n");
    printf("    Src MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
           eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
           eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);
    printf("    Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
           eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
           eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5]);

    printf("[IP Header]\n");
    printf("    Src IP: %s\n", inet_ntoa(ip->iph_sourceip));
    printf("    Dst IP: %s\n", inet_ntoa(ip->iph_destip));

    printf("[TCP Header]\n");
    printf("    Src Port: %d\n", ntohs(tcp->tcp_sport));
    printf("    Dst Port: %d\n", ntohs(tcp->tcp_dport));

    //payload 길이 = 전체 IP 길이 -IP 헤더 - TCP 헤더
    int payload_len = ntohs(ip->iph_len) - ip_header_len - tcp_header_len;
    const u_char *payload =
        packet + sizeof(struct ethheader) + ip_header_len + tcp_header_len;

    if (payload_len > 0)
        print_payload(payload, payload_len);
    else
        printf("    HTTP Message: (no data)\n");
}

int main()
{
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    char filter_exp[] = "tcp";        //TCP만 캡처
    bpf_u_int32 net = 0;

    handle = pcap_open_live("eth0", BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device: %s\n", errbuf);
        return 2;
    }
    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        fprintf(stderr, "compile error: %s\n", pcap_geterr(handle));
        return 2;
    }
    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "setfilter error: %s\n", pcap_geterr(handle));
        return 2;
    }

    pcap_loop(handle, -1, got_packet, NULL);

    pcap_freecode(&fp);
    pcap_close(handle);
    return 0;
}
