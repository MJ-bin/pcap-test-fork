#include <sys/types.h>
#include <pcap.h>
#include <stdbool.h>
#include <stdio.h>
#include <netinet/in_systm.h>
#include <libnet/libnet-macros.h>
#include <libnet/libnet-headers.h>
#include <arpa/inet.h>

typedef unsigned char u_char;

void usage() {
	printf("syntax: pcap-test <interface>\n");
	printf("sample: pcap-test wlan0\n");
}

typedef struct {
	char* dev_;
} Param;

Param param = {
	.dev_ = NULL
};

bool parse(Param* param, int argc, char* argv[]) {
	if (argc != 2) {
		usage();
		return false;
	}
	param->dev_ = argv[1];
	return true;
}

int main(int argc, char* argv[]) {
	if (!parse(&param, argc, argv))
		return -1;

	char errbuf[PCAP_ERRBUF_SIZE];

	// 네트워크 인터페이스를 열고 패킷 캡처 준비
	pcap_t* pcap = pcap_open_live(param.dev_, BUFSIZ, 1, 1000, errbuf);

	// 캡처 핸들 확인
	if (pcap == NULL) {
		fprintf(stderr, "pcap_open_live(%s) return null - %s\n", param.dev_, errbuf);
		return -1;
	}
	
	// 무한루프 캡처
	while (true) {
		struct pcap_pkthdr* header;				// 패킷 메타 정보 저장
		const u_char* packet;					// 패킷 바이트 데이터 저장
		struct libnet_ethernet_hdr* eth_hdr;	// 이더넷 헤더 구조체 포인터
		struct libnet_ipv4_hdr* ip_hdr;			// IP 헤더 구조체 포인터
		struct libnet_tcp_hdr* tcp_hdr;			// TCP 헤더 구조체 포인터
		u_int32_t src_ip, dst_ip;
		u_int16_t src_port, dst_port;

		// libpcap lib의 패킷 캡처 함수 호출
		int res = pcap_next_ex(
			pcap, 	// 캡처 핸들
			&header,// 패킷 메타 정보
			&packet	// 패킷 데이터의 시작주소, 즉, L2의 시작
		);

		//L2: MAC 주소 추출
		eth_hdr = (struct libnet_ethernet_hdr*)packet;
		u_int8_t dst_mac[6];
		u_int8_t src_mac[6];
		for (int i = 0; i < 6; i++) {
			dst_mac[i] = eth_hdr->ether_dhost[i];
			src_mac[i] = eth_hdr->ether_shost[i];
		}

		//L3: IPv4 주소 추출
		if (ntohs(eth_hdr->ether_type) == ETHERTYPE_IP) {
			ip_hdr = (struct libnet_ipv4_hdr*)(packet + sizeof(struct libnet_ethernet_hdr));
			src_ip = ntohl(ip_hdr->ip_src.s_addr); // little endian
			dst_ip = ntohl(ip_hdr->ip_dst.s_addr); // little endian
		}
		else {
			printf("Not IPv4 packet\n");
			continue;
		}

		//L4: TCP 포트 추출
		if (ip_hdr->ip_p == 6) {
			tcp_hdr = (struct libnet_tcp_hdr*)(packet + sizeof(struct libnet_ethernet_hdr) + sizeof(struct libnet_ipv4_hdr));
			dst_port = ntohs(tcp_hdr->th_dport); // little endian
			src_port = ntohs(tcp_hdr->th_sport); // little endian
		}
		else {
			printf("Not TCP packet\n");
			continue;
		}

		//L4: TCP payload 추출
		const u_char* payload = (const u_char*)(tcp_hdr + 1);	// tcp_hdr 의 타입 크기가 20B이므로 포인트 연산시 payload == (u_char*)tcp_hdr + 20B
		
		printf("+-------------------+-------------------+-----------------+-----------------+-------+-------+-----------------------------------------+\n");
  		printf("| %-17s | %-17s | %-15s | %-15s | %-5s | %-5s | %-39s |\n", "sMAC", "dMAC", "sIP", "dIP", "sPORT", "dPORT", "TCP_payload");
		printf("+-------------------+-------------------+-----------------+-----------------+-------+-------+-----------------------------------------+\n");

		printf("| %02x:%02x:%02x:%02x:%02x:%02x | "
         		"%02x:%02x:%02x:%02x:%02x:%02x | "
         		"%3u.%3u.%3u.%3u | "
         		"%3u.%3u.%3u.%3u | "
         		"%5u | "
			"%5u |",
         		(unsigned)src_mac[0], (unsigned)src_mac[1],
         		(unsigned)src_mac[2], (unsigned)src_mac[3],
		        (unsigned)src_mac[4], (unsigned)src_mac[5],

         		(unsigned)dst_mac[0], (unsigned)dst_mac[1],
         		(unsigned)dst_mac[2], (unsigned)dst_mac[3],
         		(unsigned)dst_mac[4], (unsigned)dst_mac[5],

         		(unsigned)((src_ip >> 24) & 0xFF),
         		(unsigned)((src_ip >> 16) & 0xFF),
         		(unsigned)((src_ip >> 8) & 0xFF),
         		(unsigned)(src_ip & 0xFF),

         		(unsigned)((dst_ip >> 24) & 0xFF),
         		(unsigned)((dst_ip >> 16) & 0xFF),
         		(unsigned)((dst_ip >> 8) & 0xFF),
         		(unsigned)(dst_ip & 0xFF),

        		(unsigned)src_port,
	        	(unsigned)dst_port
		);

		for (int i = 0; i < 20; i++) {
   		        printf("%02x", (unsigned)payload[i]);
  		}

		printf(" |\n");

		if (res == 0) continue;
		if (res == PCAP_ERROR || res == PCAP_ERROR_BREAK) {
			printf("pcap_next_ex return %d(%s)\n", res, pcap_geterr(pcap));
			break;
		}
		// printf("%u bytes captured\n", header->caplen);
	}

	pcap_close(pcap);
}

