#include "pcap_format.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <random>
#include <string>
#include <vector>

using namespace pcap_agg;

struct SynthFlow {
    uint8_t  ip_version;
    uint8_t  src_ip[16];
    uint8_t  dst_ip[16];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
};

static void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog << " -o <output.pcap> -n <num_packets> [-f <num_flows>] [--seed <seed>]\n";
}

int main(int argc, char* argv[]) {
    std::string out_path;
    uint64_t num_packets = 100000;
    uint32_t num_flows   = 5000;
    uint32_t seed        = 42;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if ((arg == "-o" || arg == "--output") && i + 1 < argc) {
            out_path = argv[++i];
        } else if ((arg == "-n" || arg == "--packets") && i + 1 < argc) {
            num_packets = std::stoull(argv[++i]);
        } else if ((arg == "-f" || arg == "--flows") && i + 1 < argc) {
            num_flows = static_cast<uint32_t>(std::stoul(argv[++i]));
        } else if (arg == "--seed" && i + 1 < argc) {
            seed = static_cast<uint32_t>(std::stoul(argv[++i]));
        } else if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else {
            print_usage(argv[0]);
            return 1;
        }
    }

    if (out_path.empty() || num_flows == 0) {
        print_usage(argv[0]);
        return 1;
    }

    std::mt19937_64 rng(seed);

    // Pre-generate flow templates
    const uint16_t common_ports[] = {80, 443, 53, 22, 8080, 3306, 5432, 25, 123, 5000};
    std::vector<SynthFlow> flows(num_flows);
    for (uint32_t i = 0; i < num_flows; ++i) {
        SynthFlow& fl = flows[i];
        std::memset(&fl, 0, sizeof(SynthFlow));

        uint64_t r = rng();
        fl.ip_version = (r % 100 < 85) ? 4 : 6;
        uint64_t rp = r % 100;
        if (rp < 70)      fl.protocol = PROTO_TCP;
        else if (rp < 95) fl.protocol = PROTO_UDP;
        else              fl.protocol = (fl.ip_version == 4) ? PROTO_ICMP : PROTO_ICMPV6;

        if (fl.ip_version == 4) {
            // 10.x.y.z and 192.168.y.z
            fl.src_ip[0] = 10;
            fl.src_ip[1] = static_cast<uint8_t>((rng() % 16));
            fl.src_ip[2] = static_cast<uint8_t>((rng() % 64));
            fl.src_ip[3] = static_cast<uint8_t>(1 + (rng() % 250));

            fl.dst_ip[0] = 192;
            fl.dst_ip[1] = 168;
            fl.dst_ip[2] = static_cast<uint8_t>((rng() % 16));
            fl.dst_ip[3] = static_cast<uint8_t>(1 + (rng() % 250));
        } else {
            // fd00::/8 lab prefix
            fl.src_ip[0] = 0xfd; fl.src_ip[1] = 0x00;
            fl.src_ip[14] = static_cast<uint8_t>(rng() % 16);
            fl.src_ip[15] = static_cast<uint8_t>(1 + (rng() % 250));

            fl.dst_ip[0] = 0xfd; fl.dst_ip[1] = 0x01;
            fl.dst_ip[14] = static_cast<uint8_t>(rng() % 16);
            fl.dst_ip[15] = static_cast<uint8_t>(1 + (rng() % 250));
        }

        if (fl.protocol == PROTO_TCP || fl.protocol == PROTO_UDP) {
            fl.src_port = static_cast<uint16_t>(1024 + (rng() % 64000));
            fl.dst_port = (rng() % 100 < 80)
                              ? common_ports[rng() % 10]
                              : static_cast<uint16_t>(1024 + (rng() % 64000));
        }
    }

    FILE* fp = std::fopen(out_path.c_str(), "wb");
    if (!fp) {
        std::perror(("Failed to open output PCAP: " + out_path).c_str());
        return 1;
    }

    std::vector<char> io_buf(4 * 1024 * 1024);
    std::setvbuf(fp, io_buf.data(), _IOFBF, io_buf.size());

    PcapGlobalHeader ghdr{};
    ghdr.magic_number  = PCAP_MAGIC_LE_US;
    ghdr.version_major = 2;
    ghdr.version_minor = 4;
    ghdr.thiszone      = 0;
    ghdr.sigfigs       = 0;
    ghdr.snaplen       = 65535;
    ghdr.network       = LINKTYPE_ETHERNET;
    std::fwrite(&ghdr, sizeof(PcapGlobalHeader), 1, fp);

    uint8_t pkt[1518];
    std::memset(pkt, 0xAB, sizeof(pkt));

    uint64_t base_ts_us = 1700000000ULL * 1000000ULL;
    const uint8_t tcp_flag_choices[] = {0x02, 0x12, 0x10, 0x18, 0x11, 0x04};

    for (uint64_t i = 0; i < num_packets; ++i) {
        // Skewed flow selection: 60% of packets hit top 10% of flows
        uint32_t fidx;
        if ((rng() % 100) < 60 && num_flows >= 10) {
            fidx = static_cast<uint32_t>(rng() % (num_flows / 10));
        } else {
            fidx = static_cast<uint32_t>(rng() % num_flows);
        }
        const SynthFlow& fl = flows[fidx];

        uint32_t payload_len = static_cast<uint32_t>(20 + (rng() % 1000));
        uint32_t offset = 0;

        auto* eth = reinterpret_cast<EthernetHeader*>(pkt);
        std::memset(eth->dst_mac, 0x11, 6);
        std::memset(eth->src_mac, 0x22, 6);
        eth->ethertype = htons(fl.ip_version == 4 ? ETHERTYPE_IPV4 : ETHERTYPE_IPV6);
        offset += sizeof(EthernetHeader);

        uint32_t l4_hdr_len = 8;
        if (fl.protocol == PROTO_TCP) l4_hdr_len = sizeof(TCPHeader);
        else if (fl.protocol == PROTO_UDP) l4_hdr_len = sizeof(UDPHeader);

        if (fl.ip_version == 4) {
            auto* ip4 = reinterpret_cast<IPv4Header*>(pkt + offset);
            std::memset(ip4, 0, sizeof(IPv4Header));
            ip4->ver_ihl   = 0x45;
            ip4->total_len = htons(static_cast<uint16_t>(sizeof(IPv4Header) + l4_hdr_len + payload_len));
            ip4->ttl       = 64;
            ip4->protocol  = fl.protocol;
            std::memcpy(&ip4->src_ip, fl.src_ip, 4);
            std::memcpy(&ip4->dst_ip, fl.dst_ip, 4);
            offset += sizeof(IPv4Header);
        } else {
            auto* ip6 = reinterpret_cast<IPv6Header*>(pkt + offset);
            std::memset(ip6, 0, sizeof(IPv6Header));
            ip6->ver_tc_fl   = htonl(0x60000000u);
            ip6->payload_len = htons(static_cast<uint16_t>(l4_hdr_len + payload_len));
            ip6->next_hdr    = fl.protocol;
            ip6->hop_limit   = 64;
            std::memcpy(ip6->src_ip, fl.src_ip, 16);
            std::memcpy(ip6->dst_ip, fl.dst_ip, 16);
            offset += sizeof(IPv6Header);
        }

        if (fl.protocol == PROTO_TCP) {
            auto* tcp = reinterpret_cast<TCPHeader*>(pkt + offset);
            std::memset(tcp, 0, sizeof(TCPHeader));
            tcp->src_port = htons(fl.src_port);
            tcp->dst_port = htons(fl.dst_port);
            tcp->data_offset_reserved = 0x50;
            tcp->flags = tcp_flag_choices[rng() % 6];
            offset += sizeof(TCPHeader);
        } else if (fl.protocol == PROTO_UDP) {
            auto* udp = reinterpret_cast<UDPHeader*>(pkt + offset);
            std::memset(udp, 0, sizeof(UDPHeader));
            udp->src_port = htons(fl.src_port);
            udp->dst_port = htons(fl.dst_port);
            udp->length   = htons(static_cast<uint16_t>(sizeof(UDPHeader) + payload_len));
            offset += sizeof(UDPHeader);
        } else {
            // Minimal 8-byte ICMP header
            std::memset(pkt + offset, 0, 8);
            pkt[offset] = 8; // Echo request
            offset += 8;
        }

        uint32_t total_pkt_len = offset + payload_len;
        if (total_pkt_len > sizeof(pkt)) total_pkt_len = sizeof(pkt);

        base_ts_us += 10 + (rng() % 500);
        PcapPacketHeader phdr{};
        phdr.ts_sec   = static_cast<uint32_t>(base_ts_us / 1000000ULL);
        phdr.ts_usec  = static_cast<uint32_t>(base_ts_us % 1000000ULL);
        phdr.incl_len = total_pkt_len;
        phdr.orig_len = total_pkt_len;

        std::fwrite(&phdr, sizeof(PcapPacketHeader), 1, fp);
        std::fwrite(pkt, 1, total_pkt_len, fp);
    }

    std::fclose(fp);
    std::cout << "Generated " << num_packets << " packets (" << num_flows << " flows) -> " << out_path << "\n";
    return 0;
}
