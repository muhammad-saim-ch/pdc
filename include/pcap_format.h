#ifndef PCAP_FORMAT_H
#define PCAP_FORMAT_H

#include <cstdint>

#ifdef _WIN32
#include <winsock2.h>
#else
#include <arpa/inet.h>
#endif

namespace pcap_agg {

// PCAP magic numbers
constexpr uint32_t PCAP_MAGIC_LE_US = 0xa1b2c3d4;
constexpr uint32_t PCAP_MAGIC_BE_US = 0xd4c3b2a1;
constexpr uint32_t PCAP_MAGIC_LE_NS = 0xa1b23c4d;
constexpr uint32_t PCAP_MAGIC_BE_NS = 0x4d3cb2a1;

// Link-layer types
constexpr uint32_t LINKTYPE_ETHERNET = 1;
constexpr uint32_t LINKTYPE_LINUX_SLL = 113;

// EtherTypes
constexpr uint16_t ETHERTYPE_IPV4 = 0x0800;
constexpr uint16_t ETHERTYPE_IPV6 = 0x86DD;
constexpr uint16_t ETHERTYPE_VLAN = 0x8100;
constexpr uint16_t ETHERTYPE_QINQ = 0x88A8;

// IP protocols
constexpr uint8_t PROTO_ICMP   = 1;
constexpr uint8_t PROTO_TCP    = 6;
constexpr uint8_t PROTO_UDP    = 17;
constexpr uint8_t PROTO_ICMPV6 = 58;

// IPv6 extension header numbers
constexpr uint8_t IPV6_EXT_HOP_BY_HOP = 0;
constexpr uint8_t IPV6_EXT_ROUTING    = 43;
constexpr uint8_t IPV6_EXT_FRAGMENT   = 44;
constexpr uint8_t IPV6_EXT_AH         = 51;
constexpr uint8_t IPV6_EXT_DST_OPTS   = 60;
constexpr uint8_t IPV6_NO_NEXT_HDR    = 59;

#pragma pack(push, 1)

struct PcapGlobalHeader {
    uint32_t magic_number;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
};

struct PcapPacketHeader {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
};

struct EthernetHeader {
    uint8_t  dst_mac[6];
    uint8_t  src_mac[6];
    uint16_t ethertype;
};

struct VlanTag {
    uint16_t tci;
    uint16_t ethertype;
};

struct IPv4Header {
    uint8_t  ver_ihl;
    uint8_t  tos;
    uint16_t total_len;
    uint16_t id;
    uint16_t flags_frag;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dst_ip;
};

struct IPv6Header {
    uint32_t ver_tc_fl;
    uint16_t payload_len;
    uint8_t  next_hdr;
    uint8_t  hop_limit;
    uint8_t  src_ip[16];
    uint8_t  dst_ip[16];
};

struct TCPHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint8_t  data_offset_reserved;
    uint8_t  flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent_ptr;
};

struct UDPHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
};

#pragma pack(pop)

inline uint16_t bswap16(uint16_t v) {
    return static_cast<uint16_t>((v >> 8) | (v << 8));
}

inline uint32_t bswap32(uint32_t v) {
    return ((v & 0x000000FFu) << 24) |
           ((v & 0x0000FF00u) << 8)  |
           ((v & 0x00FF0000u) >> 8)  |
           ((v & 0xFF000000u) >> 24);
}

} // namespace pcap_agg

#endif // PCAP_FORMAT_H
