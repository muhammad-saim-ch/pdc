#ifndef PACKET_PARSER_H
#define PACKET_PARSER_H

#include "pcap_format.h"
#include "flow.h"
#include <cstdint>
#include <cstring>

namespace pcap_agg {

inline bool parse_packet(const uint8_t* data,
                         uint32_t caplen,
                         uint32_t link_type,
                         FlowKey& out_key,
                         uint8_t& out_tcp_flags) {
    uint32_t offset = 0;
    uint16_t ethertype = 0;

    if (link_type == LINKTYPE_ETHERNET) {
        if (caplen < sizeof(EthernetHeader)) return false;
        const auto* eth = reinterpret_cast<const EthernetHeader*>(data);
        ethertype = ntohs(eth->ethertype);
        offset = sizeof(EthernetHeader);

        // Handle 802.1Q / 802.1ad VLAN tags (up to 4 stacked tags)
        int vlan_depth = 0;
        while ((ethertype == ETHERTYPE_VLAN || ethertype == ETHERTYPE_QINQ) && vlan_depth < 4) {
            if (offset + sizeof(VlanTag) > caplen) return false;
            const auto* vlan = reinterpret_cast<const VlanTag*>(data + offset);
            ethertype = ntohs(vlan->ethertype);
            offset += sizeof(VlanTag);
            ++vlan_depth;
        }
    } else if (link_type == LINKTYPE_LINUX_SLL) {
        if (caplen < 16) return false;
        std::memcpy(&ethertype, data + 14, 2);
        ethertype = ntohs(ethertype);
        offset = 16;
    } else {
        return false;
    }

    out_key = FlowKey{};
    out_tcp_flags = 0;
    uint8_t proto = 0;

    if (ethertype == ETHERTYPE_IPV4) {
        if (offset + sizeof(IPv4Header) > caplen) return false;
        const auto* ip4 = reinterpret_cast<const IPv4Header*>(data + offset);
        uint8_t version = (ip4->ver_ihl >> 4) & 0x0F;
        uint8_t ihl = (ip4->ver_ihl & 0x0F) * 4;
        if (version != 4 || ihl < 20 || offset + ihl > caplen) return false;

        out_key.ip_version = 4;
        std::memcpy(out_key.src_ip, &ip4->src_ip, 4);
        std::memcpy(out_key.dst_ip, &ip4->dst_ip, 4);
        proto = ip4->protocol;
        out_key.protocol = proto;
        offset += ihl;
    } else if (ethertype == ETHERTYPE_IPV6) {
        if (offset + sizeof(IPv6Header) > caplen) return false;
        const auto* ip6 = reinterpret_cast<const IPv6Header*>(data + offset);
        uint8_t version = (ntohl(ip6->ver_tc_fl) >> 28) & 0x0F;
        if (version != 6) return false;

        out_key.ip_version = 6;
        std::memcpy(out_key.src_ip, ip6->src_ip, 16);
        std::memcpy(out_key.dst_ip, ip6->dst_ip, 16);
        proto = ip6->next_hdr;
        offset += sizeof(IPv6Header);

        // Walk IPv6 extension headers (bounded)
        int ext_count = 0;
        while (ext_count < 8 &&
               (proto == IPV6_EXT_HOP_BY_HOP || proto == IPV6_EXT_ROUTING ||
                proto == IPV6_EXT_FRAGMENT || proto == IPV6_EXT_AH ||
                proto == IPV6_EXT_DST_OPTS)) {
            if (proto == IPV6_EXT_FRAGMENT) {
                if (offset + 8 > caplen) return false;
                proto = data[offset];
                offset += 8;
            } else if (proto == IPV6_EXT_AH) {
                if (offset + 2 > caplen) return false;
                uint8_t next_h = data[offset];
                uint32_t len = (static_cast<uint32_t>(data[offset + 1]) + 2) * 4;
                if (offset + len > caplen) return false;
                proto = next_h;
                offset += len;
            } else {
                if (offset + 2 > caplen) return false;
                uint8_t next_h = data[offset];
                uint32_t len = (static_cast<uint32_t>(data[offset + 1]) + 1) * 8;
                if (offset + len > caplen) return false;
                proto = next_h;
                offset += len;
            }
            ++ext_count;
        }
        out_key.protocol = proto;
    } else {
        // Non-IP traffic (e.g., ARP)
        return false;
    }

    // Parse transport layer ports / flags
    if (proto == PROTO_TCP) {
        if (offset + 14 <= caplen) {
            const auto* tcp = reinterpret_cast<const TCPHeader*>(data + offset);
            out_key.src_port = ntohs(tcp->src_port);
            out_key.dst_port = ntohs(tcp->dst_port);
            out_tcp_flags = tcp->flags;
        }
    } else if (proto == PROTO_UDP) {
        if (offset + sizeof(UDPHeader) <= caplen) {
            const auto* udp = reinterpret_cast<const UDPHeader*>(data + offset);
            out_key.src_port = ntohs(udp->src_port);
            out_key.dst_port = ntohs(udp->dst_port);
        }
    }
    // For ICMP, ICMPv6, or other protocols, ports remain 0.

    return true;
}

} // namespace pcap_agg

#endif // PACKET_PARSER_H
