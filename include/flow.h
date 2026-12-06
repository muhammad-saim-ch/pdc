#ifndef FLOW_H
#define FLOW_H

#include <cstdint>
#include <cstring>
#include <string>
#include <arpa/inet.h>

namespace pcap_agg {

struct FlowKey {
    uint8_t  src_ip[16];
    uint8_t  dst_ip[16];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
    uint8_t  ip_version;

    FlowKey() {
        std::memset(this, 0, sizeof(FlowKey));
    }

    bool operator==(const FlowKey& other) const {
        return ip_version == other.ip_version &&
               protocol == other.protocol &&
               src_port == other.src_port &&
               dst_port == other.dst_port &&
               std::memcmp(src_ip, other.src_ip, 16) == 0 &&
               std::memcmp(dst_ip, other.dst_ip, 16) == 0;
    }

    bool operator<(const FlowKey& other) const {
        if (ip_version != other.ip_version) return ip_version < other.ip_version;
        int cmp_src = std::memcmp(src_ip, other.src_ip, 16);
        if (cmp_src != 0) return cmp_src < 0;
        int cmp_dst = std::memcmp(dst_ip, other.dst_ip, 16);
        if (cmp_dst != 0) return cmp_dst < 0;
        if (protocol != other.protocol) return protocol < other.protocol;
        if (src_port != other.src_port) return src_port < other.src_port;
        return dst_port < other.dst_port;
    }
};

struct FlowKeyHash {
    std::size_t operator()(const FlowKey& k) const noexcept {
        // 64-bit FNV-1a over the exact FlowKey fields (38 bytes)
        uint64_t h = 14695981039346656037ULL;
        auto mix = [&h](const uint8_t* data, std::size_t len) {
            for (std::size_t i = 0; i < len; ++i) {
                h ^= data[i];
                h *= 1099511628211ULL;
            }
        };
        mix(k.src_ip, 16);
        mix(k.dst_ip, 16);
        mix(reinterpret_cast<const uint8_t*>(&k.src_port), 2);
        mix(reinterpret_cast<const uint8_t*>(&k.dst_port), 2);
        mix(&k.protocol, 1);
        mix(&k.ip_version, 1);
        // Final avalanche
        h ^= h >> 33;
        h *= 0xff51afd7ed558ccdULL;
        h ^= h >> 33;
        return static_cast<std::size_t>(h);
    }
};

struct FlowStats {
    uint64_t packet_count = 0;
    uint64_t byte_count   = 0;
    uint64_t first_ts_ns  = 0;
    uint64_t last_ts_ns   = 0;
    uint8_t  tcp_flags    = 0;

    void update(uint64_t bytes, uint64_t ts_ns, uint8_t flags) {
        if (packet_count == 0) {
            first_ts_ns = ts_ns;
            last_ts_ns  = ts_ns;
        } else {
            if (ts_ns < first_ts_ns) first_ts_ns = ts_ns;
            if (ts_ns > last_ts_ns)  last_ts_ns  = ts_ns;
        }
        packet_count += 1;
        byte_count   += bytes;
        tcp_flags    |= flags;
    }

    void merge(const FlowStats& other) {
        if (other.packet_count == 0) return;
        if (packet_count == 0) {
            *this = other;
            return;
        }
        packet_count += other.packet_count;
        byte_count   += other.byte_count;
        if (other.first_ts_ns < first_ts_ns) first_ts_ns = other.first_ts_ns;
        if (other.last_ts_ns  > last_ts_ns)  last_ts_ns  = other.last_ts_ns;
        tcp_flags    |= other.tcp_flags;
    }
};

inline std::string ip_to_string(const uint8_t ip[16], uint8_t ip_version) {
    char buf[INET6_ADDRSTRLEN] = {0};
    if (ip_version == 4) {
        inet_ntop(AF_INET, ip, buf, sizeof(buf));
    } else if (ip_version == 6) {
        inet_ntop(AF_INET6, ip, buf, sizeof(buf));
    }
    return std::string(buf);
}

inline std::string protocol_to_string(uint8_t proto) {
    switch (proto) {
        case 1:  return "ICMP";
        case 6:  return "TCP";
        case 17: return "UDP";
        case 58: return "ICMPv6";
        default: return std::to_string(proto);
    }
}

inline std::string tcp_flags_to_string(uint8_t flags) {
    if (flags == 0) return "-";
    std::string s;
    if (flags & 0x01) s += "F"; // FIN
    if (flags & 0x02) s += "S"; // SYN
    if (flags & 0x04) s += "R"; // RST
    if (flags & 0x08) s += "P"; // PSH
    if (flags & 0x10) s += "A"; // ACK
    if (flags & 0x20) s += "U"; // URG
    if (flags & 0x40) s += "E"; // ECE
    if (flags & 0x80) s += "C"; // CWR
    return s;
}

} // namespace pcap_agg

#endif // FLOW_H
