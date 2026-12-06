#include "pcap_format.h"
#include "flow.h"
#include "packet_parser.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <string>
#include <unordered_map>
#include <vector>

using namespace pcap_agg;

struct IpAddrKey {
    uint8_t ip[16];
    uint8_t ip_version;

    IpAddrKey() { std::memset(this, 0, sizeof(IpAddrKey)); }

    bool operator==(const IpAddrKey& o) const {
        return ip_version == o.ip_version && std::memcmp(ip, o.ip, 16) == 0;
    }
};

struct IpAddrKeyHash {
    std::size_t operator()(const IpAddrKey& k) const noexcept {
        uint64_t h = 14695981039346656037ULL;
        for (int i = 0; i < 16; ++i) {
            h ^= k.ip[i];
            h *= 1099511628211ULL;
        }
        h ^= k.ip_version;
        h *= 1099511628211ULL;
        return static_cast<std::size_t>(h);
    }
};

struct AggStats {
    uint64_t packets = 0;
    uint64_t bytes   = 0;
};

static void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog << " -i <input.pcap> [-o <output.csv>] [--top <N>] [--quiet]\n";
}

static std::string format_ts(uint64_t ts_ns) {
    uint64_t sec  = ts_ns / 1000000000ULL;
    uint64_t usec = (ts_ns % 1000000000ULL) / 1000ULL;
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%llu.%06llu",
                  static_cast<unsigned long long>(sec),
                  static_cast<unsigned long long>(usec));
    return std::string(buf);
}

int main(int argc, char* argv[]) {
    std::string input_path;
    std::string output_csv;
    std::size_t top_n = 10;
    bool quiet = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if ((arg == "-i" || arg == "--input") && i + 1 < argc) {
            input_path = argv[++i];
        } else if ((arg == "-o" || arg == "--output") && i + 1 < argc) {
            output_csv = argv[++i];
        } else if (arg == "--top" && i + 1 < argc) {
            top_n = static_cast<std::size_t>(std::stoul(argv[++i]));
        } else if (arg == "--quiet" || arg == "-q") {
            quiet = true;
        } else if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else {
            std::cerr << "Unknown argument: " << arg << "\n";
            print_usage(argv[0]);
            return 1;
        }
    }

    if (input_path.empty()) {
        print_usage(argv[0]);
        return 1;
    }

    auto t_total_start = std::chrono::steady_clock::now();

    FILE* fp = std::fopen(input_path.c_str(), "rb");
    if (!fp) {
        std::perror(("Failed to open input PCAP: " + input_path).c_str());
        return 1;
    }

    // 4 MiB I/O buffer to minimize syscall overhead
    constexpr std::size_t IO_BUF_SIZE = 4 * 1024 * 1024;
    std::vector<char> io_buf(IO_BUF_SIZE);
    std::setvbuf(fp, io_buf.data(), _IOFBF, IO_BUF_SIZE);

    // Determine file size
    std::fseek(fp, 0, SEEK_END);
    uint64_t file_size = static_cast<uint64_t>(ftell(fp));
    std::fseek(fp, 0, SEEK_SET);

    PcapGlobalHeader ghdr{};
    if (std::fread(&ghdr, sizeof(PcapGlobalHeader), 1, fp) != 1) {
        std::cerr << "Error: Failed to read PCAP global header.\n";
        std::fclose(fp);
        return 1;
    }

    bool swap_endian = false;
    bool is_ns = false;
    if (ghdr.magic_number == PCAP_MAGIC_LE_US) {
        swap_endian = false; is_ns = false;
    } else if (ghdr.magic_number == PCAP_MAGIC_BE_US) {
        swap_endian = true;  is_ns = false;
    } else if (ghdr.magic_number == PCAP_MAGIC_LE_NS) {
        swap_endian = false; is_ns = true;
    } else if (ghdr.magic_number == PCAP_MAGIC_BE_NS) {
        swap_endian = true;  is_ns = true;
    } else {
        std::cerr << "Error: Unsupported PCAP magic number: 0x"
                  << std::hex << ghdr.magic_number << std::dec << "\n";
        std::fclose(fp);
        return 1;
    }

    uint32_t snaplen = swap_endian ? bswap32(ghdr.snaplen) : ghdr.snaplen;
    uint32_t link_type = swap_endian ? bswap32(ghdr.network) : ghdr.network;
    if (snaplen == 0 || snaplen > 16 * 1024 * 1024) {
        snaplen = 65535;
    }

    std::unordered_map<FlowKey, FlowStats, FlowKeyHash> flow_table;
    flow_table.reserve(65536);

    std::vector<uint8_t> pkt_buf(snaplen);

    uint64_t total_packets = 0;
    uint64_t ip_packets    = 0;
    uint64_t non_ip_pkts   = 0;
    uint64_t total_bytes   = 0;

    auto t_parse_start = std::chrono::steady_clock::now();

    PcapPacketHeader phdr{};
    while (std::fread(&phdr, sizeof(PcapPacketHeader), 1, fp) == 1) {
        uint32_t ts_sec   = swap_endian ? bswap32(phdr.ts_sec)   : phdr.ts_sec;
        uint32_t ts_sub   = swap_endian ? bswap32(phdr.ts_usec)  : phdr.ts_usec;
        uint32_t incl_len = swap_endian ? bswap32(phdr.incl_len) : phdr.incl_len;
        uint32_t orig_len = swap_endian ? bswap32(phdr.orig_len) : phdr.orig_len;

        if (incl_len > pkt_buf.size()) {
            if (incl_len > 16 * 1024 * 1024) {
                std::cerr << "Error: Corrupt packet incl_len=" << incl_len << "\n";
                break;
            }
            pkt_buf.resize(incl_len);
        }

        if (incl_len > 0 && std::fread(pkt_buf.data(), 1, incl_len, fp) != incl_len) {
            // Truncated packet at EOF
            break;
        }

        ++total_packets;
        total_bytes += orig_len;

        uint64_t ts_ns = static_cast<uint64_t>(ts_sec) * 1000000000ULL +
                         (is_ns ? static_cast<uint64_t>(ts_sub)
                                : static_cast<uint64_t>(ts_sub) * 1000ULL);

        FlowKey key;
        uint8_t tcp_flags = 0;
        if (parse_packet(pkt_buf.data(), incl_len, link_type, key, tcp_flags)) {
            ++ip_packets;
            flow_table[key].update(orig_len, ts_ns, tcp_flags);
        } else {
            ++non_ip_pkts;
        }
    }

    std::fclose(fp);
    auto t_parse_end = std::chrono::steady_clock::now();

    // Post-processing: summary statistics + optional CSV export
    auto t_summary_start = std::chrono::steady_clock::now();

    std::unordered_map<uint8_t, AggStats> proto_stats;
    std::unordered_map<IpAddrKey, AggStats, IpAddrKeyHash> talker_stats;
    std::unordered_map<uint16_t, AggStats> port_stats;

    for (const auto& kv : flow_table) {
        const FlowKey& k = kv.first;
        const FlowStats& s = kv.second;

        proto_stats[k.protocol].packets += s.packet_count;
        proto_stats[k.protocol].bytes   += s.byte_count;

        IpAddrKey src_k;
        std::memcpy(src_k.ip, k.src_ip, 16);
        src_k.ip_version = k.ip_version;
        talker_stats[src_k].packets += s.packet_count;
        talker_stats[src_k].bytes   += s.byte_count;

        if (k.protocol == PROTO_TCP || k.protocol == PROTO_UDP) {
            port_stats[k.dst_port].packets += s.packet_count;
            port_stats[k.dst_port].bytes   += s.byte_count;
        }
    }

    if (!output_csv.empty()) {
        std::vector<std::pair<FlowKey, FlowStats>> sorted_flows;
        sorted_flows.reserve(flow_table.size());
        for (const auto& kv : flow_table) {
            sorted_flows.emplace_back(kv.first, kv.second);
        }
        std::sort(sorted_flows.begin(), sorted_flows.end(),
                  [](const auto& a, const auto& b) { return a.first < b.first; });

        FILE* csv_fp = std::fopen(output_csv.c_str(), "w");
        if (!csv_fp) {
            std::perror(("Failed to open output CSV: " + output_csv).c_str());
            return 1;
        }
        std::vector<char> csv_buf(1024 * 1024);
        std::setvbuf(csv_fp, csv_buf.data(), _IOFBF, csv_buf.size());

        std::fprintf(csv_fp, "src_ip,dst_ip,src_port,dst_port,protocol,packets,bytes,first_ts,last_ts,tcp_flags\n");
        for (const auto& item : sorted_flows) {
            const FlowKey& k = item.first;
            const FlowStats& s = item.second;
            std::fprintf(csv_fp, "%s,%s,%u,%u,%s,%llu,%llu,%s,%s,%s\n",
                         ip_to_string(k.src_ip, k.ip_version).c_str(),
                         ip_to_string(k.dst_ip, k.ip_version).c_str(),
                         k.src_port,
                         k.dst_port,
                         protocol_to_string(k.protocol).c_str(),
                         static_cast<unsigned long long>(s.packet_count),
                         static_cast<unsigned long long>(s.byte_count),
                         format_ts(s.first_ts_ns).c_str(),
                         format_ts(s.last_ts_ns).c_str(),
                         tcp_flags_to_string(s.tcp_flags).c_str());
        }
        std::fclose(csv_fp);
    }

    auto t_summary_end = std::chrono::steady_clock::now();
    auto t_total_end   = t_summary_end;

    double parse_sec   = std::chrono::duration<double>(t_parse_end - t_parse_start).count();
    double summary_sec = std::chrono::duration<double>(t_summary_end - t_summary_start).count();
    double total_sec   = std::chrono::duration<double>(t_total_end - t_total_start).count();

    double file_mb     = static_cast<double>(file_size) / (1024.0 * 1024.0);
    double mpps        = (parse_sec > 0.0) ? (static_cast<double>(total_packets) / 1e6 / parse_sec) : 0.0;
    double mbps_io     = (parse_sec > 0.0) ? (file_mb / parse_sec) : 0.0;

    if (!quiet) {
        std::cout << "=== Sequential PCAP & NetFlow Aggregator ===\n";
        std::cout << "Input file      : " << input_path << " (" << std::fixed << std::setprecision(2) << file_mb << " MB)\n";
        std::cout << "Total packets   : " << total_packets << "\n";
        std::cout << "IP packets      : " << ip_packets << " (non-IP/skipped: " << non_ip_pkts << ")\n";
        std::cout << "Total wire bytes: " << total_bytes << "\n";
        std::cout << "Unique 5-tuples : " << flow_table.size() << "\n\n";

        // Protocol breakdown
        std::vector<std::pair<uint8_t, AggStats>> protos(proto_stats.begin(), proto_stats.end());
        std::sort(protos.begin(), protos.end(),
                  [](const auto& a, const auto& b) { return a.second.bytes > b.second.bytes; });
        std::cout << "--- Protocol Distribution ---\n";
        for (const auto& p : protos) {
            double pct = (ip_packets > 0) ? (100.0 * static_cast<double>(p.second.packets) / static_cast<double>(ip_packets)) : 0.0;
            std::cout << "  " << std::left << std::setw(8) << protocol_to_string(p.first)
                      << " packets=" << std::setw(12) << p.second.packets
                      << " bytes=" << std::setw(14) << p.second.bytes
                      << " (" << std::fixed << std::setprecision(2) << pct << "%)\n";
        }
        std::cout << "\n";

        // Top-N Talkers
        std::vector<std::pair<IpAddrKey, AggStats>> talkers(talker_stats.begin(), talker_stats.end());
        std::size_t n_talkers = std::min(top_n, talkers.size());
        std::partial_sort(talkers.begin(), talkers.begin() + n_talkers, talkers.end(),
                          [](const auto& a, const auto& b) { return a.second.bytes > b.second.bytes; });
        std::cout << "--- Top " << n_talkers << " Source Talkers (by bytes) ---\n";
        for (std::size_t i = 0; i < n_talkers; ++i) {
            std::cout << "  " << std::left << std::setw(40)
                      << ip_to_string(talkers[i].first.ip, talkers[i].first.ip_version)
                      << " packets=" << std::setw(12) << talkers[i].second.packets
                      << " bytes=" << talkers[i].second.bytes << "\n";
        }
        std::cout << "\n";

        // Top-N Busiest Destination Ports
        std::vector<std::pair<uint16_t, AggStats>> ports(port_stats.begin(), port_stats.end());
        std::size_t n_ports = std::min(top_n, ports.size());
        std::partial_sort(ports.begin(), ports.begin() + n_ports, ports.end(),
                          [](const auto& a, const auto& b) { return a.second.bytes > b.second.bytes; });
        std::cout << "--- Top " << n_ports << " Busiest Destination Ports (by bytes) ---\n";
        for (std::size_t i = 0; i < n_ports; ++i) {
            std::cout << "  Port " << std::left << std::setw(8) << ports[i].first
                      << " packets=" << std::setw(12) << ports[i].second.packets
                      << " bytes=" << ports[i].second.bytes << "\n";
        }
        std::cout << "\n";

        // Top-N Flows
        std::vector<std::pair<FlowKey, FlowStats>> top_flows(flow_table.begin(), flow_table.end());
        std::size_t n_flows = std::min(top_n, top_flows.size());
        std::partial_sort(top_flows.begin(), top_flows.begin() + n_flows, top_flows.end(),
                          [](const auto& a, const auto& b) { return a.second.byte_count > b.second.byte_count; });
        std::cout << "--- Top " << n_flows << " Flows (by bytes) ---\n";
        for (std::size_t i = 0; i < n_flows; ++i) {
            const auto& k = top_flows[i].first;
            const auto& s = top_flows[i].second;
            std::cout << "  " << ip_to_string(k.src_ip, k.ip_version) << ":" << k.src_port
                      << " -> " << ip_to_string(k.dst_ip, k.ip_version) << ":" << k.dst_port
                      << " [" << protocol_to_string(k.protocol) << "]"
                      << " pkts=" << s.packet_count << " bytes=" << s.byte_count << "\n";
        }
        std::cout << "\n";
    }

    std::cout << std::fixed << std::setprecision(6)
              << "TIMING parse_agg_s=" << parse_sec
              << " summary_export_s=" << summary_sec
              << " total_s=" << total_sec
              << std::setprecision(2)
              << " throughput_mpps=" << mpps
              << " throughput_mbs=" << mbps_io
              << " packets=" << total_packets
              << " flows=" << flow_table.size() << "\n";

    return 0;
}
