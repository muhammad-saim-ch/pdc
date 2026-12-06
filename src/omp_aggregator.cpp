#include "pcap_format.h"
#include "flow.h"
#include "packet_parser.h"
#include "pcap_resync.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iomanip>
#include <iostream>
#include <omp.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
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
    std::cerr << "Usage: " << prog
              << " -i <input.pcap> [-o <output.csv>] [-t <threads>] [--top <N>] [--quiet]\n";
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

// Buffered pread reader restricted to [range_start, range_end)
class RangePcapReader {
public:
    RangePcapReader(int fd, uint64_t range_start, uint64_t range_end, std::size_t buf_bytes = 4 * 1024 * 1024)
        : fd_(fd), cur_file_off_(range_start), range_end_(range_end),
          buf_(buf_bytes), buf_pos_(0), buf_len_(0) {}

    bool read_bytes(void* dst, std::size_t n) {
        uint8_t* out = static_cast<uint8_t*>(dst);
        std::size_t rem = n;
        while (rem > 0) {
            if (buf_pos_ == buf_len_) {
                if (!refill()) return false;
            }
            std::size_t avail = buf_len_ - buf_pos_;
            std::size_t take = std::min(avail, rem);
            std::memcpy(out, buf_.data() + buf_pos_, take);
            buf_pos_ += take;
            out += take;
            rem -= take;
        }
        return true;
    }

    uint64_t bytes_remaining() const {
        return (range_end_ - cur_file_off_) + (buf_len_ - buf_pos_);
    }

private:
    bool refill() {
        if (cur_file_off_ >= range_end_) return false;
        std::size_t to_read = static_cast<std::size_t>(
            std::min<uint64_t>(buf_.size(), range_end_ - cur_file_off_));
        ssize_t n = ::pread(fd_, buf_.data(), to_read, static_cast<off_t>(cur_file_off_));
        if (n <= 0) return false;
        cur_file_off_ += static_cast<uint64_t>(n);
        buf_pos_ = 0;
        buf_len_ = static_cast<std::size_t>(n);
        return true;
    }

    int fd_;
    uint64_t cur_file_off_;
    uint64_t range_end_;
    std::vector<uint8_t> buf_;
    std::size_t buf_pos_;
    std::size_t buf_len_;
};

int main(int argc, char* argv[]) {
    std::string input_path;
    std::string output_csv;
    std::size_t top_n = 10;
    int num_threads = omp_get_max_threads();
    bool quiet = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if ((arg == "-i" || arg == "--input") && i + 1 < argc) {
            input_path = argv[++i];
        } else if ((arg == "-o" || arg == "--output") && i + 1 < argc) {
            output_csv = argv[++i];
        } else if ((arg == "-t" || arg == "--threads") && i + 1 < argc) {
            num_threads = std::max(1, std::stoi(argv[++i]));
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

    omp_set_num_threads(num_threads);
    auto t_total_start = std::chrono::steady_clock::now();

    int fd = ::open(input_path.c_str(), O_RDONLY);
    if (fd < 0) {
        std::perror(("Failed to open input PCAP: " + input_path).c_str());
        return 1;
    }

    struct stat st{};
    if (::fstat(fd, &st) != 0) {
        std::perror("fstat failed");
        ::close(fd);
        return 1;
    }
    uint64_t file_size = static_cast<uint64_t>(st.st_size);
    if (file_size < sizeof(PcapGlobalHeader)) {
        std::cerr << "Error: File smaller than PCAP global header.\n";
        ::close(fd);
        return 1;
    }

    PcapGlobalHeader ghdr{};
    if (!read_exact_pread(fd, &ghdr, sizeof(PcapGlobalHeader), 0)) {
        std::cerr << "Error: Failed to read PCAP global header.\n";
        ::close(fd);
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
        std::cerr << "Error: Unsupported PCAP magic number.\n";
        ::close(fd);
        return 1;
    }

    uint32_t snaplen   = swap_endian ? bswap32(ghdr.snaplen) : ghdr.snaplen;
    uint32_t link_type = swap_endian ? bswap32(ghdr.network) : ghdr.network;
    if (snaplen == 0 || snaplen > 16 * 1024 * 1024) {
        snaplen = 65535;
    }

    // Read reference timestamp from first packet (if any)
    uint32_t ref_ts_sec = 0;
    if (file_size >= sizeof(PcapGlobalHeader) + sizeof(PcapPacketHeader)) {
        PcapPacketHeader first_phdr{};
        if (read_exact_pread(fd, &first_phdr, sizeof(PcapPacketHeader), sizeof(PcapGlobalHeader))) {
            ref_ts_sec = swap_endian ? bswap32(first_phdr.ts_sec) : first_phdr.ts_sec;
        }
    }

    // Per-thread state
    using FlowMap = std::unordered_map<FlowKey, FlowStats, FlowKeyHash>;
    std::vector<uint64_t> actual_starts(static_cast<std::size_t>(num_threads) + 1, file_size);
    std::vector<FlowMap> local_flows(static_cast<std::size_t>(num_threads));
    std::vector<uint64_t> local_total_pkts(static_cast<std::size_t>(num_threads), 0);
    std::vector<uint64_t> local_ip_pkts(static_cast<std::size_t>(num_threads), 0);
    std::vector<uint64_t> local_non_ip_pkts(static_cast<std::size_t>(num_threads), 0);
    std::vector<uint64_t> local_total_bytes(static_cast<std::size_t>(num_threads), 0);

    // Sharded buffers for parallel hash-bucketed merge: sharded[src_tid][owner_tid]
    using FlowEntry = std::pair<FlowKey, FlowStats>;
    std::vector<std::vector<std::vector<FlowEntry>>> sharded(
        static_cast<std::size_t>(num_threads),
        std::vector<std::vector<FlowEntry>>(static_cast<std::size_t>(num_threads)));
    std::vector<FlowMap> merged_maps(static_cast<std::size_t>(num_threads));

    double resync_sec = 0.0;
    double parse_sec  = 0.0;
    double merge_sec  = 0.0;

    auto t_resync_start = std::chrono::steady_clock::now();

    #pragma omp parallel
    {
        int tid = omp_get_thread_num();
        int nthreads = omp_get_num_threads();

        // 1. Domain decomposition + PCAP packet header resynchronization
        uint64_t payload_bytes = file_size - sizeof(PcapGlobalHeader);
        uint64_t nom_start = sizeof(PcapGlobalHeader) +
                             (static_cast<uint64_t>(tid) * payload_bytes) / static_cast<uint64_t>(nthreads);
        if (tid == 0) {
            actual_starts[0] = sizeof(PcapGlobalHeader);
        } else {
            actual_starts[static_cast<std::size_t>(tid)] =
                resync_packet_offset(fd, nom_start, file_size, swap_endian, is_ns, snaplen, ref_ts_sec);
        }

        #pragma omp barrier
        #pragma omp single
        {
            auto t_resync_end = std::chrono::steady_clock::now();
            resync_sec = std::chrono::duration<double>(t_resync_end - t_resync_start).count();
        }

        // 2. Parallel read + decode + thread-private flow aggregation
        auto t_p_start = std::chrono::steady_clock::now();
        uint64_t my_start = actual_starts[static_cast<std::size_t>(tid)];
        uint64_t my_end   = actual_starts[static_cast<std::size_t>(tid) + 1];

        FlowMap& my_map = local_flows[static_cast<std::size_t>(tid)];
        my_map.reserve(16384);

        uint64_t t_pkts = 0, i_pkts = 0, n_pkts = 0, t_bytes = 0;

        if (my_start < my_end) {
            RangePcapReader reader(fd, my_start, my_end);
            std::vector<uint8_t> pkt_buf(snaplen);
            PcapPacketHeader phdr{};

            while (reader.bytes_remaining() >= sizeof(PcapPacketHeader)) {
                if (!reader.read_bytes(&phdr, sizeof(PcapPacketHeader))) break;

                uint32_t ts_sec   = swap_endian ? bswap32(phdr.ts_sec)   : phdr.ts_sec;
                uint32_t ts_sub   = swap_endian ? bswap32(phdr.ts_usec)  : phdr.ts_usec;
                uint32_t incl_len = swap_endian ? bswap32(phdr.incl_len) : phdr.incl_len;
                uint32_t orig_len = swap_endian ? bswap32(phdr.orig_len) : phdr.orig_len;

                if (incl_len > pkt_buf.size()) {
                    if (incl_len > 16 * 1024 * 1024) break;
                    pkt_buf.resize(incl_len);
                }
                if (incl_len > 0 && !reader.read_bytes(pkt_buf.data(), incl_len)) {
                    break;
                }

                ++t_pkts;
                t_bytes += orig_len;

                uint64_t ts_ns = static_cast<uint64_t>(ts_sec) * 1000000000ULL +
                                 (is_ns ? static_cast<uint64_t>(ts_sub)
                                        : static_cast<uint64_t>(ts_sub) * 1000ULL);

                FlowKey key;
                uint8_t tcp_flags = 0;
                if (parse_packet(pkt_buf.data(), incl_len, link_type, key, tcp_flags)) {
                    ++i_pkts;
                    my_map[key].update(orig_len, ts_ns, tcp_flags);
                } else {
                    ++n_pkts;
                }
            }
        }

        local_total_pkts[static_cast<std::size_t>(tid)]  = t_pkts;
        local_ip_pkts[static_cast<std::size_t>(tid)]     = i_pkts;
        local_non_ip_pkts[static_cast<std::size_t>(tid)] = n_pkts;
        local_total_bytes[static_cast<std::size_t>(tid)] = t_bytes;

        #pragma omp barrier
        #pragma omp single
        {
            auto t_p_end = std::chrono::steady_clock::now();
            parse_sec = std::chrono::duration<double>(t_p_end - t_p_start).count();
        }

        // 3. Parallel hash-partitioned merge
        auto t_m_start = std::chrono::steady_clock::now();
        if (nthreads == 1) {
            merged_maps[0] = std::move(my_map);
        } else {
            FlowKeyHash hasher;
            auto& my_shards = sharded[static_cast<std::size_t>(tid)];
            for (const auto& kv : my_map) {
                std::size_t owner = hasher(kv.first) % static_cast<std::size_t>(nthreads);
                my_shards[owner].emplace_back(kv.first, kv.second);
            }
            my_map.clear();

            #pragma omp barrier

            FlowMap& out_map = merged_maps[static_cast<std::size_t>(tid)];
            out_map.reserve(16384);
            for (int src = 0; src < nthreads; ++src) {
                for (const auto& entry : sharded[static_cast<std::size_t>(src)][static_cast<std::size_t>(tid)]) {
                    out_map[entry.first].merge(entry.second);
                }
            }
        }

        #pragma omp barrier
        #pragma omp single
        {
            auto t_m_end = std::chrono::steady_clock::now();
            merge_sec = std::chrono::duration<double>(t_m_end - t_m_start).count();
        }
    }

    ::close(fd);

    uint64_t total_packets = 0, ip_packets = 0, non_ip_pkts = 0, total_bytes = 0, unique_flows = 0;
    for (int t = 0; t < num_threads; ++t) {
        total_packets += local_total_pkts[static_cast<std::size_t>(t)];
        ip_packets    += local_ip_pkts[static_cast<std::size_t>(t)];
        non_ip_pkts   += local_non_ip_pkts[static_cast<std::size_t>(t)];
        total_bytes   += local_total_bytes[static_cast<std::size_t>(t)];
        unique_flows  += merged_maps[static_cast<std::size_t>(t)].size();
    }

    // 4. Summary & optional CSV export
    auto t_summary_start = std::chrono::steady_clock::now();

    std::unordered_map<uint8_t, AggStats> proto_stats;
    std::unordered_map<IpAddrKey, AggStats, IpAddrKeyHash> talker_stats;
    std::unordered_map<uint16_t, AggStats> port_stats;

    std::vector<FlowEntry> all_flows;
    if (!output_csv.empty() || !quiet) {
        all_flows.reserve(unique_flows);
    }

    for (const auto& m : merged_maps) {
        for (const auto& kv : m) {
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

            if (!output_csv.empty() || !quiet) {
                all_flows.emplace_back(k, s);
            }
        }
    }

    if (!output_csv.empty()) {
        std::sort(all_flows.begin(), all_flows.end(),
                  [](const auto& a, const auto& b) { return a.first < b.first; });

        FILE* csv_fp = std::fopen(output_csv.c_str(), "w");
        if (!csv_fp) {
            std::perror(("Failed to open output CSV: " + output_csv).c_str());
            return 1;
        }
        std::vector<char> csv_buf(1024 * 1024);
        std::setvbuf(csv_fp, csv_buf.data(), _IOFBF, csv_buf.size());

        std::fprintf(csv_fp, "src_ip,dst_ip,src_port,dst_port,protocol,packets,bytes,first_ts,last_ts,tcp_flags\n");
        for (const auto& item : all_flows) {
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

    double summary_sec = std::chrono::duration<double>(t_summary_end - t_summary_start).count();
    double total_sec   = std::chrono::duration<double>(t_total_end - t_total_start).count();
    double file_mb     = static_cast<double>(file_size) / (1024.0 * 1024.0);
    double work_sec    = resync_sec + parse_sec + merge_sec;
    double mpps        = (work_sec > 0.0) ? (static_cast<double>(total_packets) / 1e6 / work_sec) : 0.0;
    double mbps_io     = (work_sec > 0.0) ? (file_mb / work_sec) : 0.0;

    if (!quiet) {
        std::cout << "=== OpenMP Parallel PCAP & NetFlow Aggregator (threads=" << num_threads << ") ===\n";
        std::cout << "Input file      : " << input_path << " (" << std::fixed << std::setprecision(2) << file_mb << " MB)\n";
        std::cout << "Total packets   : " << total_packets << "\n";
        std::cout << "IP packets      : " << ip_packets << " (non-IP/skipped: " << non_ip_pkts << ")\n";
        std::cout << "Total wire bytes: " << total_bytes << "\n";
        std::cout << "Unique 5-tuples : " << unique_flows << "\n\n";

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

        std::size_t n_flows = std::min(top_n, all_flows.size());
        std::partial_sort(all_flows.begin(), all_flows.begin() + n_flows, all_flows.end(),
                          [](const auto& a, const auto& b) { return a.second.byte_count > b.second.byte_count; });
        std::cout << "--- Top " << n_flows << " Flows (by bytes) ---\n";
        for (std::size_t i = 0; i < n_flows; ++i) {
            const auto& k = all_flows[i].first;
            const auto& s = all_flows[i].second;
            std::cout << "  " << ip_to_string(k.src_ip, k.ip_version) << ":" << k.src_port
                      << " -> " << ip_to_string(k.dst_ip, k.ip_version) << ":" << k.dst_port
                      << " [" << protocol_to_string(k.protocol) << "]"
                      << " pkts=" << s.packet_count << " bytes=" << s.byte_count << "\n";
        }
        std::cout << "\n";
    }

    std::cout << std::fixed << std::setprecision(6)
              << "TIMING threads=" << num_threads
              << " resync_s=" << resync_sec
              << " parse_agg_s=" << parse_sec
              << " merge_s=" << merge_sec
              << " summary_export_s=" << summary_sec
              << " total_s=" << total_sec
              << std::setprecision(2)
              << " throughput_mpps=" << mpps
              << " throughput_mbs=" << mbps_io
              << " packets=" << total_packets
              << " flows=" << unique_flows << "\n";

    return 0;
}
