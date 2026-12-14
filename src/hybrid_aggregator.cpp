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
#include <sys/wait.h>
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

#pragma pack(push, 1)
struct WorkerMsgHeader {
    uint64_t total_pkts;
    uint64_t ip_pkts;
    uint64_t non_ip_pkts;
    uint64_t total_bytes;
    uint64_t num_flows;
    double   resync_s;
    double   parse_s;
    double   omp_merge_s;
};

struct FlowRecordMsg {
    FlowKey   key;
    FlowStats stats;
};
#pragma pack(pop)

static bool write_all_fd(int fd, const void* buf, std::size_t len) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    std::size_t written = 0;
    while (written < len) {
        ssize_t n = ::write(fd, p + written, len - written);
        if (n <= 0) return false;
        written += static_cast<std::size_t>(n);
    }
    return true;
}

static bool read_all_fd(int fd, void* buf, std::size_t len) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    std::size_t got = 0;
    while (got < len) {
        ssize_t n = ::read(fd, p + got, len - got);
        if (n <= 0) return false;
        got += static_cast<std::size_t>(n);
    }
    return true;
}

class RangePcapReader {
public:
    RangePcapReader(int fd, uint64_t range_start, uint64_t range_end, std::size_t buf_bytes = 2 * 1024 * 1024)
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

static void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog
              << " -i <input.pcap> [-o <output.csv>] [-p <procs>] [-t <threads>] [--top <N>] [--quiet]\n";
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

static void process_slice_hybrid(int fd,
                                 int rank,
                                 int num_procs,
                                 int num_threads,
                                 uint64_t file_size,
                                 bool swap_endian,
                                 bool is_ns,
                                 uint32_t snaplen,
                                 uint32_t link_type,
                                 uint32_t ref_ts_sec,
                                 std::unordered_map<FlowKey, FlowStats, FlowKeyHash>& out_map,
                                 WorkerMsgHeader& out_hdr) {
    omp_set_num_threads(num_threads);

    auto t_r0 = std::chrono::steady_clock::now();
    uint64_t payload_bytes = file_size - sizeof(PcapGlobalHeader);
    uint64_t nom_p_start = sizeof(PcapGlobalHeader) +
                           (static_cast<uint64_t>(rank) * payload_bytes) / static_cast<uint64_t>(num_procs);
    uint64_t nom_p_end   = sizeof(PcapGlobalHeader) +
                           (static_cast<uint64_t>(rank + 1) * payload_bytes) / static_cast<uint64_t>(num_procs);

    uint64_t proc_start = (rank == 0)
                              ? sizeof(PcapGlobalHeader)
                              : resync_packet_offset(fd, nom_p_start, file_size, swap_endian, is_ns, snaplen, ref_ts_sec);
    uint64_t proc_end   = (rank + 1 == num_procs)
                              ? file_size
                              : resync_packet_offset(fd, nom_p_end, file_size, swap_endian, is_ns, snaplen, ref_ts_sec);

    using FlowMap = std::unordered_map<FlowKey, FlowStats, FlowKeyHash>;
    std::vector<uint64_t> t_starts(static_cast<std::size_t>(num_threads) + 1, proc_end);
    std::vector<FlowMap> local_maps(static_cast<std::size_t>(num_threads));
    std::vector<uint64_t> l_total_pkts(static_cast<std::size_t>(num_threads), 0);
    std::vector<uint64_t> l_ip_pkts(static_cast<std::size_t>(num_threads), 0);
    std::vector<uint64_t> l_non_ip_pkts(static_cast<std::size_t>(num_threads), 0);
    std::vector<uint64_t> l_total_bytes(static_cast<std::size_t>(num_threads), 0);

    double resync_s = 0.0, parse_s = 0.0, omp_merge_s = 0.0;

    #pragma omp parallel
    {
        int tid = omp_get_thread_num();
        int nthreads = omp_get_num_threads();

        if (tid == 0) {
            t_starts[0] = proc_start;
        } else if (proc_start < proc_end) {
            uint64_t p_span = proc_end - proc_start;
            uint64_t nom_t  = proc_start + (static_cast<uint64_t>(tid) * p_span) / static_cast<uint64_t>(nthreads);
            uint64_t off    = resync_packet_offset(fd, nom_t, proc_end, swap_endian, is_ns, snaplen, ref_ts_sec);
            t_starts[static_cast<std::size_t>(tid)] = std::min(off, proc_end);
        } else {
            t_starts[static_cast<std::size_t>(tid)] = proc_end;
        }

        #pragma omp barrier
        #pragma omp single
        {
            auto t_r1 = std::chrono::steady_clock::now();
            resync_s = std::chrono::duration<double>(t_r1 - t_r0).count();
        }

        auto t_p0 = std::chrono::steady_clock::now();
        uint64_t my_start = t_starts[static_cast<std::size_t>(tid)];
        uint64_t my_end   = t_starts[static_cast<std::size_t>(tid) + 1];

        FlowMap& my_map = local_maps[static_cast<std::size_t>(tid)];
        my_map.reserve(8192);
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
                if (incl_len > 0 && !reader.read_bytes(pkt_buf.data(), incl_len)) break;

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

        l_total_pkts[static_cast<std::size_t>(tid)]  = t_pkts;
        l_ip_pkts[static_cast<std::size_t>(tid)]     = i_pkts;
        l_non_ip_pkts[static_cast<std::size_t>(tid)] = n_pkts;
        l_total_bytes[static_cast<std::size_t>(tid)] = t_bytes;

        #pragma omp barrier
        #pragma omp single
        {
            auto t_p1 = std::chrono::steady_clock::now();
            parse_s = std::chrono::duration<double>(t_p1 - t_p0).count();
        }
    }

    auto t_m0 = std::chrono::steady_clock::now();
    uint64_t sum_pkts = 0, sum_ip = 0, sum_non = 0, sum_bytes = 0;
    out_map = std::move(local_maps[0]);
    for (int t = 0; t < num_threads; ++t) {
        sum_pkts  += l_total_pkts[static_cast<std::size_t>(t)];
        sum_ip    += l_ip_pkts[static_cast<std::size_t>(t)];
        sum_non   += l_non_ip_pkts[static_cast<std::size_t>(t)];
        sum_bytes += l_total_bytes[static_cast<std::size_t>(t)];
        if (t > 0) {
            for (const auto& kv : local_maps[static_cast<std::size_t>(t)]) {
                out_map[kv.first].merge(kv.second);
            }
        }
    }
    auto t_m1 = std::chrono::steady_clock::now();
    omp_merge_s = std::chrono::duration<double>(t_m1 - t_m0).count();

    out_hdr.total_pkts  = sum_pkts;
    out_hdr.ip_pkts     = sum_ip;
    out_hdr.non_ip_pkts = sum_non;
    out_hdr.total_bytes = sum_bytes;
    out_hdr.num_flows   = out_map.size();
    out_hdr.resync_s    = resync_s;
    out_hdr.parse_s     = parse_s;
    out_hdr.omp_merge_s = omp_merge_s;
}

int main(int argc, char* argv[]) {
    std::string input_path;
    std::string output_csv;
    std::size_t top_n = 10;
    int num_procs = 2;
    int num_threads = 2;
    bool quiet = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if ((arg == "-i" || arg == "--input") && i + 1 < argc) {
            input_path = argv[++i];
        } else if ((arg == "-o" || arg == "--output") && i + 1 < argc) {
            output_csv = argv[++i];
        } else if ((arg == "-p" || arg == "--procs") && i + 1 < argc) {
            num_procs = std::max(1, std::stoi(argv[++i]));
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

    uint32_t ref_ts_sec = 0;
    if (file_size >= sizeof(PcapGlobalHeader) + sizeof(PcapPacketHeader)) {
        PcapPacketHeader first_phdr{};
        if (read_exact_pread(fd, &first_phdr, sizeof(PcapPacketHeader), sizeof(PcapGlobalHeader))) {
            ref_ts_sec = swap_endian ? bswap32(first_phdr.ts_sec) : first_phdr.ts_sec;
        }
    }

    std::vector<int> pipe_read_fds(static_cast<std::size_t>(num_procs), -1);
    std::vector<pid_t> child_pids;

    for (int r = 1; r < num_procs; ++r) {
        int pfd[2];
        if (::pipe(pfd) != 0) {
            std::perror("pipe failed");
            return 1;
        }
        pid_t pid = ::fork();
        if (pid < 0) {
            std::perror("fork failed");
            return 1;
        }
        if (pid == 0) {
            ::close(pfd[0]);
            for (int prev_fd : pipe_read_fds) {
                if (prev_fd >= 0) ::close(prev_fd);
            }
            std::unordered_map<FlowKey, FlowStats, FlowKeyHash> local_map;
            WorkerMsgHeader hdr{};
            process_slice_hybrid(fd, r, num_procs, num_threads, file_size, swap_endian, is_ns,
                                 snaplen, link_type, ref_ts_sec, local_map, hdr);

            std::vector<FlowRecordMsg> records;
            records.reserve(local_map.size());
            for (const auto& kv : local_map) {
                records.push_back(FlowRecordMsg{kv.first, kv.second});
            }
            hdr.num_flows = records.size();

            write_all_fd(pfd[1], &hdr, sizeof(hdr));
            if (!records.empty()) {
                write_all_fd(pfd[1], records.data(), records.size() * sizeof(FlowRecordMsg));
            }
            ::close(pfd[1]);
            ::close(fd);
            _exit(0);
        } else {
            ::close(pfd[1]);
            pipe_read_fds[static_cast<std::size_t>(r)] = pfd[0];
            child_pids.push_back(pid);
        }
    }

    std::unordered_map<FlowKey, FlowStats, FlowKeyHash> global_map;
    WorkerMsgHeader rank0_hdr{};
    process_slice_hybrid(fd, 0, num_procs, num_threads, file_size, swap_endian, is_ns,
                         snaplen, link_type, ref_ts_sec, global_map, rank0_hdr);
    ::close(fd);

    uint64_t total_packets = rank0_hdr.total_pkts;
    uint64_t ip_packets    = rank0_hdr.ip_pkts;
    uint64_t non_ip_pkts   = rank0_hdr.non_ip_pkts;
    uint64_t total_bytes   = rank0_hdr.total_bytes;
    double max_resync_s    = rank0_hdr.resync_s;
    double max_parse_s     = rank0_hdr.parse_s;
    double max_omp_merge_s = rank0_hdr.omp_merge_s;

    auto t_ipc0 = std::chrono::steady_clock::now();
    for (int r = 1; r < num_procs; ++r) {
        WorkerMsgHeader chdr{};
        if (!read_all_fd(pipe_read_fds[static_cast<std::size_t>(r)], &chdr, sizeof(chdr))) {
            std::cerr << "Error reading header from worker " << r << "\n";
            return 1;
        }
        total_packets  += chdr.total_pkts;
        ip_packets     += chdr.ip_pkts;
        non_ip_pkts    += chdr.non_ip_pkts;
        total_bytes    += chdr.total_bytes;
        max_resync_s    = std::max(max_resync_s, chdr.resync_s);
        max_parse_s     = std::max(max_parse_s, chdr.parse_s);
        max_omp_merge_s = std::max(max_omp_merge_s, chdr.omp_merge_s);

        if (chdr.num_flows > 0) {
            std::vector<FlowRecordMsg> recs(chdr.num_flows);
            if (!read_all_fd(pipe_read_fds[static_cast<std::size_t>(r)], recs.data(), recs.size() * sizeof(FlowRecordMsg))) {
                std::cerr << "Error reading flow records from worker " << r << "\n";
                return 1;
            }
            for (const auto& rec : recs) {
                global_map[rec.key].merge(rec.stats);
            }
        }
        ::close(pipe_read_fds[static_cast<std::size_t>(r)]);
    }
    for (pid_t pid : child_pids) {
        int status = 0;
        ::waitpid(pid, &status, 0);
    }
    auto t_ipc1 = std::chrono::steady_clock::now();
    double ipc_merge_s = std::chrono::duration<double>(t_ipc1 - t_ipc0).count();

    auto t_summary_start = std::chrono::steady_clock::now();
    std::vector<std::pair<FlowKey, FlowStats>> all_flows;
    if (!output_csv.empty() || !quiet) {
        all_flows.reserve(global_map.size());
        for (const auto& kv : global_map) {
            all_flows.emplace_back(kv.first, kv.second);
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
    double work_sec    = max_resync_s + max_parse_s + max_omp_merge_s + ipc_merge_s;
    double mpps        = (work_sec > 0.0) ? (static_cast<double>(total_packets) / 1e6 / work_sec) : 0.0;
    double mbps_io     = (work_sec > 0.0) ? (file_mb / work_sec) : 0.0;

    if (!quiet) {
        std::cout << "=== Hybrid Multi-Process + OpenMP Aggregator (procs=" << num_procs
                  << ", threads=" << num_threads << ") ===\n";
        std::cout << "Input file      : " << input_path << " (" << std::fixed << std::setprecision(2) << file_mb << " MB)\n";
        std::cout << "Total packets   : " << total_packets << "\n";
        std::cout << "IP packets      : " << ip_packets << " (non-IP/skipped: " << non_ip_pkts << ")\n";
        std::cout << "Total wire bytes: " << total_bytes << "\n";
        std::cout << "Unique 5-tuples : " << global_map.size() << "\n\n";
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
              << "TIMING procs=" << num_procs
              << " threads=" << num_threads
              << " resync_s=" << max_resync_s
              << " parse_agg_s=" << max_parse_s
              << " merge_s=" << (max_omp_merge_s + ipc_merge_s)
              << " summary_export_s=" << summary_sec
              << " total_s=" << total_sec
              << std::setprecision(2)
              << " throughput_mpps=" << mpps
              << " throughput_mbs=" << mbps_io
              << " packets=" << total_packets
              << " flows=" << global_map.size() << "\n";

    return 0;
}
