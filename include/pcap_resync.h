#ifndef PCAP_RESYNC_H
#define PCAP_RESYNC_H

#include "pcap_format.h"
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

namespace pcap_agg {

inline bool read_exact_pread(int fd, void* buf, std::size_t count, uint64_t offset) {
    uint8_t* dst = static_cast<uint8_t*>(buf);
    std::size_t total = 0;
    while (total < count) {
        ssize_t n = ::pread(fd, dst + total, count - total, static_cast<off_t>(offset + total));
        if (n <= 0) return false;
        total += static_cast<std::size_t>(n);
    }
    return true;
}

inline bool is_valid_pkt_hdr(const PcapPacketHeader& raw,
                              bool swap_endian,
                              bool is_ns,
                              uint32_t snaplen,
                              uint32_t ref_ts_sec,
                              uint64_t cur_offset,
                              uint64_t file_size,
                              uint32_t& out_incl_len) {
    uint32_t ts_sec   = swap_endian ? bswap32(raw.ts_sec)   : raw.ts_sec;
    uint32_t ts_sub   = swap_endian ? bswap32(raw.ts_usec)  : raw.ts_usec;
    uint32_t incl_len = swap_endian ? bswap32(raw.incl_len) : raw.incl_len;
    uint32_t orig_len = swap_endian ? bswap32(raw.orig_len) : raw.orig_len;

    if (incl_len < 14 || incl_len > snaplen || incl_len > orig_len || orig_len > 65535) {
        return false;
    }
    if (is_ns) {
        if (ts_sub >= 1000000000u) return false;
    } else {
        if (ts_sub >= 1000000u) return false;
    }
    // Timestamp within +/- 7 days of capture start
    int64_t dt = static_cast<int64_t>(ts_sec) - static_cast<int64_t>(ref_ts_sec);
    if (dt < -86400 || dt > 7 * 86400) {
        return false;
    }
    if (cur_offset + sizeof(PcapPacketHeader) + incl_len > file_size) {
        return false;
    }
    out_incl_len = incl_len;
    return true;
}

// Find the first valid PCAP packet header at or after `start_offset` using
// 2-packet lookahead (and 3-packet when available) to eliminate false positives.
inline uint64_t resync_packet_offset(int fd,
                                     uint64_t start_offset,
                                     uint64_t file_size,
                                     bool swap_endian,
                                     bool is_ns,
                                     uint32_t snaplen,
                                     uint32_t ref_ts_sec) {
    if (start_offset <= sizeof(PcapGlobalHeader)) {
        return sizeof(PcapGlobalHeader);
    }
    if (start_offset + sizeof(PcapPacketHeader) > file_size) {
        return file_size;
    }

    constexpr std::size_t CHUNK_SIZE = 128 * 1024;
    std::vector<uint8_t> buf(CHUNK_SIZE);
    uint64_t pos = start_offset;

    while (pos + sizeof(PcapPacketHeader) <= file_size) {
        std::size_t to_read = static_cast<std::size_t>(
            std::min<uint64_t>(CHUNK_SIZE, file_size - pos));
        ssize_t n = ::pread(fd, buf.data(), to_read, static_cast<off_t>(pos));
        if (n < static_cast<ssize_t>(sizeof(PcapPacketHeader))) {
            return file_size;
        }
        std::size_t limit = static_cast<std::size_t>(n) - sizeof(PcapPacketHeader);

        for (std::size_t i = 0; i <= limit; ++i) {
            PcapPacketHeader h1{};
            std::memcpy(&h1, buf.data() + i, sizeof(PcapPacketHeader));
            uint32_t incl1 = 0;
            uint64_t cand1 = pos + i;
            if (!is_valid_pkt_hdr(h1, swap_endian, is_ns, snaplen, ref_ts_sec, cand1, file_size, incl1)) {
                continue;
            }

            uint64_t cand2 = cand1 + sizeof(PcapPacketHeader) + incl1;
            if (cand2 == file_size) {
                return cand1;
            }
            if (cand2 + sizeof(PcapPacketHeader) > file_size) {
                continue;
            }

            PcapPacketHeader h2{};
            if (i + sizeof(PcapPacketHeader) + incl1 + sizeof(PcapPacketHeader) <= static_cast<std::size_t>(n)) {
                std::memcpy(&h2, buf.data() + i + sizeof(PcapPacketHeader) + incl1, sizeof(PcapPacketHeader));
            } else {
                if (!read_exact_pread(fd, &h2, sizeof(PcapPacketHeader), cand2)) {
                    continue;
                }
            }

            uint32_t incl2 = 0;
            if (!is_valid_pkt_hdr(h2, swap_endian, is_ns, snaplen, ref_ts_sec, cand2, file_size, incl2)) {
                continue;
            }

            uint64_t cand3 = cand2 + sizeof(PcapPacketHeader) + incl2;
            if (cand3 == file_size) {
                return cand1;
            }
            if (cand3 + sizeof(PcapPacketHeader) <= file_size) {
                PcapPacketHeader h3{};
                if (read_exact_pread(fd, &h3, sizeof(PcapPacketHeader), cand3)) {
                    uint32_t incl3 = 0;
                    if (is_valid_pkt_hdr(h3, swap_endian, is_ns, snaplen, ref_ts_sec, cand3, file_size, incl3)) {
                        return cand1;
                    }
                }
            }
        }

        // Advance with overlap so we don't miss a header straddling chunk boundary
        if (pos + to_read >= file_size) break;
        pos += limit + 1;
    }

    return file_size;
}

} // namespace pcap_agg

#endif // PCAP_RESYNC_H
