#pragma once
#include "PacketInfo.h"
#include <unordered_map>
#include <vector>
#include <cstdint>

// Accumulates running counters across a capture session: per-protocol
// totals and a per-source-IP packet count, used to print the end-of-run
// summary and "top talkers" list.
class TrafficStatistics {
public:
    void record(const PacketInfo& packet);

    uint64_t totalPackets() const { return totalPackets_; }
    uint64_t tcpCount() const { return tcpCount_; }
    uint64_t udpCount() const { return udpCount_; }
    uint64_t icmpCount() const { return icmpCount_; }
    uint64_t otherCount() const { return otherCount_; }

    // Returns up to topN (sourceIp, packetCount) pairs sorted descending by count.
    std::vector<std::pair<std::string, uint64_t>> topTalkers(int topN) const;

private:
    uint64_t totalPackets_ = 0;
    uint64_t tcpCount_ = 0;
    uint64_t udpCount_ = 0;
    uint64_t icmpCount_ = 0;
    uint64_t otherCount_ = 0;

    std::unordered_map<std::string, uint64_t> packetCountBySourceIp_;
};
