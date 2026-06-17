#include "TrafficStatistics.h"
#include <algorithm>

void TrafficStatistics::record(const PacketInfo& packet) {
    totalPackets_++;

    if (packet.isTcp) tcpCount_++;
    else if (packet.isUdp) udpCount_++;
    else if (packet.isIcmp) icmpCount_++;
    else otherCount_++;

    packetCountBySourceIp_[packet.sourceIp]++;
}

std::vector<std::pair<std::string, uint64_t>> TrafficStatistics::topTalkers(int topN) const {
    std::vector<std::pair<std::string, uint64_t>> all(
        packetCountBySourceIp_.begin(), packetCountBySourceIp_.end()
    );

    std::sort(all.begin(), all.end(), [](const auto& a, const auto& b) {
        return a.second > b.second;
    });

    if ((int)all.size() > topN) {
        all.resize(topN);
    }

    return all;
}
