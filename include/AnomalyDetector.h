#pragma once
#include "PacketInfo.h"
#include <unordered_map>
#include <unordered_set>
#include <chrono>
#include <string>

// Lightweight, dependency-free heuristics for spotting suspicious traffic
// patterns in real time. These are intentionally simple (sliding time
// window + counters) rather than statistical/ML-based — the goal is to
// demonstrate the detection logic a SOC analyst would reason about, not to
// replace an IDS like Snort/Suricata.
//
// Two heuristics are implemented:
//   1. Port scan: one source IP contacting many distinct destination ports
//      within a short time window.
//   2. SYN flood: one source IP sending an unusually high number of TCP SYN
//      packets within a short time window without completing the handshake.
class AnomalyDetector {
public:
    AnomalyDetector(int portScanThreshold = 15,
                    int synFloodThreshold = 50,
                    int windowSeconds = 10);

    // Feed every decoded packet in here. Returns a human-readable alert
    // string if this packet triggered a new detection, or empty string
    // otherwise. Detections per source IP are only reported once per
    // window to avoid flooding the console with repeats.
    std::string inspect(const PacketInfo& packet);

private:
    struct SourceActivity {
        std::unordered_set<uint16_t> distinctDestinationPorts;
        int synCount = 0;
        std::chrono::steady_clock::time_point windowStart;
        bool portScanAlerted = false;
        bool synFloodAlerted = false;
    };

    std::unordered_map<std::string, SourceActivity> activityBySourceIp_;

    int portScanThreshold_;
    int synFloodThreshold_;
    int windowSeconds_;

    void resetWindowIfExpired(SourceActivity& activity, std::chrono::steady_clock::time_point now);
};
