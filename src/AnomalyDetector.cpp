#include "AnomalyDetector.h"
#include <sstream>

AnomalyDetector::AnomalyDetector(int portScanThreshold, int synFloodThreshold, int windowSeconds)
    : portScanThreshold_(portScanThreshold),
      synFloodThreshold_(synFloodThreshold),
      windowSeconds_(windowSeconds) {}

void AnomalyDetector::resetWindowIfExpired(SourceActivity& activity, std::chrono::steady_clock::time_point now) {
    double elapsed = std::chrono::duration<double>(now - activity.windowStart).count();
    if (elapsed > windowSeconds_) {
        activity.distinctDestinationPorts.clear();
        activity.synCount = 0;
        activity.windowStart = now;
        activity.portScanAlerted = false;
        activity.synFloodAlerted = false;
    }
}

std::string AnomalyDetector::inspect(const PacketInfo& packet) {
    if (!packet.isTcp && !packet.isUdp) {
        return ""; // port scan / SYN flood heuristics only apply to TCP/UDP
    }

    auto now = std::chrono::steady_clock::now();
    auto& activity = activityBySourceIp_[packet.sourceIp];

    if (activity.distinctDestinationPorts.empty() && activity.synCount == 0) {
        activity.windowStart = now; // first time we see this source
    }

    resetWindowIfExpired(activity, now);

    activity.distinctDestinationPorts.insert(packet.destinationPort);

    if (packet.isTcp && packet.tcpFlags.find("SYN") != std::string::npos &&
        packet.tcpFlags.find("ACK") == std::string::npos) {
        activity.synCount++;
    }

    std::ostringstream alert;

    if (!activity.portScanAlerted &&
        (int)activity.distinctDestinationPorts.size() >= portScanThreshold_) {
        activity.portScanAlerted = true;
        alert << "[ALERT] Possible port scan from " << packet.sourceIp
              << " — " << activity.distinctDestinationPorts.size()
              << " distinct ports contacted within " << windowSeconds_ << "s";
        return alert.str();
    }

    if (!activity.synFloodAlerted && activity.synCount >= synFloodThreshold_) {
        activity.synFloodAlerted = true;
        alert << "[ALERT] Possible SYN flood from " << packet.sourceIp
              << " — " << activity.synCount
              << " SYN packets within " << windowSeconds_ << "s";
        return alert.str();
    }

    return "";
}
