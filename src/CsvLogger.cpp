#include "CsvLogger.h"
#include <ctime>
#include <iomanip>

CsvLogger::CsvLogger(const std::string& filePath) {
    file_.open(filePath, std::ios::out | std::ios::trunc);
    if (file_.is_open()) {
        file_ << "timestamp,protocol,source_ip,source_port,destination_ip,destination_port,ttl,length_bytes,tcp_flags,icmp_type\n";
    }
}

CsvLogger::~CsvLogger() {
    if (file_.is_open()) {
        file_.close();
    }
}

bool CsvLogger::isOpen() const {
    return file_.is_open();
}

void CsvLogger::logPacket(const PacketInfo& packet) {
    if (!file_.is_open()) return;

    std::lock_guard<std::mutex> lock(writeMutex_);

    std::time_t t = std::chrono::system_clock::to_time_t(packet.timestamp);
    std::tm localTime;
    localtime_s(&localTime, &t);

    char timeBuffer[32];
    std::strftime(timeBuffer, sizeof(timeBuffer), "%Y-%m-%d %H:%M:%S", &localTime);

    file_ << timeBuffer << ","
          << packet.protocolName << ","
          << packet.sourceIp << ","
          << (packet.isTcp || packet.isUdp ? std::to_string(packet.sourcePort) : "") << ","
          << packet.destinationIp << ","
          << (packet.isTcp || packet.isUdp ? std::to_string(packet.destinationPort) : "") << ","
          << (int)packet.timeToLive << ","
          << packet.totalLength << ","
          << (packet.isTcp ? packet.tcpFlags : "") << ","
          << (packet.isIcmp ? packet.icmpType : "")
          << "\n";

    file_.flush();
}
