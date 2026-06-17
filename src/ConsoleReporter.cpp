#include "ConsoleReporter.h"
#include <iostream>
#include <iomanip>
#include <ctime>

namespace {
    // ANSI color codes. Windows Terminal and recent cmd/PowerShell support
    // these natively; older consoles will just show plain text, which is a
    // harmless fallback rather than garbled output.
    constexpr const char* COLOR_RESET  = "\033[0m";
    constexpr const char* COLOR_CYAN   = "\033[36m";
    constexpr const char* COLOR_GREEN  = "\033[32m";
    constexpr const char* COLOR_YELLOW = "\033[33m";
    constexpr const char* COLOR_RED    = "\033[31m";
    constexpr const char* COLOR_GRAY   = "\033[90m";
    constexpr const char* COLOR_BOLD   = "\033[1m";

    const char* colorForProtocol(const PacketInfo& packet) {
        if (packet.isTcp)  return COLOR_GREEN;
        if (packet.isUdp)  return COLOR_CYAN;
        if (packet.isIcmp) return COLOR_YELLOW;
        return COLOR_GRAY;
    }

    std::string formatTimestamp(const std::chrono::system_clock::time_point& tp) {
        std::time_t t = std::chrono::system_clock::to_time_t(tp);
        std::tm localTime;
        localtime_s(&localTime, &t);

        char buffer[16];
        std::strftime(buffer, sizeof(buffer), "%H:%M:%S", &localTime);
        return std::string(buffer);
    }
}

void ConsoleReporter::printBanner(const std::string& deviceDescription, const std::string& filterExpression) {
    std::cout << COLOR_BOLD << "==============================================\n";
    std::cout << "  Advanced Packet Analyzer\n";
    std::cout << "==============================================" << COLOR_RESET << "\n";
    std::cout << "Interface : " << deviceDescription << "\n";
    std::cout << "Filter    : " << (filterExpression.empty() ? "(none — capturing all traffic)" : filterExpression) << "\n";
    std::cout << "Press Ctrl+C to stop and view the summary report.\n\n";
}

void ConsoleReporter::printPacket(const PacketInfo& packet, int packetIndex) {
    const char* color = colorForProtocol(packet);

    std::cout << color
               << "[" << std::setw(5) << packetIndex << "] "
               << formatTimestamp(packet.timestamp) << "  "
               << std::left << std::setw(6) << packet.protocolName << COLOR_RESET
               << "  " << packet.sourceIp;

    if (packet.isTcp || packet.isUdp) {
        std::cout << ":" << packet.sourcePort;
    }

    std::cout << "  ->  " << packet.destinationIp;

    if (packet.isTcp || packet.isUdp) {
        std::cout << ":" << packet.destinationPort;
    }

    std::cout << "  | TTL=" << (int)packet.timeToLive
               << "  | Len=" << packet.totalLength << "B";

    if (packet.isTcp) {
        std::cout << "  | Flags=" << packet.tcpFlags;
    }
    if (packet.isIcmp) {
        std::cout << "  | " << packet.icmpType;
    }

    std::cout << "\n";
}

void ConsoleReporter::printSummary(uint64_t totalPackets,
                                    uint64_t tcpCount,
                                    uint64_t udpCount,
                                    uint64_t icmpCount,
                                    uint64_t otherCount,
                                    double durationSeconds) {
    std::cout << "\n" << COLOR_BOLD << "==============================================\n";
    std::cout << "  Capture Summary\n";
    std::cout << "==============================================" << COLOR_RESET << "\n";
    std::cout << "Duration       : " << std::fixed << std::setprecision(1) << durationSeconds << " sec\n";
    std::cout << "Total packets  : " << totalPackets << "\n";

    if (durationSeconds > 0) {
        std::cout << "Avg rate       : " << std::fixed << std::setprecision(1)
                   << (totalPackets / durationSeconds) << " packets/sec\n";
    }

    std::cout << COLOR_GREEN  << "TCP            : " << tcpCount   << COLOR_RESET << "\n";
    std::cout << COLOR_CYAN   << "UDP            : " << udpCount   << COLOR_RESET << "\n";
    std::cout << COLOR_YELLOW << "ICMP           : " << icmpCount  << COLOR_RESET << "\n";
    std::cout << COLOR_GRAY   << "Other          : " << otherCount << COLOR_RESET << "\n";
}
