#pragma once
#include "PacketInfo.h"

// Prints decoded packets to the console in a readable, color-coded format.
// Kept separate from PacketDecoder so output formatting can change without
// touching parsing logic.
class ConsoleReporter {
public:
    static void printPacket(const PacketInfo& packet, int packetIndex);
    static void printBanner(const std::string& deviceDescription, const std::string& filterExpression);
    static void printSummary(uint64_t totalPackets,
                              uint64_t tcpCount,
                              uint64_t udpCount,
                              uint64_t icmpCount,
                              uint64_t otherCount,
                              double durationSeconds);
};
