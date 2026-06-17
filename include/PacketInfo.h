#pragma once
#include <cstdint>
#include <string>
#include <chrono>

// Represents a single parsed packet, regardless of protocol.
// This is the common currency passed between capture -> parser -> logger/stats/detector.
struct PacketInfo {
    std::chrono::system_clock::time_point timestamp;

    std::string sourceIp;
    std::string destinationIp;
    std::string protocolName;   // "TCP", "UDP", "ICMP", "OTHER(x)"
    uint8_t      protocolNumber = 0;
    uint8_t      timeToLive = 0;
    uint32_t     totalLength = 0;

    // Valid only for TCP/UDP
    uint16_t sourcePort = 0;
    uint16_t destinationPort = 0;

    // Valid only for TCP
    std::string tcpFlags;
    bool isTcp = false;

    // Valid only for ICMP
    std::string icmpType;
    bool isIcmp = false;

    bool isUdp = false;
};
