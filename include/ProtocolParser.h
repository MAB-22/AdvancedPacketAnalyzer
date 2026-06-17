#pragma once
#include <cstdint>
#include <string>

#pragma pack(push, 1)

// Ethernet header (14 bytes)
struct EthernetHeader {
    uint8_t  destMac[6];
    uint8_t  srcMac[6];
    uint16_t etherType;
};

// IPv4 header (20 bytes, no options)
struct IPv4Header {
    uint8_t  versionAndHeaderLength; // upper nibble = version, lower nibble = header length (in 32-bit words)
    uint8_t  typeOfService;
    uint16_t totalLength;
    uint16_t identification;
    uint16_t flagsAndFragmentOffset;
    uint8_t  timeToLive;
    uint8_t  protocol;
    uint16_t headerChecksum;
    uint32_t srcAddr;
    uint32_t dstAddr;

    uint8_t headerLengthInBytes() const {
        return (versionAndHeaderLength & 0x0F) * 4;
    }

    uint8_t version() const {
        return (versionAndHeaderLength >> 4) & 0x0F;
    }
};

// TCP header (20 bytes, no options)
struct TcpHeader {
    uint16_t srcPort;
    uint16_t dstPort;
    uint32_t sequenceNumber;
    uint32_t acknowledgmentNumber;
    uint8_t  dataOffsetAndReserved; // upper nibble = header length (in 32-bit words)
    uint8_t  flags;
    uint16_t windowSize;
    uint16_t checksum;
    uint16_t urgentPointer;

    uint8_t headerLengthInBytes() const {
        return ((dataOffsetAndReserved >> 4) & 0x0F) * 4;
    }

    bool isSyn() const { return flags & 0x02; }
    bool isAck() const { return flags & 0x10; }
    bool isFin() const { return flags & 0x01; }
    bool isRst() const { return flags & 0x04; }
    bool isPsh() const { return flags & 0x08; }
    bool isUrg() const { return flags & 0x20; }

    std::string flagsAsString() const {
        std::string result;
        if (isSyn()) result += "SYN ";
        if (isAck()) result += "ACK ";
        if (isFin()) result += "FIN ";
        if (isRst()) result += "RST ";
        if (isPsh()) result += "PSH ";
        if (isUrg()) result += "URG ";
        if (result.empty()) result = "-";
        return result;
    }
};

// UDP header (8 bytes)
struct UdpHeader {
    uint16_t srcPort;
    uint16_t dstPort;
    uint16_t length;
    uint16_t checksum;
};

// ICMP header (8 bytes minimum)
struct IcmpHeader {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;
    uint16_t identifier;
    uint16_t sequenceNumber;

    std::string typeAsString() const {
        switch (type) {
            case 0:  return "Echo Reply";
            case 3:  return "Destination Unreachable";
            case 5:  return "Redirect";
            case 8:  return "Echo Request";
            case 11: return "Time Exceeded";
            default: return "Type " + std::to_string(type);
        }
    }
};

#pragma pack(pop)

constexpr int ETHERNET_HEADER_LENGTH = 14;
constexpr uint16_t ETHERTYPE_IPV4 = 0x0008; // 0x0800 in network byte order on little-endian host

constexpr uint8_t PROTO_ICMP = 1;
constexpr uint8_t PROTO_TCP  = 6;
constexpr uint8_t PROTO_UDP  = 17;

std::string protocolNumberToName(uint8_t protocolNumber);
std::string ipv4ToString(uint32_t addrNetworkOrder);
