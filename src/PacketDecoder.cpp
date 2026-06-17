#include "PacketDecoder.h"
#include <winsock2.h>
#include <cstring>

std::optional<PacketInfo> PacketDecoder::decode(const struct pcap_pkthdr* header, const uint8_t* data) {
    // Guard against truncated captures (smaller than an Ethernet + IPv4 header).
    if (header->caplen < ETHERNET_HEADER_LENGTH + (int)sizeof(IPv4Header)) {
        return std::nullopt;
    }

    const EthernetHeader* eth = reinterpret_cast<const EthernetHeader*>(data);

    // EtherType 0x0800 (IPv4) is stored as 0x0008 in memory on a little-endian
    // host because the wire value is big-endian. We compare against the raw
    // in-memory representation to avoid an unnecessary ntohs() round trip.
    if (eth->etherType != ETHERTYPE_IPV4) {
        return std::nullopt;
    }

    const uint8_t* ipStart = data + ETHERNET_HEADER_LENGTH;
    const IPv4Header* ip = reinterpret_cast<const IPv4Header*>(ipStart);

    if (ip->version() != 4) {
        return std::nullopt;
    }

    uint8_t ipHeaderLength = ip->headerLengthInBytes();
    if (ipHeaderLength < 20) {
        return std::nullopt; // malformed
    }

    PacketInfo info;
    info.timestamp = std::chrono::system_clock::now();
    info.sourceIp = ipv4ToString(ip->srcAddr);
    info.destinationIp = ipv4ToString(ip->dstAddr);
    info.protocolNumber = ip->protocol;
    info.protocolName = protocolNumberToName(ip->protocol);
    info.timeToLive = ip->timeToLive;
    info.totalLength = header->len;

    const uint8_t* payloadStart = ipStart + ipHeaderLength;
    size_t bytesAvailableAfterIp = header->caplen - ETHERNET_HEADER_LENGTH - ipHeaderLength;

    switch (ip->protocol) {
        case PROTO_TCP: {
            if (bytesAvailableAfterIp < sizeof(TcpHeader)) break;
            const TcpHeader* tcp = reinterpret_cast<const TcpHeader*>(payloadStart);
            info.isTcp = true;
            info.sourcePort = ntohs(tcp->srcPort);
            info.destinationPort = ntohs(tcp->dstPort);
            info.tcpFlags = tcp->flagsAsString();
            break;
        }
        case PROTO_UDP: {
            if (bytesAvailableAfterIp < sizeof(UdpHeader)) break;
            const UdpHeader* udp = reinterpret_cast<const UdpHeader*>(payloadStart);
            info.isUdp = true;
            info.sourcePort = ntohs(udp->srcPort);
            info.destinationPort = ntohs(udp->dstPort);
            break;
        }
        case PROTO_ICMP: {
            if (bytesAvailableAfterIp < sizeof(IcmpHeader)) break;
            const IcmpHeader* icmp = reinterpret_cast<const IcmpHeader*>(payloadStart);
            info.isIcmp = true;
            info.icmpType = icmp->typeAsString();
            break;
        }
        default:
            break;
    }

    return info;
}
