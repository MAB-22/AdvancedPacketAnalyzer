#pragma once
#include "PacketInfo.h"
#include "ProtocolParser.h"
#include <pcap.h>
#include <optional>

// Decodes a raw captured frame (Ethernet -> IPv4 -> TCP/UDP/ICMP) into a
// PacketInfo. Returns std::nullopt for frames we don't understand
// (non-IPv4 EtherType, truncated capture, etc.) rather than throwing,
// since malformed/partial frames are routine on a live interface.
class PacketDecoder {
public:
    static std::optional<PacketInfo> decode(const struct pcap_pkthdr* header, const uint8_t* data);
};
