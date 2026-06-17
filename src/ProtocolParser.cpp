#include "ProtocolParser.h"
#include <ws2tcpip.h>

std::string protocolNumberToName(uint8_t protocolNumber) {
    switch (protocolNumber) {
        case PROTO_ICMP: return "ICMP";
        case PROTO_TCP:  return "TCP";
        case PROTO_UDP:  return "UDP";
        default:         return "OTHER(" + std::to_string(protocolNumber) + ")";
    }
}

std::string ipv4ToString(uint32_t addrNetworkOrder) {
    in_addr addr;
    addr.S_un.S_addr = addrNetworkOrder;

    char buffer[INET_ADDRSTRLEN];
    InetNtopA(AF_INET, &addr, buffer, INET_ADDRSTRLEN);
    return std::string(buffer);
}
