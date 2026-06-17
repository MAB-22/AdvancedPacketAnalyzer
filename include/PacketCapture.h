#pragma once
#include <pcap.h>
#include <string>
#include <vector>
#include <functional>
#include "PacketInfo.h"

// Thin, safe wrapper around libpcap: device enumeration, opening a live
// capture session, applying an optional BPF filter, and running the
// capture loop while delegating each packet to a callback.
class PacketCapture {
public:
    PacketCapture() = default;
    ~PacketCapture();

    // Returns the list of available capture-able device names + descriptions.
    static std::vector<std::pair<std::string, std::string>> listDevices(std::string& errorOut);

    // Opens a live capture session on the given device name.
    // snapshotLength: max bytes captured per packet.
    // promiscuous: capture all traffic on the segment, not just traffic for this host.
    // timeoutMs: read timeout passed to pcap_open_live.
    bool open(const std::string& deviceName,
              int snapshotLength,
              bool promiscuous,
              int timeoutMs,
              std::string& errorOut);

    // Compiles and applies a BPF filter expression (e.g. "tcp port 443").
    bool applyFilter(const std::string& filterExpression, std::string& errorOut);

    // Runs the capture loop, invoking onPacket for every packet that passes
    // the active filter, until stop() is called or an error occurs.
    // onPacket receives the raw packet header/data plus the link-layer header length.
    void run(const std::function<void(const struct pcap_pkthdr*, const uint8_t*)>& onPacket);

    // Signals the running capture loop to stop (safe to call from a signal handler thread).
    void stop();

    bool isOpen() const { return handle_ != nullptr; }

private:
    pcap_t* handle_ = nullptr;
    bool running_ = false;
};
