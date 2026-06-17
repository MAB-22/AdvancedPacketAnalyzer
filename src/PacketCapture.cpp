#include "PacketCapture.h"
#include <iostream>

PacketCapture::~PacketCapture() {
    if (handle_) {
        pcap_close(handle_);
        handle_ = nullptr;
    }
}

std::vector<std::pair<std::string, std::string>> PacketCapture::listDevices(std::string& errorOut) {
    std::vector<std::pair<std::string, std::string>> devices;

    pcap_if_t* allDevices = nullptr;
    char errbuf[PCAP_ERRBUF_SIZE];

    if (pcap_findalldevs(&allDevices, errbuf) == -1) {
        errorOut = errbuf;
        return devices;
    }

    for (pcap_if_t* d = allDevices; d != nullptr; d = d->next) {
        std::string name = d->name ? d->name : "";
        std::string description = d->description ? d->description : "(no description)";
        devices.emplace_back(name, description);
    }

    pcap_freealldevs(allDevices);
    return devices;
}

bool PacketCapture::open(const std::string& deviceName,
                          int snapshotLength,
                          bool promiscuous,
                          int timeoutMs,
                          std::string& errorOut) {
    char errbuf[PCAP_ERRBUF_SIZE];

    handle_ = pcap_open_live(
        deviceName.c_str(),
        snapshotLength,
        promiscuous ? 1 : 0,
        timeoutMs,
        errbuf
    );

    if (handle_ == nullptr) {
        errorOut = errbuf;
        return false;
    }

    return true;
}

bool PacketCapture::applyFilter(const std::string& filterExpression, std::string& errorOut) {
    if (!handle_) {
        errorOut = "Capture handle is not open.";
        return false;
    }

    if (filterExpression.empty()) {
        return true; // nothing to apply, not an error
    }

    bpf_program compiledFilter;

    if (pcap_compile(handle_, &compiledFilter, filterExpression.c_str(), 1, PCAP_NETMASK_UNKNOWN) == -1) {
        errorOut = pcap_geterr(handle_);
        return false;
    }

    if (pcap_setfilter(handle_, &compiledFilter) == -1) {
        errorOut = pcap_geterr(handle_);
        pcap_freecode(&compiledFilter);
        return false;
    }

    pcap_freecode(&compiledFilter);
    return true;
}

void PacketCapture::run(const std::function<void(const struct pcap_pkthdr*, const uint8_t*)>& onPacket) {
    if (!handle_) return;

    running_ = true;

    struct pcap_pkthdr* header;
    const uint8_t* packetData;

    while (running_) {
        int result = pcap_next_ex(handle_, &header, &packetData);

        if (result == 1) {
            onPacket(header, packetData);
        } else if (result == 0) {
            // Timeout elapsed, no packet — loop again so we can check running_.
            continue;
        } else if (result == -1) {
            std::cerr << "[!] Error reading packet: " << pcap_geterr(handle_) << "\n";
            break;
        } else if (result == -2) {
            // EOF (only relevant for offline captures from a file)
            break;
        }
    }
}

void PacketCapture::stop() {
    running_ = false;
}
