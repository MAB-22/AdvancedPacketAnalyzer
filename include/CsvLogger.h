#pragma once
#include "PacketInfo.h"
#include <fstream>
#include <string>
#include <mutex>

// Writes each captured packet to a CSV file for later analysis in
// Excel/Pandas/Wireshark-adjacent tooling. One row per packet.
class CsvLogger {
public:
    explicit CsvLogger(const std::string& filePath);
    ~CsvLogger();

    bool isOpen() const;
    void logPacket(const PacketInfo& packet);

private:
    std::ofstream file_;
    std::mutex writeMutex_;
};
