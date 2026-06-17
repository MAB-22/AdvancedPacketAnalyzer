#pragma once
#include <string>
#include <vector>

// Parses argv into a simple options struct. No external dependency —
// just enough hand-rolled parsing to support the flags this tool needs.
struct CommandLineOptions {
    bool listDevicesOnly = false;
    bool showHelp = false;

    int deviceIndex = -1;          // 1-based index, as printed by --list
    std::string bpfFilter;         // raw BPF expression, e.g. "tcp port 443"
    std::string protocolFilter;    // "tcp" | "udp" | "icmp" | "" (no extra filter)
    std::string csvLogPath;        // empty = logging disabled

    int portScanThreshold = 15;
    int synFloodThreshold = 50;
    int detectionWindowSeconds = 10;

    static CommandLineOptions parse(int argc, char* argv[]);
    static void printUsage();
};
