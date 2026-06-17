#include "CommandLineOptions.h"
#include <iostream>
#include <algorithm>

namespace {
    std::string toLower(std::string s) {
        std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return std::tolower(c); });
        return s;
    }
}

CommandLineOptions CommandLineOptions::parse(int argc, char* argv[]) {
    CommandLineOptions options;

    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];

        if (arg == "--list" || arg == "-l") {
            options.listDevicesOnly = true;
        } else if (arg == "--help" || arg == "-h") {
            options.showHelp = true;
        } else if ((arg == "--interface" || arg == "-i") && i + 1 < argc) {
            options.deviceIndex = std::stoi(argv[++i]);
        } else if ((arg == "--filter" || arg == "-f") && i + 1 < argc) {
            options.bpfFilter = argv[++i];
        } else if ((arg == "--protocol" || arg == "-p") && i + 1 < argc) {
            options.protocolFilter = toLower(argv[++i]);
        } else if ((arg == "--log" || arg == "-o") && i + 1 < argc) {
            options.csvLogPath = argv[++i];
        } else if (arg == "--portscan-threshold" && i + 1 < argc) {
            options.portScanThreshold = std::stoi(argv[++i]);
        } else if (arg == "--synflood-threshold" && i + 1 < argc) {
            options.synFloodThreshold = std::stoi(argv[++i]);
        } else if (arg == "--window" && i + 1 < argc) {
            options.detectionWindowSeconds = std::stoi(argv[++i]);
        } else {
            std::cerr << "[!] Unknown argument: " << arg << "\n";
            options.showHelp = true;
        }
    }

    return options;
}

void CommandLineOptions::printUsage() {
    std::cout <<
        "Advanced Packet Analyzer\n"
        "Usage:\n"
        "  AdvancedPacketAnalyzer.exe --list\n"
        "  AdvancedPacketAnalyzer.exe -i <index> [options]\n\n"
        "Options:\n"
        "  -l, --list                  List available capture interfaces and exit\n"
        "  -i, --interface <index>     Interface index from --list to capture on\n"
        "  -f, --filter \"<bpf expr>\"   BPF capture filter, e.g. \"tcp port 443\"\n"
        "  -p, --protocol <tcp|udp|icmp>  Show only this protocol (display-level filter)\n"
        "  -o, --log <path.csv>        Write all captured packets to a CSV file\n"
        "      --portscan-threshold N  Distinct ports from one source to flag a scan (default 15)\n"
        "      --synflood-threshold N  SYN packets from one source to flag a flood (default 50)\n"
        "      --window N               Detection sliding window in seconds (default 10)\n"
        "  -h, --help                  Show this help message\n\n"
        "Examples:\n"
        "  AdvancedPacketAnalyzer.exe --list\n"
        "  AdvancedPacketAnalyzer.exe -i 3 -f \"tcp port 80\" -o capture.csv\n"
        "  AdvancedPacketAnalyzer.exe -i 3 -p icmp\n";
}
