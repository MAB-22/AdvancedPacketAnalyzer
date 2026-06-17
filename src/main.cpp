#include <iostream>
#include <memory>
#include <csignal>
#include <chrono>
#include <winsock2.h>

#include "CommandLineOptions.h"
#include "PacketCapture.h"
#include "PacketDecoder.h"
#include "ConsoleReporter.h"
#include "CsvLogger.h"
#include "AnomalyDetector.h"
#include "TrafficStatistics.h"

namespace {
    PacketCapture* g_activeCapture = nullptr;

    // Plain cmd.exe doesn't interpret ANSI color escape codes or render
    // UTF-8 by default — it prints them as literal text and mangles
    // non-ASCII characters like the em dash used in our reports. This
    // turns both on for the current console session so colored output
    // and special characters render correctly without requiring the
    // user to switch to Windows Terminal.
    void enableModernConsoleOutput() {
        HANDLE stdoutHandle = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD consoleMode = 0;
        if (GetConsoleMode(stdoutHandle, &consoleMode)) {
            SetConsoleMode(stdoutHandle, consoleMode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
        SetConsoleOutputCP(CP_UTF8);
    }

    // Console control handler so Ctrl+C stops the capture loop cleanly and
    // lets us print a summary, rather than killing the process mid-packet.
    BOOL WINAPI consoleCtrlHandler(DWORD ctrlType) {
        if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_CLOSE_EVENT) {
            if (g_activeCapture) {
                g_activeCapture->stop();
            }
            return TRUE;
        }
        return FALSE;
    }

    bool matchesProtocolFilter(const PacketInfo& packet, const std::string& protocolFilter) {
        if (protocolFilter.empty()) return true;
        if (protocolFilter == "tcp")  return packet.isTcp;
        if (protocolFilter == "udp")  return packet.isUdp;
        if (protocolFilter == "icmp") return packet.isIcmp;
        return true; // unrecognized filter value — don't silently drop everything
    }
}

int main(int argc, char* argv[]) {
    enableModernConsoleOutput();

    CommandLineOptions options = CommandLineOptions::parse(argc, argv);

    if (options.showHelp) {
        CommandLineOptions::printUsage();
        return 0;
    }

    std::string errorMessage;
    auto devices = PacketCapture::listDevices(errorMessage);

    if (devices.empty()) {
        std::cerr << "[!] No capture devices found. Is Npcap/WinPcap installed? "
                   << errorMessage << "\n";
        return 1;
    }

    if (options.listDevicesOnly) {
        std::cout << "Available capture interfaces:\n\n";
        for (size_t i = 0; i < devices.size(); i++) {
            std::cout << "  [" << (i + 1) << "] " << devices[i].second
                       << "  (" << devices[i].first << ")\n";
        }
        std::cout << "\nRun again with -i <index> to capture on one of these.\n";
        return 0;
    }

    if (options.deviceIndex < 1 || options.deviceIndex > (int)devices.size()) {
        std::cerr << "[!] Please choose a valid interface with -i <index>. "
                      "Run with --list to see available interfaces.\n";
        return 1;
    }

    const auto& chosenDevice = devices[options.deviceIndex - 1];

    PacketCapture capture;
    if (!capture.open(chosenDevice.first, 65536, /*promiscuous=*/true, /*timeoutMs=*/1000, errorMessage)) {
        std::cerr << "[!] Unable to open adapter: " << errorMessage << "\n";
        return 1;
    }

    if (!options.bpfFilter.empty()) {
        if (!capture.applyFilter(options.bpfFilter, errorMessage)) {
            std::cerr << "[!] Invalid filter expression: " << errorMessage << "\n";
            return 1;
        }
    }

    std::unique_ptr<CsvLogger> csvLogger;
    if (!options.csvLogPath.empty()) {
        csvLogger = std::make_unique<CsvLogger>(options.csvLogPath);
        if (!csvLogger->isOpen()) {
            std::cerr << "[!] Could not open log file for writing: " << options.csvLogPath << "\n";
            csvLogger.reset();
        }
    }

    AnomalyDetector anomalyDetector(options.portScanThreshold, options.synFloodThreshold, options.detectionWindowSeconds);
    TrafficStatistics statistics;

    g_activeCapture = &capture;
    SetConsoleCtrlHandler(consoleCtrlHandler, TRUE);

    ConsoleReporter::printBanner(chosenDevice.second, options.bpfFilter);

    int packetIndex = 0;
    auto captureStartTime = std::chrono::steady_clock::now();

    capture.run([&](const struct pcap_pkthdr* header, const uint8_t* data) {
        auto decoded = PacketDecoder::decode(header, data);
        if (!decoded.has_value()) return;

        const PacketInfo& packet = decoded.value();

        statistics.record(packet);

        if (csvLogger) {
            csvLogger->logPacket(packet);
        }

        std::string alert = anomalyDetector.inspect(packet);
        if (!alert.empty()) {
            std::cout << "\033[1;31m" << alert << "\033[0m\n";
        }

        if (matchesProtocolFilter(packet, options.protocolFilter)) {
            packetIndex++;
            ConsoleReporter::printPacket(packet, packetIndex);
        }
    });

    auto captureEndTime = std::chrono::steady_clock::now();
    double durationSeconds = std::chrono::duration<double>(captureEndTime - captureStartTime).count();

    ConsoleReporter::printSummary(
        statistics.totalPackets(),
        statistics.tcpCount(),
        statistics.udpCount(),
        statistics.icmpCount(),
        statistics.otherCount(),
        durationSeconds
    );

    auto topTalkers = statistics.topTalkers(5);
    if (!topTalkers.empty()) {
        std::cout << "\nTop talkers:\n";
        for (const auto& [ip, count] : topTalkers) {
            std::cout << "  " << ip << "  —  " << count << " packets\n";
        }
    }

    return 0;
}
