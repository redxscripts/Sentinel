#include "ScanEngine.h"
#include "Logger.h"

#include <iostream>
#include <string>
#include <chrono>

int main(int argc, char* argv[]) {
    Sentinel::Logger::Instance().Initialize("logs");

    std::cout << "=== SENTINEL AI Engine v4.0.0 ===\n";
    std::cout << "Next-Gen Threat Intelligence Platform\n\n";

    if (!Sentinel::ScanEngine::Instance().Initialize()) {
        std::cerr << "Failed to initialize scan engine\n";
        return 1;
    }

    if (argc > 1) {
        std::string arg = argv[1];
        if (arg == "--quick") {
            std::cout << "Starting Quick Scan...\n";
            auto result = Sentinel::ScanEngine::Instance().QuickScan();
            std::cout << "Scan completed. Threats found: " << result.threatsFound << "\n";
        } else if (arg == "--full") {
            std::cout << "Starting Full Scan...\n";
            auto result = Sentinel::ScanEngine::Instance().FullScan();
            std::cout << "Scan completed. Threats found: " << result.threatsFound << "\n";
        } else if (arg == "--memory") {
            std::cout << "Starting Memory Scan...\n";
            auto result = Sentinel::ScanEngine::Instance().MemoryScan();
            std::cout << "Scan completed. Threats found: " << result.threatsFound << "\n";
        } else if (arg == "--network") {
            std::cout << "Starting Network Scan...\n";
            auto result = Sentinel::ScanEngine::Instance().NetworkScan();
            std::cout << "Scan completed. Threats found: " << result.threatsFound << "\n";
        } else if (arg == "--registry") {
            std::cout << "Starting Registry Scan...\n";
            auto result = Sentinel::ScanEngine::Instance().RegistryScan();
            std::cout << "Scan completed. Threats found: " << result.threatsFound << "\n";
        } else if (arg == "--scan" && argc > 2) {
            std::vector<std::string> paths;
            for (int i = 2; i < argc; ++i) {
                paths.push_back(argv[i]);
            }
            std::cout << "Starting Custom Scan on " << paths.size() << " paths...\n";
            auto result = Sentinel::ScanEngine::Instance().CustomScan(paths);
            std::cout << "Scan completed. Files scanned: " << result.totalFilesScanned
                      << ", Threats found: " << result.threatsFound << "\n";
        } else {
            std::cout << "Usage:\n";
            std::cout << "  sentinel --quick       Quick scan\n";
            std::cout << "  sentinel --full        Full system scan\n";
            std::cout << "  sentinel --memory      Memory scan\n";
            std::cout << "  sentinel --network     Network scan\n";
            std::cout << "  sentinel --registry    Registry scan\n";
            std::cout << "  sentinel --scan <path> [paths...]  Custom scan\n";
        }
    } else {
        std::cout << "No scan specified. Use --quick, --full, --memory, --network, --registry, or --scan <path>\n";
    }

    Sentinel::ScanEngine::Instance().Shutdown();
    Sentinel::Logger::Instance().Flush();

    return 0;
}
