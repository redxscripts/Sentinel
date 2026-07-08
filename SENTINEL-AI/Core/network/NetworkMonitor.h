#pragma once

#include "CommonTypes.h"
#include <string>
#include <vector>
#include <mutex>
#include <cstdint>
#include <atomic>
#include <thread>
#include <unordered_map>
#include <chrono>

#ifdef _WIN32
#include <windows.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#endif

namespace Sentinel {

    struct TrafficStats {
        uint64_t bytesSent;
        uint64_t bytesReceived;
        uint64_t packetsSent;
        uint64_t packetsReceived;
        std::chrono::system_clock::time_point timestamp;
    };

    struct FirewallRule {
        uint64_t id;
        std::string name;
        std::string description;
        std::string action;
        std::string direction;
        std::string protocol;
        std::string localAddress;
        uint16_t localPort;
        std::string remoteAddress;
        uint16_t remotePort;
        bool enabled;
        ThreatSeverity severity;
    };

    class NetworkMonitor {
    public:
        static NetworkMonitor& Instance();

        bool Initialize();
        void Shutdown();

        void SetThreatCallback(ThreatCallback onThreat);
        void SetProgressCallback(ProgressCallback onProgress);

        std::vector<NetworkConnection> GetActiveConnections();
        std::vector<NetworkConnection> GetSuspiciousConnections();
        std::vector<NetworkConnection> GetC2Connections();

        bool BlockConnection(const NetworkConnection& connection);
        bool UnblockConnection(const NetworkConnection& connection);
        std::vector<NetworkConnection> GetBlockedConnections();

        std::vector<FirewallRule> GetFirewallRules();
        bool AddFirewallRule(const FirewallRule& rule);
        bool RemoveFirewallRule(uint64_t id);
        bool UpdateFirewallRule(const FirewallRule& rule);

        TrafficStats GetTrafficStats();
        std::vector<TrafficStats> GetTrafficHistory(size_t count = 100);

        std::vector<std::string> GetDNSRequests(size_t maxCount = 100);
        bool BlockIP(const std::string& ipAddress);
        bool UnblockIP(const std::string& ipAddress);
        std::vector<std::string> GetBlockedIPs();

        bool IsKnownC2Server(const std::string& ipAddress, uint16_t port);
        bool IsKnownMaliciousIP(const std::string& ipAddress);
        std::string ResolveIPToCountry(const std::string& ipAddress);
        std::string ResolveIPToOrganization(const std::string& ipAddress);

        std::vector<std::string> DetectDataExfiltration();
        std::vector<std::string> DetectDNSTunneling();
        std::vector<std::string> DetectPortScanning();

        void StartMonitoring();
        void StopMonitoring();
        bool IsMonitoring() const;

    private:
        NetworkMonitor() = default;
        NetworkMonitor(const NetworkMonitor&) = delete;
        NetworkMonitor& operator=(const NetworkMonitor&) = delete;

        void MonitorLoop();
        void UpdateConnections();
        void AnalyzeTrafficPatterns();

        std::atomic<bool> m_initialized{false};
        std::atomic<bool> m_monitoring{false};
        std::atomic<bool> m_stopRequested{false};
        std::thread m_monitorThread;
        mutable std::mutex m_mutex;

        std::vector<NetworkConnection> m_connections;
        std::vector<FirewallRule> m_firewallRules;
        std::vector<std::string> m_blockedIPs;
        std::vector<TrafficStats> m_trafficHistory;
        TrafficStats m_currentStats;
        std::unordered_map<std::string, std::vector<TrafficStats>> m_connectionStats;
    };

}
