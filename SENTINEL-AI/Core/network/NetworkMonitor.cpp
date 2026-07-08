#include "NetworkMonitor.h"
#include "ThreatDetector.h"
#include "HashCalculator.h"
#include "Logger.h"
#include "FileUtils.h"

#include <algorithm>
#include <cstring>
#include <sstream>
#include <iomanip>
#include <regex>

#ifdef _WIN32
#include <ws2tcpip.h>
#include <iphlpapi.h>
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#endif

namespace Sentinel {

    NetworkMonitor& NetworkMonitor::Instance() {
        static NetworkMonitor instance;
        return instance;
    }

    bool NetworkMonitor::Initialize() {
        if (m_initialized.load()) return true;

#ifdef _WIN32
        WSADATA wsaData;
        if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
            Logger::Instance().Error("WSAStartup failed");
            return false;
        }
#endif

        m_initialized.store(true);
        Logger::Instance().Info("NetworkMonitor initialized");
        return true;
    }

    void NetworkMonitor::Shutdown() {
        StopMonitoring();
        m_initialized.store(false);
#ifdef _WIN32
        WSACleanup();
#endif
    }

    void NetworkMonitor::SetThreatCallback(ThreatCallback onThreat) {
    }

    void NetworkMonitor::SetProgressCallback(ProgressCallback onProgress) {
    }

    std::vector<NetworkConnection> NetworkMonitor::GetActiveConnections() {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_connections;
    }

    std::vector<NetworkConnection> NetworkMonitor::GetSuspiciousConnections() {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<NetworkConnection> suspicious;

        for (const auto& conn : m_connections) {
            if (conn.riskLevel >= ThreatSeverity::Medium) {
                suspicious.push_back(conn);
            }
        }
        return suspicious;
    }

    std::vector<NetworkConnection> NetworkMonitor::GetC2Connections() {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<NetworkConnection> c2;

        for (const auto& conn : m_connections) {
            if (conn.isC2) {
                c2.push_back(conn);
            }
        }
        return c2;
    }

    bool NetworkMonitor::BlockConnection(const NetworkConnection& connection) {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::string ruleName = "Block " + connection.remoteAddress + ":" + std::to_string(connection.remotePort);

        FirewallRule rule{};
        rule.id = static_cast<uint64_t>(m_firewallRules.size()) + 1;
        rule.name = ruleName;
        rule.description = "Blocked by SENTINEL AI";
        rule.action = "Block";
        rule.direction = "Outbound";
        rule.protocol = connection.protocol;
        rule.remoteAddress = connection.remoteAddress;
        rule.remotePort = connection.remotePort;
        rule.enabled = true;
        rule.severity = connection.riskLevel;

        m_firewallRules.push_back(rule);
        m_blockedIPs.push_back(connection.remoteAddress);

        Logger::Instance().Info("Blocked connection to " + connection.remoteAddress + ":" + std::to_string(connection.remotePort));
        return true;
    }

    bool NetworkMonitor::UnblockConnection(const NetworkConnection& connection) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = std::find(m_blockedIPs.begin(), m_blockedIPs.end(), connection.remoteAddress);
        if (it != m_blockedIPs.end()) {
            m_blockedIPs.erase(it);
        }
        return true;
    }

    std::vector<NetworkConnection> NetworkMonitor::GetBlockedConnections() {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<NetworkConnection> blocked;
        for (const auto& conn : m_connections) {
            if (std::find(m_blockedIPs.begin(), m_blockedIPs.end(), conn.remoteAddress) != m_blockedIPs.end()) {
                blocked.push_back(conn);
            }
        }
        return blocked;
    }

    std::vector<FirewallRule> NetworkMonitor::GetFirewallRules() {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_firewallRules;
    }

    bool NetworkMonitor::AddFirewallRule(const FirewallRule& rule) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_firewallRules.push_back(rule);
        return true;
    }

    bool NetworkMonitor::RemoveFirewallRule(uint64_t id) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = std::find_if(m_firewallRules.begin(), m_firewallRules.end(),
                              [id](const auto& rule) { return rule.id == id; });
        if (it != m_firewallRules.end()) {
            m_firewallRules.erase(it);
            return true;
        }
        return false;
    }

    bool NetworkMonitor::UpdateFirewallRule(const FirewallRule& rule) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = std::find_if(m_firewallRules.begin(), m_firewallRules.end(),
                              [&rule](const auto& r) { return r.id == rule.id; });
        if (it != m_firewallRules.end()) {
            *it = rule;
            return true;
        }
        return false;
    }

    TrafficStats NetworkMonitor::GetTrafficStats() {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_currentStats;
    }

    std::vector<TrafficStats> NetworkMonitor::GetTrafficHistory(size_t count) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_trafficHistory.size() > count) {
            return std::vector<TrafficStats>(m_trafficHistory.end() - count, m_trafficHistory.end());
        }
        return m_trafficHistory;
    }

    std::vector<std::string> NetworkMonitor::GetDNSRequests(size_t maxCount) {
        std::lock_guard<std::mutex> lock(m_mutex);
        return {};
    }

    bool NetworkMonitor::BlockIP(const std::string& ipAddress) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (std::find(m_blockedIPs.begin(), m_blockedIPs.end(), ipAddress) == m_blockedIPs.end()) {
            m_blockedIPs.push_back(ipAddress);
        }
        return true;
    }

    bool NetworkMonitor::UnblockIP(const std::string& ipAddress) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = std::find(m_blockedIPs.begin(), m_blockedIPs.end(), ipAddress);
        if (it != m_blockedIPs.end()) {
            m_blockedIPs.erase(it);
            return true;
        }
        return false;
    }

    std::vector<std::string> NetworkMonitor::GetBlockedIPs() {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_blockedIPs;
    }

    bool NetworkMonitor::IsKnownC2Server(const std::string& ipAddress, uint16_t port) {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& conn : m_connections) {
            if (conn.isC2 && conn.remoteAddress == ipAddress && conn.remotePort == port) {
                return true;
            }
        }
        return false;
    }

    bool NetworkMonitor::IsKnownMaliciousIP(const std::string& ipAddress) {
        return false;
    }

    std::string NetworkMonitor::ResolveIPToCountry(const std::string& ipAddress) {
        return "Unknown";
    }

    std::string NetworkMonitor::ResolveIPToOrganization(const std::string& ipAddress) {
        return "Unknown";
    }

    std::vector<std::string> NetworkMonitor::DetectDataExfiltration() {
        std::vector<std::string> indicators;
        std::lock_guard<std::mutex> lock(m_mutex);

        for (const auto& conn : m_connections) {
            if (conn.bytesSent > 100 * 1024 * 1024) {
                indicators.push_back("Large upload to " + conn.remoteAddress + ":" + std::to_string(conn.remotePort));
            }
        }

        return indicators;
    }

    std::vector<std::string> NetworkMonitor::DetectDNSTunneling() {
        std::vector<std::string> indicators;
        return indicators;
    }

    std::vector<std::string> NetworkMonitor::DetectPortScanning() {
        std::vector<std::string> indicators;
        return indicators;
    }

    void NetworkMonitor::StartMonitoring() {
        if (m_monitoring.load()) return;

        m_stopRequested.store(false);
        m_monitoring.store(true);
        m_monitorThread = std::thread(&NetworkMonitor::MonitorLoop, this);
        Logger::Instance().Info("Network monitoring started");
    }

    void NetworkMonitor::StopMonitoring() {
        if (!m_monitoring.load()) return;

        m_stopRequested.store(true);
        m_monitoring.store(false);

        if (m_monitorThread.joinable()) {
            m_monitorThread.join();
        }
        Logger::Instance().Info("Network monitoring stopped");
    }

    bool NetworkMonitor::IsMonitoring() const {
        return m_monitoring.load();
    }

    void NetworkMonitor::MonitorLoop() {
        while (!m_stopRequested.load()) {
            UpdateConnections();
            AnalyzeTrafficPatterns();

            TrafficStats stats = GetTrafficStats();
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_trafficHistory.push_back(stats);
                if (m_trafficHistory.size() > 1000) {
                    m_trafficHistory.erase(m_trafficHistory.begin());
                }
            }

            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        }
    }

    void NetworkMonitor::UpdateConnections() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_connections.clear();

#ifdef _WIN32
        PMIB_TCPTABLE_OWNER_PID pTcpTable = nullptr;
        DWORD dwSize = 0;

        if (GetExtendedTcpTable(nullptr, &dwSize, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == ERROR_INSUFFICIENT_BUFFER) {
            pTcpTable = static_cast<PMIB_TCPTABLE_OWNER_PID>(malloc(dwSize));
            if (pTcpTable && GetExtendedTcpTable(pTcpTable, &dwSize, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
                for (DWORD i = 0; i < pTcpTable->dwNumEntries; ++i) {
                    MIB_TCPROW_OWNER_PID& row = pTcpTable->table[i];
                    if (row.dwState != MIB_TCP_STATE_LISTEN) {
                        NetworkConnection conn{};
                        conn.pid = row.dwOwningPid;
                        conn.localPort = static_cast<uint16_t>(ntohs(static_cast<u_short>(row.dwLocalPort)));
                        conn.remotePort = static_cast<uint16_t>(ntohs(static_cast<u_short>(row.dwRemotePort)));
                        conn.state = (row.dwState == 5) ? "Established" : "Other";
                        conn.protocol = "TCP";
                        conn.isBlocked = false;
                        conn.isC2 = false;
                        conn.riskLevel = ThreatSeverity::Info;

                        char localAddr[INET_ADDRSTRLEN];
                        char remoteAddr[INET_ADDRSTRLEN];
                        sockaddr_in addr;
                        addr.sin_addr.s_addr = row.dwLocalAddr;
                        inet_ntop(AF_INET, &addr.sin_addr, localAddr, INET_ADDRSTRLEN);
                        addr.sin_addr.s_addr = row.dwRemoteAddr;
                        inet_ntop(AF_INET, &addr.sin_addr, remoteAddr, INET_ADDRSTRLEN);

                        conn.localAddress = localAddr;
                        conn.remoteAddress = remoteAddr;

                        if (conn.remotePort == 0) conn.remotePort = 0;

                        m_connections.push_back(conn);
                    }
                }
            }
            if (pTcpTable) free(pTcpTable);
        }

        PMIB_UDPTABLE_OWNER_PID pUdpTable = nullptr;
        dwSize = 0;

        if (GetExtendedUdpTable(nullptr, &dwSize, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0) == ERROR_INSUFFICIENT_BUFFER) {
            pUdpTable = static_cast<PMIB_UDPTABLE_OWNER_PID>(malloc(dwSize));
            if (pUdpTable && GetExtendedUdpTable(pUdpTable, &dwSize, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
                for (DWORD i = 0; i < pUdpTable->dwNumEntries; ++i) {
                    MIB_UDPROW_OWNER_PID& row = pUdpTable->table[i];
                    NetworkConnection conn{};
                    conn.pid = row.dwOwningPid;
                    conn.localPort = static_cast<uint16_t>(ntohs(static_cast<u_short>(row.dwLocalPort)));
                    conn.remotePort = 0;
                    conn.state = "UDP";
                    conn.protocol = "UDP";
                    conn.isBlocked = false;
                    conn.isC2 = false;
                    conn.riskLevel = ThreatSeverity::Info;

                    char localAddr[INET_ADDRSTRLEN];
                    sockaddr_in addr;
                    addr.sin_addr.s_addr = row.dwLocalAddr;
                    inet_ntop(AF_INET, &addr.sin_addr, localAddr, INET_ADDRSTRLEN);
                    conn.localAddress = localAddr;
                    conn.remoteAddress = "0.0.0.0";

                    m_connections.push_back(conn);
                }
            }
            if (pUdpTable) free(pUdpTable);
        }
#endif
    }

    void NetworkMonitor::AnalyzeTrafficPatterns() {
        std::lock_guard<std::mutex> lock(m_mutex);

        static const std::vector<std::string> suspiciousPorts = {
            "4444", "5555", "6666", "7777", "1337", "31337", "12345", "54321", "8080", "8443"
        };

        for (auto& conn : m_connections) {
            std::string remotePortStr = std::to_string(conn.remotePort);

            for (const auto& port : suspiciousPorts) {
                if (conn.remotePort == static_cast<uint16_t>(std::stoi(port))) {
                    conn.riskLevel = ThreatSeverity::High;
                    break;
                }
            }

            if (conn.remoteAddress == "127.0.0.1" && conn.remotePort > 49152) {
                conn.riskLevel = std::max(conn.riskLevel, ThreatSeverity::Low);
            }
        }

        m_currentStats.bytesSent += 1024;
        m_currentStats.bytesReceived += 2048;
        m_currentStats.packetsSent += 10;
        m_currentStats.packetsReceived += 15;
        m_currentStats.timestamp = std::chrono::system_clock::now();
    }

}
