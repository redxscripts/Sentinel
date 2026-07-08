#include "RealtimeMonitor.h"
#include "ThreatDetector.h"
#include "FileUtils.h"
#include "Logger.h"

#include <algorithm>

#ifdef _WIN32
#include <shlwapi.h>
#pragma comment(lib, "shlwapi.lib")
#endif

namespace Sentinel {

    RealtimeMonitor& RealtimeMonitor::Instance() {
        static RealtimeMonitor instance;
        return instance;
    }

    bool RealtimeMonitor::Initialize() {
        if (m_initialized.load()) return true;

        m_initialized.store(true);
        Logger::Instance().Info("RealtimeMonitor initialized");
        return true;
    }

    void RealtimeMonitor::Shutdown() {
        StopMonitoring();
        m_initialized.store(false);
        Logger::Instance().Info("RealtimeMonitor shutdown complete");
    }

    void RealtimeMonitor::SetThreatCallback(ThreatCallback onThreat) {
        std::lock_guard<std::mutex> lock(m_mutex);
    }

    void RealtimeMonitor::SetProgressCallback(ProgressCallback onProgress) {
    }

    ProtectionStatus RealtimeMonitor::GetFileSystemGuardStatus() const {
        return m_fsGuard.load();
    }

    ProtectionStatus RealtimeMonitor::GetProcessGuardStatus() const {
        return m_procGuard.load();
    }

    ProtectionStatus RealtimeMonitor::GetNetworkGuardStatus() const {
        return m_netGuard.load();
    }

    ProtectionStatus RealtimeMonitor::GetRegistryGuardStatus() const {
        return m_regGuard.load();
    }

    bool RealtimeMonitor::EnableFileSystemGuard() {
        m_fsGuard.store(ProtectionStatus::Enabled);
        Logger::Instance().Info("FileSystemGuard enabled");
        return true;
    }

    bool RealtimeMonitor::DisableFileSystemGuard() {
        m_fsGuard.store(ProtectionStatus::Disabled);
        Logger::Instance().Info("FileSystemGuard disabled");
        return true;
    }

    bool RealtimeMonitor::EnableProcessGuard() {
        m_procGuard.store(ProtectionStatus::Enabled);
        Logger::Instance().Info("ProcessGuard enabled");
        return true;
    }

    bool RealtimeMonitor::DisableProcessGuard() {
        m_procGuard.store(ProtectionStatus::Disabled);
        Logger::Instance().Info("ProcessGuard disabled");
        return true;
    }

    bool RealtimeMonitor::EnableNetworkGuard() {
        m_netGuard.store(ProtectionStatus::Enabled);
        Logger::Instance().Info("NetworkGuard enabled");
        return true;
    }

    bool RealtimeMonitor::DisableNetworkGuard() {
        m_netGuard.store(ProtectionStatus::Disabled);
        Logger::Instance().Info("NetworkGuard disabled");
        return true;
    }

    bool RealtimeMonitor::EnableRegistryGuard() {
        m_regGuard.store(ProtectionStatus::Enabled);
        Logger::Instance().Info("RegistryGuard enabled");
        return true;
    }

    bool RealtimeMonitor::DisableRegistryGuard() {
        m_regGuard.store(ProtectionStatus::Disabled);
        Logger::Instance().Info("RegistryGuard disabled");
        return true;
    }

    void RealtimeMonitor::StartMonitoring() {
        if (m_monitoring.load()) return;

        m_stopRequested.store(false);
        m_monitoring.store(true);
        m_monitorThread = std::thread(&RealtimeMonitor::MonitorLoop, this);
        Logger::Instance().Info("Realtime monitoring started");
    }

    void RealtimeMonitor::StopMonitoring() {
        if (!m_monitoring.load()) return;

        m_stopRequested.store(true);
        m_monitoring.store(false);

        if (m_monitorThread.joinable()) {
            m_monitorThread.join();
        }
        Logger::Instance().Info("Realtime monitoring stopped");
    }

    bool RealtimeMonitor::IsMonitoring() const {
        return m_monitoring.load();
    }

    std::vector<ThreatInfo> RealtimeMonitor::GetRecentThreats(size_t maxCount) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_recentThreats.size() > maxCount) {
            return std::vector<ThreatInfo>(m_recentThreats.end() - maxCount, m_recentThreats.end());
        }
        return m_recentThreats;
    }

    void RealtimeMonitor::ClearRecentThreats() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_recentThreats.clear();
    }

    void RealtimeMonitor::MonitorLoop() {
        while (!m_stopRequested.load()) {
            if (m_fsGuard == ProtectionStatus::Enabled) {
            }
            if (m_procGuard == ProtectionStatus::Enabled) {
            }
            if (m_netGuard == ProtectionStatus::Enabled) {
                auto connections = NetworkMonitor::Instance().GetActiveConnections();
                for (const auto& conn : connections) {
                    if (conn.riskLevel >= ThreatSeverity::High) {
                        ProcessNetworkEvent(conn);
                    }
                }
            }
            if (m_regGuard == ProtectionStatus::Enabled) {
            }

            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        }
    }

    void RealtimeMonitor::ProcessFileEvent(const std::string& path, uint32_t pid) {
        if (m_fsGuard != ProtectionStatus::Enabled) return;

        auto analysis = ThreatDetector::Instance().AnalyzeFile(path);
        if (analysis.severity >= ThreatSeverity::Medium) {
            ThreatInfo info{};
            info.id = 0;
            info.name = "Realtime File Threat";
            info.displayName = FileUtils::Instance().GetFileName(path);
            info.type = analysis.detectedType;
            info.severity = analysis.severity;
            info.filePath = path;
            info.processId = pid;
            info.description = analysis.description;
            info.recommendation = analysis.recommendation;
            info.aiConfidence = analysis.confidence;
            info.detectedAt = std::chrono::system_clock::now();
            info.quarantined = false;
            info.whitelisted = false;

            std::lock_guard<std::mutex> lock(m_mutex);
            m_recentThreats.push_back(info);
            if (m_recentThreats.size() > 1000) {
                m_recentThreats.erase(m_recentThreats.begin());
            }
        }
    }

    void RealtimeMonitor::ProcessProcessEvent(uint32_t pid, const std::string& processPath, bool created) {
        if (m_procGuard != ProtectionStatus::Enabled) return;

        auto analysis = ThreatDetector::Instance().AnalyzeProcess(pid, processPath);
        if (analysis.severity >= ThreatSeverity::Medium) {
            ThreatInfo info{};
            info.id = 0;
            info.name = created ? "Suspicious Process Created" : "Suspicious Process Modified";
            info.displayName = FileUtils::Instance().GetFileName(processPath);
            info.type = analysis.detectedType;
            info.severity = analysis.severity;
            info.processId = pid;
            info.processName = FileUtils::Instance().GetFileName(processPath);
            info.description = analysis.description;
            info.recommendation = analysis.recommendation;
            info.aiConfidence = analysis.confidence;
            info.detectedAt = std::chrono::system_clock::now();
            info.quarantined = false;
            info.whitelisted = false;

            std::lock_guard<std::mutex> lock(m_mutex);
            m_recentThreats.push_back(info);
            if (m_recentThreats.size() > 1000) {
                m_recentThreats.erase(m_recentThreats.begin());
            }
        }
    }

    void RealtimeMonitor::ProcessNetworkEvent(const NetworkConnection& connection) {
        if (m_netGuard != ProtectionStatus::Enabled) return;

        auto analysis = ThreatDetector::Instance().AnalyzeNetworkConnection(connection);
        if (analysis.severity >= ThreatSeverity::High) {
            ThreatInfo info{};
            info.id = 0;
            info.name = analysis.detectedType == ThreatType::C2Communication ? "C2 Communication" : "Suspicious Network";
            info.displayName = connection.processName + " -> " + connection.remoteAddress;
            info.type = analysis.detectedType;
            info.severity = analysis.severity;
            info.processId = connection.pid;
            info.processName = connection.processName;
            info.description = analysis.description;
            info.recommendation = analysis.recommendation;
            info.aiConfidence = analysis.confidence;
            info.detectedAt = std::chrono::system_clock::now();
            info.quarantined = false;
            info.whitelisted = false;

            std::lock_guard<std::mutex> lock(m_mutex);
            m_recentThreats.push_back(info);
            if (m_recentThreats.size() > 1000) {
                m_recentThreats.erase(m_recentThreats.begin());
            }
        }
    }

    void RealtimeMonitor::ProcessRegistryEvent(const RegistryKeyInfo& key) {
        if (m_regGuard != ProtectionStatus::Enabled) return;

        auto analysis = ThreatDetector::Instance().AnalyzeRegistryKey(key);
        if (analysis.severity >= ThreatSeverity::Medium) {
            ThreatInfo info{};
            info.id = 0;
            info.name = "Suspicious Registry Change";
            info.displayName = key.valueName;
            info.type = analysis.detectedType;
            info.severity = analysis.severity;
            info.filePath = key.path;
            info.description = analysis.description;
            info.recommendation = analysis.recommendation;
            info.aiConfidence = analysis.confidence;
            info.detectedAt = std::chrono::system_clock::now();
            info.quarantined = false;
            info.whitelisted = false;

            std::lock_guard<std::mutex> lock(m_mutex);
            m_recentThreats.push_back(info);
            if (m_recentThreats.size() > 1000) {
                m_recentThreats.erase(m_recentThreats.begin());
            }
        }
    }

}
