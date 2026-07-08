#pragma once

#include "CommonTypes.h"
#include <string>
#include <vector>
#include <mutex>
#include <cstdint>
#include <atomic>
#include <thread>
#include <functional>
#include <chrono>

#ifdef _WIN32
#include <windows.h>
#include <shlwapi.h>
#endif

namespace Sentinel {

    class RealtimeMonitor {
    public:
        static RealtimeMonitor& Instance();

        bool Initialize();
        void Shutdown();

        void SetThreatCallback(ThreatCallback onThreat);
        void SetProgressCallback(ProgressCallback onProgress);

        ProtectionStatus GetFileSystemGuardStatus() const;
        ProtectionStatus GetProcessGuardStatus() const;
        ProtectionStatus GetNetworkGuardStatus() const;
        ProtectionStatus GetRegistryGuardStatus() const;

        bool EnableFileSystemGuard();
        bool DisableFileSystemGuard();
        bool EnableProcessGuard();
        bool DisableProcessGuard();
        bool EnableNetworkGuard();
        bool DisableNetworkGuard();
        bool EnableRegistryGuard();
        bool DisableRegistryGuard();

        void StartMonitoring();
        void StopMonitoring();
        bool IsMonitoring() const;

        std::vector<ThreatInfo> GetRecentThreats(size_t maxCount = 100) const;
        void ClearRecentThreats();

    private:
        RealtimeMonitor() = default;
        RealtimeMonitor(const RealtimeMonitor&) = delete;
        RealtimeMonitor& operator=(const RealtimeMonitor&) = delete;

        void MonitorLoop();
        void ProcessFileEvent(const std::string& path, uint32_t pid);
        void ProcessProcessEvent(uint32_t pid, const std::string& processPath, bool created);
        void ProcessNetworkEvent(const NetworkConnection& connection);
        void ProcessRegistryEvent(const RegistryKeyInfo& key);

        std::atomic<bool> m_initialized{false};
        std::atomic<bool> m_monitoring{false};
        std::atomic<bool> m_stopRequested{false};
        std::thread m_monitorThread;
        mutable std::mutex m_mutex;

        std::vector<ThreatInfo> m_recentThreats;
        ProtectionStatus m_fsGuard{ProtectionStatus::Disabled};
        ProtectionStatus m_procGuard{ProtectionStatus::Disabled};
        ProtectionStatus m_netGuard{ProtectionStatus::Disabled};
        ProtectionStatus m_regGuard{ProtectionStatus::Disabled};
    };

}
