#pragma once

#include "CommonTypes.h"
#include <string>
#include <vector>
#include <mutex>
#include <cstdint>
#include <atomic>
#include <unordered_map>
#include <thread>
#include <regex>

#ifdef _WIN32
#include <windows.h>
#include <winreg.h>
#endif

namespace Sentinel {

    struct RegistryValue {
        std::string keyPath;
        std::string valueName;
        std::string valueData;
        uint32_t valueType;
        bool isStartupEntry;
        bool isPersistenceMechanism;
        ThreatSeverity riskLevel;
        std::string description;
    };

    class RegistryScanner {
    public:
        static RegistryScanner& Instance();

        bool Initialize();
        void Shutdown();

        void SetThreatCallback(ThreatCallback onThreat);
        void SetProgressCallback(ProgressCallback onProgress);

        std::vector<RegistryKeyInfo> ScanRegistry();
        std::vector<RegistryKeyInfo> ScanStartupEntries();
        std::vector<RegistryKeyInfo> ScanPersistenceMechanisms();
        std::vector<RegistryKeyInfo> ScanServices();

        std::vector<std::string> GetStartupEntries();
        std::vector<std::string> GetRunKeys();
        std::vector<std::string> GetServices();

        bool DeleteRegistryValue(const std::string& keyPath, const std::string& valueName);
        bool DeleteRegistryKey(const std::string& keyPath);
        bool SetRegistryValue(const std::string& keyPath, const std::string& valueName,
                             const std::string& valueData, uint32_t type = REG_SZ);

        bool IsPersistenceMechanism(const std::string& keyPath, const std::string& valueData);
        bool IsSuspiciousRegistryValue(const std::string& valueData, const std::string& valueName);

        std::vector<std::string> GetRegistryPaths(const std::string& hive, const std::string& subkey);
        std::vector<std::string> EnumerateValues(const std::string& fullKeyPath);

        void MonitorRegistryChanges();
        void StopRegistryMonitoring();
        bool IsMonitoring() const;

    private:
        RegistryScanner() = default;
        RegistryScanner(const RegistryScanner&) = delete;
        RegistryScanner& operator=(const RegistryScanner&) = delete;

        std::vector<RegistryKeyInfo> ScanHive(HKEY hRoot, const std::string& subkey);
        std::vector<RegistryKeyInfo> ScanKeyRecursive(HKEY hRoot, const std::string& subkey);
        RegistryKeyInfo AnalyzeRegistryValue(const std::string& fullPath, const std::string& valueName,
                                             const std::string& valueData, uint32_t type);

        bool IsKnownPersistenceKey(const std::string& keyPath);
        bool ContainsSuspiciousContent(const std::string& data);
        std::vector<std::string> ExtractPaths(const std::string& data);

        std::atomic<bool> m_initialized{false};
        std::atomic<bool> m_monitoring{false};
        std::atomic<bool> m_stopRequested{false};
        std::thread m_monitorThread;
        mutable std::mutex m_mutex;

        std::vector<std::string> m_startupPaths;
        std::vector<std::string> m_persistencePaths;
    };

}
