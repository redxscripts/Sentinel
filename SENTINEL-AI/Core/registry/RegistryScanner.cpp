#include "RegistryScanner.h"
#include "ThreatDetector.h"
#include "FileUtils.h"
#include "Logger.h"

#include <algorithm>
#include <cstring>
#include <regex>
#include <sstream>

#ifdef _WIN32
#include <winreg.h>
#pragma comment(lib, "advapi32.lib")
#endif

namespace Sentinel {

    RegistryScanner& RegistryScanner::Instance() {
        static RegistryScanner instance;
        return instance;
    }

    bool RegistryScanner::Initialize() {
        if (m_initialized.load()) return true;

        m_startupPaths = {
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServices",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx",
            "SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders"
        };

        m_persistencePaths = {
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "SYSTEM\\CurrentControlSet\\Services",
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServices",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\Debugger",
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\SpecialAccounts\\UserList",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders",
            "SOFTWARE\\Classes\\exefile\\shell\\open\\command",
            "SOFTWARE\\Classes\\comfile\\shell\\open\\command",
            "SOFTWARE\\Classes\\batfile\\shell\\open\\command",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved"
        };

        m_initialized.store(true);
        Logger::Instance().Info("RegistryScanner initialized with " + std::to_string(m_startupPaths.size()) + " startup paths");
        return true;
    }

    void RegistryScanner::Shutdown() {
        StopRegistryMonitoring();
        m_initialized.store(false);
    }

    void RegistryScanner::SetThreatCallback(ThreatCallback onThreat) {
    }

    void RegistryScanner::SetProgressCallback(ProgressCallback onProgress) {
    }

    std::vector<RegistryKeyInfo> RegistryScanner::ScanRegistry() {
        std::vector<RegistryKeyInfo> results;
        std::vector<RegistryKeyInfo> startup = ScanStartupEntries();
        std::vector<RegistryKeyInfo> persistence = ScanPersistenceMechanisms();
        std::vector<RegistryKeyInfo> services = ScanServices();

        results.insert(results.end(), startup.begin(), startup.end());
        results.insert(results.end(), persistence.begin(), persistence.end());
        results.insert(results.end(), services.begin(), services.end());
        return results;
    }

    std::vector<RegistryKeyInfo> RegistryScanner::ScanStartupEntries() {
        std::vector<RegistryKeyInfo> results;
#ifdef _WIN32
        HKEY hKey;
        for (const auto& path : m_startupPaths) {
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
                auto keys = ScanKeyRecursive(HKEY_LOCAL_MACHINE, path);
                for (auto& key : keys) {
                    key.isStartupEntry = true;
                }
                results.insert(results.end(), keys.begin(), keys.end());
                RegCloseKey(hKey);
            }

            if (RegOpenKeyExA(HKEY_CURRENT_USER, path.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
                auto keys = ScanKeyRecursive(HKEY_CURRENT_USER, path);
                for (auto& key : keys) {
                    key.isStartupEntry = true;
                }
                results.insert(results.end(), keys.begin(), keys.end());
                RegCloseKey(hKey);
            }
        }
#endif
        return results;
    }

    std::vector<RegistryKeyInfo> RegistryScanner::ScanPersistenceMechanisms() {
        std::vector<RegistryKeyInfo> results;
#ifdef _WIN32
        HKEY hKey;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            auto services = ScanKeyRecursive(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services");
            for (auto& svc : services) {
                svc.isPersistenceMechanism = true;
            }
            results.insert(results.end(), services.begin(), services.end());
            RegCloseKey(hKey);
        }

        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            auto winlogon = ScanKeyRecursive(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon");
            for (auto& key : winlogon) {
                key.isPersistenceMechanism = true;
            }
            results.insert(results.end(), winlogon.begin(), winlogon.end());
            RegCloseKey(hKey);
        }
#endif
        return results;
    }

    std::vector<RegistryKeyInfo> RegistryScanner::ScanServices() {
        std::vector<RegistryKeyInfo> results;
#ifdef _WIN32
        HKEY hKey;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            auto services = ScanKeyRecursive(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services");
            results.insert(results.end(), services.begin(), services.end());
            RegCloseKey(hKey);
        }
#endif
        return results;
    }

    std::vector<std::string> RegistryScanner::GetStartupEntries() {
        std::vector<std::string> entries;
        auto results = ScanStartupEntries();
        for (const auto& entry : results) {
            entries.push_back(entry.path + "\\" + entry.valueName + " = " + entry.valueData);
        }
        return entries;
    }

    std::vector<std::string> RegistryScanner::GetRunKeys() {
        return m_startupPaths;
    }

    std::vector<std::string> RegistryScanner::GetServices() {
        std::vector<std::string> services;
#ifdef _WIN32
        HKEY hKey;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            DWORD numSubKeys = 0;
            if (RegQueryInfoKeyA(hKey, nullptr, nullptr, nullptr, &numSubKeys, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                for (DWORD i = 0; i < numSubKeys; ++i) {
                    char name[256] = {0};
                    DWORD nameLen = sizeof(name);
                    if (RegEnumKeyExA(hKey, i, name, &nameLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                        services.push_back(name);
                    }
                }
            }
            RegCloseKey(hKey);
        }
#endif
        return services;
    }

    bool RegistryScanner::DeleteRegistryValue(const std::string& keyPath, const std::string& valueName) {
#ifdef _WIN32
        HKEY hKey;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, keyPath.c_str(), 0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS) {
            return false;
        }
        LONG result = RegDeleteValueA(hKey, valueName.c_str());
        RegCloseKey(hKey);
        return result == ERROR_SUCCESS;
#else
        return false;
#endif
    }

    bool RegistryScanner::DeleteRegistryKey(const std::string& keyPath) {
#ifdef _WIN32
        LONG result = RegDeleteKeyA(HKEY_LOCAL_MACHINE, keyPath.c_str());
        return result == ERROR_SUCCESS;
#else
        return false;
#endif
    }

    bool RegistryScanner::SetRegistryValue(const std::string& keyPath, const std::string& valueName,
                                          const std::string& valueData, uint32_t type) {
#ifdef _WIN32
        HKEY hKey;
        if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, keyPath.c_str(), 0, nullptr,
                            REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr, &hKey, nullptr) != ERROR_SUCCESS) {
            return false;
        }
        LONG result = RegSetValueExA(hKey, valueName.c_str(), 0, type,
                                    reinterpret_cast<const BYTE*>(valueData.c_str()),
                                    static_cast<DWORD>(valueData.length() + 1));
        RegCloseKey(hKey);
        return result == ERROR_SUCCESS;
#else
        return false;
#endif
    }

    bool RegistryScanner::IsPersistenceMechanism(const std::string& keyPath, const std::string& valueData) {
        std::string lowerPath = keyPath;
        std::transform(lowerPath.begin(), lowerPath.end(), lowerPath.begin(), ::tolower);

        for (const auto& persistPath : m_persistencePaths) {
            std::string lowerP = persistPath;
            std::transform(lowerP.begin(), lowerP.end(), lowerP.begin(), ::tolower);
            if (lowerPath.find(lowerP) != std::string::npos) {
                return true;
            }
        }

        if (ContainsSuspiciousContent(valueData)) {
            return true;
        }

        return false;
    }

    bool RegistryScanner::IsSuspiciousRegistryValue(const std::string& valueData, const std::string& valueName) {
        std::string lowerData = valueData;
        std::transform(lowerData.begin(), lowerData.end(), lowerData.begin(), ::tolower);

        std::vector<std::string> suspiciousPatterns = {
            "powershell", "cmd.exe", "rundll32", "mshta", "wscript", "cscript",
            "reg add", "reg delete", "wmic", "msbuild", "bitsadmin", "certutil",
            "http://", "https://", "ftp://", "\\??\\", "base64"
        };

        for (const auto& pattern : suspiciousPatterns) {
            if (lowerData.find(pattern) != std::string::npos) {
                return true;
            }
        }

        return false;
    }

    std::vector<std::string> RegistryScanner::GetRegistryPaths(const std::string& hive, const std::string& subkey) {
        std::vector<std::string> paths;
#ifdef _WIN32
        HKEY hRoot = nullptr;
        if (hive == "HKLM") hRoot = HKEY_LOCAL_MACHINE;
        else if (hive == "HKCU") hRoot = HKEY_CURRENT_USER;
        else if (hive == "HKU") hRoot = HKEY_USERS;
        else if (hive == "HKCR") hRoot = HKEY_CLASSES_ROOT;

        if (!hRoot) return paths;

        HKEY hKey;
        if (RegOpenKeyExA(hRoot, subkey.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            DWORD numSubKeys = 0;
            if (RegQueryInfoKeyA(hKey, nullptr, nullptr, nullptr, &numSubKeys, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                for (DWORD i = 0; i < numSubKeys; ++i) {
                    char name[256] = {0};
                    DWORD nameLen = sizeof(name);
                    if (RegEnumKeyExA(hKey, i, name, &nameLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                        paths.push_back(subkey + "\\" + name);
                    }
                }
            }
            RegCloseKey(hKey);
        }
#endif
        return paths;
    }

    std::vector<std::string> RegistryScanner::EnumerateValues(const std::string& fullKeyPath) {
        std::vector<std::string> values;
#ifdef _WIN32
        HKEY hKey;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, fullKeyPath.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
            return values;
        }

        DWORD numValues = 0;
        if (RegQueryInfoKeyA(hKey, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                            &numValues, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            for (DWORD i = 0; i < numValues; ++i) {
                char name[256] = {0};
                DWORD nameLen = sizeof(name);
                if (RegEnumValueA(hKey, i, name, &nameLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                    values.push_back(name);
                }
            }
        }
        RegCloseKey(hKey);
#endif
        return values;
    }

    void RegistryScanner::MonitorRegistryChanges() {
        if (m_monitoring.load()) return;

        m_stopRequested.store(false);
        m_monitoring.store(true);
        m_monitorThread = std::thread(&RegistryScanner::MonitorLoop, this);
        Logger::Instance().Info("Registry monitoring started");
    }

    void RegistryScanner::StopRegistryMonitoring() {
        if (!m_monitoring.load()) return;

        m_stopRequested.store(true);
        m_monitoring.store(false);

        if (m_monitorThread.joinable()) {
            m_monitorThread.join();
        }
        Logger::Instance().Info("Registry monitoring stopped");
    }

    bool RegistryScanner::IsMonitoring() const {
        return m_monitoring.load();
    }

    void RegistryScanner::MonitorLoop() {
        while (!m_stopRequested.load()) {
            UpdateConnections();
            std::this_thread::sleep_for(std::chrono::milliseconds(1000));
        }
    }

    std::vector<RegistryKeyInfo> RegistryScanner::ScanRegistry() {
        return ScanStartupEntries();
    }

    std::vector<RegistryKeyInfo> RegistryScanner::ScanHive(HKEY hRoot, const std::string& subkey) {
        std::vector<RegistryKeyInfo> results;
#ifdef _WIN32
        HKEY hKey;
        if (RegOpenKeyExA(hRoot, subkey.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            results = ScanKeyRecursive(hRoot, subkey);
            RegCloseKey(hKey);
        }
#endif
        return results;
    }

    std::vector<RegistryKeyInfo> RegistryScanner::ScanKeyRecursive(HKEY hRoot, const std::string& subkey) {
        std::vector<RegistryKeyInfo> results;
#ifdef _WIN32
        HKEY hKey;
        if (RegOpenKeyExA(hRoot, subkey.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
            return results;
        }

        DWORD numValues = 0;
        if (RegQueryInfoKeyA(hKey, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                            &numValues, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            for (DWORD i = 0; i < numValues; ++i) {
                char valueName[256] = {0};
                DWORD nameLen = sizeof(valueName);
                DWORD dataLen = 4096;
                DWORD type = 0;
                std::vector<char> data(dataLen);

                if (RegEnumValueA(hKey, i, valueName, &nameLen, nullptr, &type,
                                 reinterpret_cast<LPBYTE>(data.data()), &dataLen) == ERROR_SUCCESS) {
                    std::string valueData(data.data(), dataLen);
                    auto info = AnalyzeRegistryValue(subkey, valueName, valueData, type);
                    results.push_back(info);
                }
            }
        }

        DWORD numSubKeys = 0;
        if (RegQueryInfoKeyA(hKey, nullptr, nullptr, nullptr, &numSubKeys, nullptr, nullptr, nullptr,
                            nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            for (DWORD i = 0; i < numSubKeys; ++i) {
                char subKeyName[256] = {0};
                DWORD nameLen = sizeof(subKeyName);
                if (RegEnumKeyExA(hKey, i, subKeyName, &nameLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                    std::string newSubkey = subkey + "\\" + subKeyName;
                    auto subResults = ScanKeyRecursive(hRoot, newSubkey);
                    results.insert(results.end(), subResults.begin(), subResults.end());
                }
            }
        }

        RegCloseKey(hKey);
#endif
        return results;
    }

    RegistryKeyInfo RegistryScanner::AnalyzeRegistryValue(const std::string& fullPath, const std::string& valueName,
                                                         const std::string& valueData, uint32_t type) {
        RegistryKeyInfo info{};
        info.path = fullPath;
        info.valueName = valueName;
        info.valueData = valueData;
        info.valueType = type;
        info.isStartupEntry = false;
        info.isPersistenceMechanism = IsPersistenceMechanism(fullPath, valueData);
        info.riskLevel = ThreatSeverity::Info;

        if (IsSuspiciousRegistryValue(valueData, valueName)) {
            info.riskLevel = ThreatSeverity::High;
            info.description = "Registry value contains suspicious content";
        } else if (info.isPersistenceMechanism) {
            info.riskLevel = ThreatSeverity::Medium;
            info.description = "Registry persistence mechanism detected";
        }

        if (info.isPersistenceMechanism && IsSuspiciousRegistryValue(valueData, valueName)) {
            info.riskLevel = ThreatSeverity::High;
            info.description = "Suspicious registry persistence mechanism";
        }

        return info;
    }

    bool RegistryScanner::IsKnownPersistenceKey(const std::string& keyPath) {
        std::string lower = keyPath;
        std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);

        for (const auto& path : m_persistencePaths) {
            std::string lowerP = path;
            std::transform(lowerP.begin(), lowerP.end(), lowerP.begin(), ::tolower);
            if (lower == lowerP) return true;
        }
        return false;
    }

    bool RegistryScanner::ContainsSuspiciousContent(const std::string& data) {
        std::string lower = data;
        std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);

        static const std::vector<std::string> suspicious = {
            "powershell", "cmd.exe", "rundll32", "mshta", "wscript", "cscript",
            "bitsadmin", "certutil", "reg add", "reg delete", "wmic",
            "http://", "https://", ".onion", "base64", "invoke-expression"
        };

        for (const auto& pattern : suspicious) {
            if (lower.find(pattern) != std::string::npos) {
                return true;
            }
        }
        return false;
    }

    std::vector<std::string> RegistryScanner::ExtractPaths(const std::string& data) {
        std::vector<std::string> paths;
        std::regex pathRegex(R"([a-zA-Z]:\\[^"'\s]*)");
        std::smatch match;

        auto begin = data.cbegin();
        auto end = data.cend();
        while (std::regex_search(begin, end, match, pathRegex)) {
            paths.push_back(match.str());
            begin = match.suffix().first;
        }

        return paths;
    }

}
