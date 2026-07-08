#pragma once

#include <string>
#include <vector>
#include <cstdint>
#include <chrono>
#include <functional>

namespace Sentinel {

    enum class ThreatSeverity {
        Info = 0,
        Low = 1,
        Medium = 2,
        High = 3,
        Critical = 4
    };

    enum class ThreatType {
        Unknown = 0,
        Virus,
        Worm,
        Trojan,
        RAT,
        Ransomware,
        Spyware,
        Adware,
        Rootkit,
        Bootkit,
        FilelessMalware,
        Cryptominer,
        Botnet,
        Backdoor,
        Exploit,
        ZeroDay,
        PUP,
        BrowserHijacker,
        Phishing,
        Stalkerware,
        Wiper,
        LOLBin,
        CodeInjection,
        ProcessHollowing,
        DLLHijack,
        SuspiciousNetwork,
        C2Communication,
        DataExfiltration
    };

    enum class ScanType {
        Quick = 0,
        Full,
        Custom,
        Memory,
        Rootkit,
        Network,
        Registry,
        Boot,
        USB,
        Email
    };

    enum class ScanStatus {
        Idle = 0,
        Running,
        Paused,
        Completed,
        Failed,
        Cancelled
    };

    enum class ProtectionStatus {
        Disabled = 0,
        Enabled,
        Error
    };

    struct ThreatInfo {
        uint64_t id;
        std::string name;
        std::string displayName;
        ThreatType type;
        ThreatSeverity severity;
        std::string filePath;
        std::string processName;
        uint32_t processId;
        std::string hashMd5;
        std::string hashSha1;
        std::string hashSha256;
        std::string description;
        std::string recommendation;
        std::string c2Server;
        std::string mitreTechniques;
        double aiConfidence;
        std::chrono::system_clock::time_point detectedAt;
        bool quarantined;
        bool whitelisted;
    };

    struct ScanProgress {
        uint64_t totalFiles;
        uint64_t scannedFiles;
        uint64_t threatsFound;
        uint64_t filesSkipped;
        double bytesScanned;
        double totalBytes;
        std::string currentFile;
        std::chrono::system_clock::time_point startTime;
        std::chrono::system_clock::time_point estimatedEnd;
        ScanStatus status;
        double cpuUsage;
        size_t memoryUsageMB;
    };

    struct ProcessInfo {
        uint32_t pid;
        uint32_t parentPid;
        std::string name;
        std::string path;
        std::string commandLine;
        uint32_t memoryUsageMB;
        double cpuUsage;
        std::string user;
        std::string company;
        bool isSystemProcess;
        bool isSuspicious;
        ThreatSeverity riskLevel;
        std::vector<std::string> modules;
    };

    struct NetworkConnection {
        uint32_t pid;
        std::string processName;
        std::string localAddress;
        uint16_t localPort;
        std::string remoteAddress;
        uint16_t remotePort;
        std::string state;
        std::string protocol;
        uint64_t bytesSent;
        uint64_t bytesReceived;
        bool isBlocked;
        bool isC2;
        std::string country;
        std::string organization;
        ThreatSeverity riskLevel;
    };

    struct RegistryKeyInfo {
        std::string path;
        std::string valueName;
        std::string valueData;
        uint32_t valueType;
        bool isStartupEntry;
        bool isPersistenceMechanism;
        ThreatSeverity riskLevel;
    };

    using ThreatCallback = std::function<void(const ThreatInfo&)>;
    using ProgressCallback = std::function<void(const ScanProgress&)>;
    using ScanCompleteCallback = std::function<void(bool)>;

}
