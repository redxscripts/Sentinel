#include "ScanEngine.h"
#include "FileUtils.h"
#include "HashCalculator.h"
#include "ThreatDetector.h"
#include "MemoryScanner.h"
#include "NetworkMonitor.h"
#include "RegistryScanner.h"
#include "Logger.h"

#include <algorithm>
#include <cmath>
#include <chrono>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#include <shlobj.h>
#include <shlwapi.h>
#pragma comment(lib, "shlwapi.lib")
#endif

namespace Sentinel {

    ScanEngine& ScanEngine::Instance() {
        static ScanEngine instance;
        return instance;
    }

    bool ScanEngine::Initialize(const std::string& signaturePath) {
        if (m_status.load() != ScanStatus::Idle) return false;

        bool sigOk = true;
        if (!signaturePath.empty()) {
            sigOk = SignatureScanner::Instance().LoadSignaturesFromDirectory(signaturePath) ||
                    SignatureScanner::Instance().LoadSignaturesFromFile(signaturePath);
        }

        bool memOk = MemoryScanner::Instance().Initialize();
        bool netOk = NetworkMonitor::Instance().Initialize();
        bool regOk = RegistryScanner::Instance().Initialize();
        bool threatOk = ThreatDetector::Instance().Initialize(signaturePath);

        m_status.store(ScanStatus::Idle);
        Logger::Instance().Info("ScanEngine initialized: sig=" + std::to_string(sigOk) +
                                " mem=" + std::to_string(memOk) +
                                " net=" + std::to_string(netOk) +
                                " reg=" + std::to_string(regOk) +
                                " threat=" + std::to_string(threatOk));
        return sigOk && memOk && netOk && regOk && threatOk;
    }

    void ScanEngine::Shutdown() {
        if (IsScanning()) {
            CancelScan();
        }

        NetworkMonitor::Instance().Shutdown();
        MemoryScanner::Instance().Shutdown();
        RegistryScanner::Instance().Shutdown();

        m_status.store(ScanStatus::Idle);
        Logger::Instance().Info("ScanEngine shutdown complete");
    }

    void ScanEngine::SetThreatCallback(ThreatCallback onThreat) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_onThreat = onThreat;
    }

    void ScanEngine::SetProgressCallback(ProgressCallback onProgress) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_onProgress = onProgress;
    }

    void ScanEngine::SetScanCompleteCallback(ScanCompleteCallback onComplete) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_onComplete = onComplete;
    }

    ScanResultSummary ScanEngine::StartScan(const ScanConfiguration& config) {
        if (IsScanning()) {
            ScanResultSummary summary{};
            summary.status = ScanStatus::Failed;
            summary.errors.push_back("Scan already in progress");
            return summary;
        }

        m_cancelled.store(false);
        m_paused.store(false);
        m_status.store(ScanStatus::Running);

        m_progress = ScanProgress{};
        m_progress.status = ScanStatus::Running;
        m_progress.startTime = std::chrono::system_clock::now();
        m_progress.totalFiles = 0;
        m_progress.scannedFiles = 0;
        m_progress.threatsFound = 0;
        m_progress.filesSkipped = 0;
        m_progress.bytesScanned = 0;
        m_progress.totalBytes = 0;

        std::promise<ScanResultSummary> promise;
        std::future<ScanResultSummary> future = promise.get_future();

        m_scanThread = std::thread([this, config, promise = std::move(promise)]() mutable {
            ScanResultSummary summary = ExecuteScan(config);
            promise.set_value(std::move(summary));

            std::lock_guard<std::mutex> lock(m_mutex);
            m_status.store(summary.status);
            if (m_onComplete) {
                m_onComplete(summary.status == ScanStatus::Completed);
            }
        });

        m_scanThread.detach();

        ScanResultSummary summary{};
        summary.status = ScanStatus::Running;
        summary.errors.push_back("Scan started in background");
        return summary;
    }

    void ScanEngine::PauseScan() {
        m_paused.store(true);
        Logger::Instance().Info("Scan paused");
    }

    void ScanEngine::ResumeScan() {
        m_paused.store(false);
        m_condition.notify_all();
        Logger::Instance().Info("Scan resumed");
    }

    void ScanEngine::CancelScan() {
        m_cancelled.store(true);
        m_paused.store(false);
        m_condition.notify_all();

        if (m_scanThread.joinable()) {
            m_scanThread.join();
        }

        m_status.store(ScanStatus::Cancelled);
        Logger::Instance().Info("Scan cancelled");
    }

    ScanResultSummary ScanEngine::QuickScan() {
        ScanConfiguration config;
        config.type = ScanType::Quick;
        config.targetPaths = GetQuickScanPaths();
        config.scanMemory = true;
        config.scanRegistry = true;
        config.useAI = true;
        config.useYARA = true;
        config.maxThreads = std::thread::hardware_concurrency();
        return StartScan(config);
    }

    ScanResultSummary ScanEngine::FullScan() {
        ScanConfiguration config;
        config.type = ScanType::Full;
        config.targetPaths = GetSystemScanPaths();
        config.scanMemory = true;
        config.scanRegistry = true;
        config.scanNetwork = true;
        config.scanArchives = true;
        config.useAI = true;
        config.useYARA = true;
        config.maxThreads = std::thread::hardware_concurrency();
        return StartScan(config);
    }

    ScanResultSummary ScanEngine::MemoryScan() {
        ScanConfiguration config;
        config.type = ScanType::Memory;
        config.scanMemory = true;
        config.useAI = true;
        return StartScan(config);
    }

    ScanResultSummary ScanEngine::RootkitScan() {
        ScanConfiguration config;
        config.type = ScanType::Rootkit;
        config.scanRootkit = true;
        config.scanMemory = true;
        config.scanRegistry = true;
        config.useAI = true;
        return StartScan(config);
    }

    ScanResultSummary ScanEngine::NetworkScan() {
        ScanConfiguration config;
        config.type = ScanType::Network;
        config.scanNetwork = true;
        config.useCloudIntel = true;
        return StartScan(config);
    }

    ScanResultSummary ScanEngine::RegistryScan() {
        ScanConfiguration config;
        config.type = ScanType::Registry;
        config.scanRegistry = true;
        return StartScan(config);
    }

    ScanResultSummary ScanEngine::CustomScan(const std::vector<std::string>& paths) {
        ScanConfiguration config;
        config.type = ScanType::Custom;
        config.targetPaths = paths;
        config.scanMemory = true;
        config.scanRegistry = true;
        config.useAI = true;
        config.useYARA = true;
        config.maxThreads = std::thread::hardware_concurrency();
        return StartScan(config);
    }

    ScanProgress ScanEngine::GetCurrentProgress() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_progress;
    }

    bool ScanEngine::IsScanning() const {
        return m_status.load() == ScanStatus::Running;
    }

    ScanStatus ScanEngine::GetScanStatus() const {
        return m_status.load();
    }

    std::vector<ThreatInfo> ScanEngine::GetDetectedThreats() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_detectedThreats;
    }

    void ScanEngine::ClearThreats() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_detectedThreats.clear();
        m_quarantinedThreats.clear();
    }

    bool ScanEngine::QuarantineThreat(const ThreatInfo& threat) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!threat.filePath.empty() && FileUtils::Instance().FileExists(threat.filePath)) {
            std::string quarantineDir = FileUtils::Instance().GetTempPath() + "SentinelQuarantine\\";
            std::filesystem::create_directories(quarantineDir);

            std::string fileName = FileUtils::Instance().GetFileName(threat.filePath);
            std::string destPath = quarantineDir + fileName + "." + std::to_string(threat.id) + ".quarantine";

            if (FileUtils::Instance().MoveFile(threat.filePath, destPath)) {
                ThreatDetector::Instance().QuarantineFile(threat.filePath);
                Logger::Instance().Info("Threat quarantined: " + threat.filePath + " -> " + destPath);
                return true;
            }
        }
        return false;
    }

    bool ScanEngine::DeleteThreat(const ThreatInfo& threat) {
        if (!threat.filePath.empty()) {
            if (ThreatDetector::Instance().DeleteFile(threat.filePath)) {
                Logger::Instance().Info("Threat deleted: " + threat.filePath);
                return true;
            }
        }
        return false;
    }

    bool ScanEngine::RestoreThreat(const ThreatInfo& threat) {
        return false;
    }

    bool ScanEngine::WhitelistThreat(const ThreatInfo& threat) {
        ThreatInfo whitelisted = threat;
        whitelisted.whitelisted = true;
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto& t : m_detectedThreats) {
            if (t.id == threat.id) {
                t.whitelisted = true;
            }
        }
        return true;
    }

    size_t ScanEngine::GetThreatCount() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_detectedThreats.size();
    }

    size_t ScanEngine::GetQuarantineCount() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_quarantinedThreats.size();
    }

    std::vector<std::string> ScanEngine::GetSystemScanPaths() const {
        std::vector<std::string> paths;

#ifdef _WIN32
        char systemDir[MAX_PATH];
        GetSystemDirectoryA(systemDir, MAX_PATH);
        paths.push_back(std::string(systemDir));

        char windowsDir[MAX_PATH];
        GetWindowsDirectoryA(windowsDir, MAX_PATH);
        paths.push_back(std::string(windowsDir));

        char programFiles[MAX_PATH];
        SHGetFolderPathA(nullptr, CSIDL_PROGRAM_FILES, nullptr, 0, programFiles);
        paths.push_back(std::string(programFiles));

        char programFilesX86[MAX_PATH];
        SHGetFolderPathA(nullptr, CSIDL_PROGRAM_FILESX86, nullptr, 0, programFilesX86);
        paths.push_back(std::string(programFilesX86));

        char appData[MAX_PATH];
        SHGetFolderPathA(nullptr, CSIDL_APPDATA, nullptr, 0, appData);
        paths.push_back(std::string(appData));

        char localAppData[MAX_PATH];
        SHGetFolderPathA(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, localAppData);
        paths.push_back(std::string(localAppData));

        char tempPath[MAX_PATH];
        GetTempPathA(MAX_PATH, tempPath);
        paths.push_back(std::string(tempPath));

        char commonAppData[MAX_PATH];
        SHGetFolderPathA(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, commonAppData);
        paths.push_back(std::string(commonAppData));

        char commonPrograms[MAX_PATH];
        SHGetFolderPathA(nullptr, CSIDL_COMMON_PROGRAMS, nullptr, 0, commonPrograms);
        paths.push_back(std::string(commonPrograms));
#endif

        return paths;
    }

    std::vector<std::string> ScanEngine::GetQuickScanPaths() const {
        std::vector<std::string> paths;

#ifdef _WIN32
        char tempPath[MAX_PATH];
        GetTempPathA(MAX_PATH, tempPath);
        paths.push_back(std::string(tempPath));

        char appData[MAX_PATH];
        SHGetFolderPathA(nullptr, CSIDL_APPDATA, nullptr, 0, appData);
        paths.push_back(std::string(appData));

        char localAppData[MAX_PATH];
        SHGetFolderPathA(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, localAppData);
        paths.push_back(std::string(localAppData));

        char downloadDir[MAX_PATH];
        SHGetFolderPathA(nullptr, CSIDL_PERSONAL, nullptr, 0, downloadDir);
        paths.push_back(std::string(downloadDir));

        char startup[MAX_PATH];
        SHGetFolderPathA(nullptr, CSIDL_STARTUP, nullptr, 0, startup);
        paths.push_back(std::string(startup));

        char commonStartup[MAX_PATH];
        SHGetFolderPathA(nullptr, CSIDL_COMMON_STARTUP, nullptr, 0, commonStartup);
        paths.push_back(std::string(commonStartup));
#endif

        return paths;
    }

    ScanResultSummary ScanEngine::ExecuteScan(const ScanConfiguration& config) {
        ScanResultSummary summary{};
        summary.status = ScanStatus::Failed;
        summary.startTime = std::chrono::system_clock::now();

        Logger::Instance().Info("Starting scan type: " + std::to_string(static_cast<int>(config.type)));

        if (config.scanRegistry) {
            Logger::Instance().Info("Scanning registry...");
            auto registryResults = RegistryScanner::Instance().ScanRegistry();
            for (const auto& reg : registryResults) {
                if (reg.riskLevel >= ThreatSeverity::Medium) {
                    ThreatInfo info{};
                    info.id = m_threatIdCounter++;
                    info.name = "Suspicious Registry Entry";
                    info.displayName = reg.valueName;
                    info.type = ThreatType::Backdoor;
                    info.severity = reg.riskLevel;
                    info.filePath = reg.path;
                    info.description = reg.description;
                    info.recommendation = "Remove suspicious registry entry";
                    info.aiConfidence = 0.8;
                    info.detectedAt = std::chrono::system_clock::now();
                    info.quarantined = false;
                    info.whitelisted = false;
                    summary.detectedThreats.push_back(info);
                    ProcessThreat(info);
                }
            }
            summary.scannedPaths.push_back("Registry");
        }

        if (config.scanNetwork) {
            Logger::Instance().Info("Scanning network...");
            auto connections = NetworkMonitor::Instance().GetActiveConnections();
            for (const auto& conn : connections) {
                if (conn.isC2 || conn.riskLevel >= ThreatSeverity::High) {
                    ThreatInfo info{};
                    info.id = m_threatIdCounter++;
                    info.name = conn.isC2 ? "C2 Communication" : "Suspicious Network Connection";
                    info.displayName = conn.processName + " -> " + conn.remoteAddress;
                    info.type = conn.isC2 ? ThreatType::C2Communication : ThreatType::SuspiciousNetwork;
                    info.severity = conn.riskLevel;
                    info.processId = conn.pid;
                    info.processName = conn.processName;
                    info.description = "Network connection to " + conn.remoteAddress + ":" + std::to_string(conn.remotePort);
                    info.recommendation = "Block connection and terminate process";
                    info.aiConfidence = conn.isC2 ? 0.95 : 0.7;
                    info.detectedAt = std::chrono::system_clock::now();
                    info.quarantined = false;
                    info.whitelisted = false;
                    summary.detectedThreats.push_back(info);
                    ProcessThreat(info);
                }
            }
            summary.scannedPaths.push_back("Network");
        }

        if (config.scanMemory) {
            Logger::Instance().Info("Scanning memory...");
            auto memoryThreats = MemoryScanner::Instance().ScanAllProcesses();
            for (const auto& threat : memoryThreats) {
                summary.detectedThreats.push_back(threat);
                ProcessThreat(threat);
            }
            summary.scannedPaths.push_back("Memory");
        }

        if (!config.targetPaths.empty()) {
            Logger::Instance().Info("Scanning files...");
            std::vector<std::string> allFiles;
            for (const auto& path : config.targetPaths) {
                if (FileUtils::Instance().FileExists(path) && FileUtils::Instance().IsFile(path)) {
                    allFiles.push_back(path);
                } else if (FileUtils::Instance().IsDirectory(path)) {
                    std::vector<std::string> files;
                    FileUtils::Instance().EnumerateFiles(path, files, true, config.excludeExtensions);
                    allFiles.insert(allFiles.end(), files.begin(), files.end());
                }
            }

            summary.totalFiles = allFiles.size();
            m_progress.totalFiles = allFiles.size();

            size_t numThreads = config.maxThreads > 0 ? config.maxThreads : std::thread::hardware_concurrency();
            if (numThreads == 0) numThreads = 4;

            std::vector<std::vector<std::string>> fileBuckets(numThreads);
            for (size_t i = 0; i < allFiles.size(); ++i) {
                fileBuckets[i % numThreads].push_back(allFiles[i]);
            }

            std::vector<std::thread> workers;
            std::vector<ScanResultSummary> threadSummaries(numThreads);

            for (size_t i = 0; i < numThreads; ++i) {
                workers.emplace_back([this, &files = fileBuckets[i], &threadSummary = threadSummaries[i]]() {
                    threadSummary = ScanFilesThread(files, threadSummary);
                });
            }

            for (auto& worker : workers) {
                if (worker.joinable()) {
                    worker.join();
                }
            }

            for (const auto& ts : threadSummaries) {
                summary.totalFilesScanned += ts.totalFilesScanned;
                summary.threatsFound += ts.threatsFound;
                summary.filesSkipped += ts.filesSkipped;
                summary.detectedThreats.insert(summary.detectedThreats.end(), ts.detectedThreats.begin(), ts.detectedThreats.end());
                summary.errors.insert(summary.errors.end(), ts.errors.begin(), ts.errors.end());
                summary.scannedPaths.insert(summary.scannedPaths.end(), ts.scannedPaths.begin(), ts.scannedPaths.end());
            }
        }

        auto endTime = std::chrono::system_clock::now();
        summary.scanDurationSeconds = std::chrono::duration_cast<std::chrono::milliseconds>(endTime - summary.startTime).count() / 1000.0;
        summary.status = m_cancelled.load() ? ScanStatus::Cancelled : ScanStatus::Completed;

        Logger::Instance().Info("Scan completed: " + std::to_string(summary.totalFilesScanned) + " files scanned, " +
                               std::to_string(summary.threatsFound) + " threats found in " +
                               std::to_string(summary.scanDurationSeconds) + "s");

        return summary;
    }

    ScanResultSummary ScanEngine::ScanFilesThread(const std::vector<std::string>& files, ScanResultSummary& summary) {
        for (const auto& file : files) {
            if (m_cancelled.load()) break;

            std::unique_lock<std::mutex> pauseLock(m_mutex);
            m_condition.wait(pauseLock, [this]() { return !m_paused.load() || m_cancelled.load(); });

            if (m_cancelled.load()) break;

            ScanResultSummary fileSummary = ScanSingleFile(file);
            summary.totalFilesScanned += fileSummary.totalFilesScanned;
            summary.threatsFound += fileSummary.threatsFound;
            summary.filesSkipped += fileSummary.filesSkipped;
            summary.detectedThreats.insert(summary.detectedThreats.end(), fileSummary.detectedThreats.begin(), fileSummary.detectedThreats.end());
        }
        return summary;
    }

    ScanResultSummary ScanEngine::ScanSingleFile(const std::string& filePath) {
        ScanResultSummary summary{};
        summary.totalFilesScanned = 1;
        summary.status = ScanStatus::Running;

        std::string ext = FileUtils::Instance().GetFileExtension(filePath);
        std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);

        if (ext == ".log" || ext == ".tmp" || ext == ".cache" || ext == ".bak") {
            summary.filesSkipped = 1;
            return summary;
        }

        if (FileUtils::Instance().GetFileSize(filePath) > 100 * 1024 * 1024) {
            summary.filesSkipped = 1;
            return summary;
        }

        std::string md5, sha1, sha256;
        HashCalculator::Instance().CalculateAllHashes(filePath, md5, sha1, sha256);

        if (SignatureScanner::Instance().IsKnownMalware(sha256) ||
            SignatureScanner::Instance().IsKnownMalware(md5, sha1)) {
            ThreatInfo info{};
            info.id = m_threatIdCounter++;
            info.name = "Known Malware";
            info.displayName = "Known malware detected by hash";
            info.type = ThreatType::Unknown;
            info.severity = ThreatSeverity::High;
            info.filePath = filePath;
            info.hashMd5 = md5;
            info.hashSha1 = sha1;
            info.hashSha256 = sha256;
            info.description = "File matches known malware signature";
            info.recommendation = "Quarantine or delete immediately";
            info.aiConfidence = 1.0;
            info.detectedAt = std::chrono::system_clock::now();
            info.quarantined = false;
            info.whitelisted = false;
            summary.detectedThreats.push_back(info);
            summary.threatsFound = 1;
            ProcessThreat(info);
            return summary;
        }

        auto sigResults = SignatureScanner::Instance().ScanFile(filePath, [this](const ThreatInfo& threat) {
            ProcessThreat(threat);
        });
        if (!sigResults.empty()) {
            summary.threatsFound = sigResults.size();
            for (const auto& result : sigResults) {
                ThreatInfo info{};
                info.id = m_threatIdCounter++;
                info.name = result.signature->name;
                info.displayName = result.signature->displayName;
                info.type = result.signature->type;
                info.severity = result.signature->severity;
                info.filePath = filePath;
                info.description = result.signature->description;
                info.recommendation = "Quarantine or delete the infected file";
                info.aiConfidence = result.confidence;
                info.detectedAt = std::chrono::system_clock::now();
                info.quarantined = false;
                info.whitelisted = false;
                summary.detectedThreats.push_back(info);
                ProcessThreat(info);
            }
            return summary;
        }

        if (FileUtils::Instance().IsExecutable(ext)) {
            auto analysis = ThreatDetector::Instance().AnalyzeFile(filePath);
            if (analysis.severity >= ThreatSeverity::Medium) {
                ThreatInfo info{};
                info.id = m_threatIdCounter++;
                info.name = "Suspicious File";
                info.displayName = analysis.filePath;
                info.type = analysis.detectedType;
                info.severity = analysis.severity;
                info.filePath = filePath;
                info.hashMd5 = md5;
                info.hashSha1 = sha1;
                info.hashSha256 = sha256;
                info.description = analysis.description;
                info.recommendation = analysis.recommendation;
                info.aiConfidence = analysis.confidence;
                info.detectedAt = std::chrono::system_clock::now();
                info.quarantined = false;
                info.whitelisted = false;
                summary.detectedThreats.push_back(info);
                summary.threatsFound = 1;
                ProcessThreat(info);
            }
        }

        return summary;
    }

    void ScanEngine::ProcessThreat(const ThreatInfo& threat) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_detectedThreats.push_back(threat);
        m_progress.threatsFound++;

        if (m_onThreat) {
            m_onThreat(threat);
        }
    }

    void ScanEngine::UpdateProgress(const ScanProgress& progress) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_progress = progress;

        if (m_onProgress) {
            m_onProgress(progress);
        }
    }

    std::vector<std::string> ScanEngine::ResolveScanPaths(const ScanConfiguration& config) {
        std::vector<std::string> paths;

        if (!config.targetPaths.empty()) {
            for (const auto& path : config.targetPaths) {
                std::string expanded = FileUtils::Instance().ExpandEnvironmentVariables(path);
                paths.push_back(expanded);
            }
        }

        for (const auto& path : config.excludePaths) {
            std::string expanded = FileUtils::Instance().ExpandEnvironmentVariables(path);
        }

        return paths;
    }

}
