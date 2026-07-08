#pragma once

#include "CommonTypes.h"
#include "SignatureScanner.h"
#include "ThreatDetector.h"
#include "MemoryScanner.h"
#include "NetworkMonitor.h"
#include "RegistryScanner.h"

#include <string>
#include <vector>
#include <mutex>
#include <cstdint>
#include <atomic>
#include <thread>
#include <condition_variable>
#include <queue>
#include <functional>

#ifdef _WIN32
#include <windows.h>
#endif

namespace Sentinel {

    struct ScanConfiguration {
        ScanType type = ScanType::Quick;
        std::vector<std::string> targetPaths;
        std::vector<std::string> excludePaths;
        std::vector<std::string> excludeExtensions;
        bool scanMemory = false;
        bool scanRegistry = false;
        bool scanNetwork = false;
        bool scanRootkit = false;
        bool scanArchives = false;
        bool scanPackedFiles = true;
        size_t maxThreads = 0;
        size_t maxFileSize = 100 * 1024 * 1024;
        double entropyThreshold = 7.0;
        bool useAI = true;
        bool useYARA = true;
        bool useCloudIntel = false;
        bool autoQuarantine = false;
        bool autoDelete = false;
    };

    struct ScanResultSummary {
        uint64_t totalFilesScanned;
        uint64_t threatsFound;
        uint64_t threatsQuarantined;
        uint64_t threatsDeleted;
        uint64_t filesSkipped;
        double scanDurationSeconds;
        std::vector<ThreatInfo> detectedThreats;
        std::vector<std::string> scannedPaths;
        std::vector<std::string> errors;
        ScanStatus status;
    };

    class ScanEngine {
    public:
        static ScanEngine& Instance();

        bool Initialize(const std::string& signaturePath = "");
        void Shutdown();

        void SetThreatCallback(ThreatCallback onThreat);
        void SetProgressCallback(ProgressCallback onProgress);
        void SetScanCompleteCallback(ScanCompleteCallback onComplete);

        ScanResultSummary StartScan(const ScanConfiguration& config);
        void PauseScan();
        void ResumeScan();
        void CancelScan();

        ScanResultSummary QuickScan();
        ScanResultSummary FullScan();
        ScanResultSummary MemoryScan();
        ScanResultSummary RootkitScan();
        ScanResultSummary NetworkScan();
        ScanResultSummary RegistryScan();
        ScanResultSummary CustomScan(const std::vector<std::string>& paths);

        ScanProgress GetCurrentProgress() const;
        bool IsScanning() const;
        ScanStatus GetScanStatus() const;

        std::vector<ThreatInfo> GetDetectedThreats() const;
        void ClearThreats();

        bool QuarantineThreat(const ThreatInfo& threat);
        bool DeleteThreat(const ThreatInfo& threat);
        bool RestoreThreat(const ThreatInfo& threat);
        bool WhitelistThreat(const ThreatInfo& threat);

        size_t GetThreatCount() const;
        size_t GetQuarantineCount() const;

        std::vector<std::string> GetSystemScanPaths() const;
        std::vector<std::string> GetQuickScanPaths() const;

    private:
        ScanEngine() = default;
        ScanEngine(const ScanEngine&) = delete;
        ScanEngine& operator=(const ScanEngine&) = delete;

        ScanResultSummary ExecuteScan(const ScanConfiguration& config);
        void ScanFilesThread(const std::vector<std::string>& files, ScanResultSummary& summary);
        ScanResultSummary ScanSingleFile(const std::string& filePath);

        void ProcessThreat(const ThreatInfo& threat);
        void UpdateProgress(const ScanProgress& progress);

        std::vector<std::string> ResolveScanPaths(const ScanConfiguration& config);

        mutable std::mutex m_mutex;
        std::condition_variable m_condition;

        std::atomic<ScanStatus> m_status{ScanStatus::Idle};
        std::atomic<bool> m_paused{false};
        std::atomic<bool> m_cancelled{false};
        std::thread m_scanThread;

        ScanProgress m_progress;
        std::vector<ThreatInfo> m_detectedThreats;
        std::vector<ThreatInfo> m_quarantinedThreats;

        ThreatCallback m_onThreat;
        ProgressCallback m_onProgress;
        ScanCompleteCallback m_onComplete;

        std::atomic<uint64_t> m_threatIdCounter{1};
    };

}
