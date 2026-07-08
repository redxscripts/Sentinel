#pragma once

#include "CommonTypes.h"
#include "SignatureScanner.h"
#include <string>
#include <vector>
#include <mutex>
#include <cstdint>
#include <chrono>

#ifdef _WIN32
#include <windows.h>
#endif

namespace Sentinel {

    struct AnalysisResult {
        std::string filePath;
        ThreatType detectedType;
        ThreatSeverity severity;
        std::string description;
        double confidence;
        std::vector<std::string> indicators;
        std::string recommendation;
        std::string mitreTechniques;
    };

    class ThreatDetector {
    public:
        static ThreatDetector& Instance();

        bool Initialize(const std::string& signaturePath = "");
        void SetScanCallback(ThreatCallback onThreat);
        void SetProgressCallback(ProgressCallback onProgress);

        AnalysisResult AnalyzeFile(const std::string& filePath);
        AnalysisResult AnalyzeProcess(uint32_t pid, const std::string& processPath);
        AnalysisResult AnalyzeNetworkConnection(const NetworkConnection& connection);
        AnalysisResult AnalyzeRegistryKey(const RegistryKeyInfo& keyInfo);

        std::vector<AnalysisResult> AnalyzeFileEntropy(const std::string& filePath);
        double CalculateEntropy(const uint8_t* data, size_t length);
        double CalculateFileEntropy(const std::string& filePath);

        bool IsPackedExecutable(const std::string& filePath);
        bool HasSuspiciousImports(const std::string& filePath);
        bool IsLOLBin(const std::string& processName, const std::string& commandLine);
        bool IsFilelessIndicator(const std::string& processPath, const std::string& commandLine);

        std::vector<std::string> DetectPacker(const uint8_t* data, size_t length);
        std::vector<std::string> ExtractStrings(const uint8_t* data, size_t length, size_t minLength = 4);

        ThreatSeverity CalculateRiskLevel(const std::vector<std::string>& indicators,
                                          double aiConfidence,
                                          ThreatSeverity baseSeverity);

        void QuarantineFile(const std::string& filePath);
        bool DeleteFile(const std::string& filePath);
        bool IsQuarantined(const std::string& filePath);
        std::vector<std::string> GetQuarantineList();

    private:
        ThreatDetector() = default;
        ThreatDetector(const ThreatDetector&) = delete;
        ThreatDetector& operator=(const ThreatDetector&) = delete;

        AnalysisResult AnalyzePE(const std::string& filePath);
        AnalysisResult AnalyzeScript(const std::string& filePath);
        AnalysisResult AnalyzeDocument(const std::string& filePath);

        bool IsSuspiciousImport(const std::string& importName);
        bool IsObfuscated(const uint8_t* data, size_t length);
        bool ContainsExploitPatterns(const uint8_t* data, size_t length);

        std::vector<std::string> GetSuspiciousStrings(const uint8_t* data, size_t length);
        std::vector<std::string> GetNetworkIndicators(const uint8_t* data, size_t length);

        std::string m_quarantinePath;
        mutable std::mutex m_mutex;
        std::unordered_map<std::string, bool> m_quarantineCache;
    };

}
