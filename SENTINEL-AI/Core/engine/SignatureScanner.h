#pragma once

#include "CommonTypes.h"
#include <string>
#include <vector>
#include <unordered_map>
#include <mutex>
#include <cstdint>

namespace Sentinel {

    struct SignatureEntry {
        uint64_t id;
        std::string name;
        std::string description;
        ThreatType type;
        ThreatSeverity severity;
        std::string hashMd5;
        std::string hashSha1;
        std::string hashSha256;
        std::vector<uint8_t> pattern;
        std::vector<size_t> patternOffsets;
        std::string family;
        std::string detectionMethod;
        std::chrono::system_clock::time_point addedDate;
        bool active;
    };

    struct ScanMatchResult {
        const SignatureEntry* signature;
        std::string filePath;
        uint64_t offset;
        ThreatSeverity severity;
        double confidence;
    };

    class SignatureScanner {
    public:
        static SignatureScanner& Instance();

        bool LoadSignaturesFromFile(const std::string& filePath);
        bool LoadSignaturesFromDirectory(const std::string& directory);
        bool LoadSignaturesFromMemory(const std::vector<SignatureEntry>& signatures);

        size_t GetSignatureCount() const;
        size_t GetActiveSignatureCount() const;

        std::vector<ScanMatchResult> ScanFile(const std::string& filePath,
                                              ThreatCallback onThreat = nullptr);
        std::vector<ScanMatchResult> ScanBuffer(const uint8_t* buffer, size_t length,
                                                const std::string& filePath = "",
                                                ThreatCallback onThreat = nullptr);
        bool IsKnownMalware(const std::string& hashSha256);
        bool IsKnownMalware(const std::string& hashMd5, const std::string& hashSha1);

        void AddSignature(const SignatureEntry& signature);
        void RemoveSignature(uint64_t id);
        void UpdateSignature(const SignatureEntry& signature);

        std::vector<SignatureEntry> QuerySignatures(ThreatType type = ThreatType::Unknown,
                                                     ThreatSeverity minSeverity = ThreatSeverity::Info,
                                                     const std::string& family = "");

        void ClearSignatures();
        void EnableAllSignatures();
        void DisableAllSignatures();

    private:
        SignatureScanner() = default;
        SignatureScanner(const SignatureScanner&) = delete;
        SignatureScanner& operator=(const SignatureScanner&) = delete;

        bool ParseSignatureLine(const std::string& line, SignatureEntry& outEntry);
        bool MatchPattern(const uint8_t* buffer, size_t bufferLength,
                         const std::vector<uint8_t>& pattern,
                         const std::vector<size_t>& offsets);
        std::vector<ScanMatchResult> ScanHashes(const std::string& filePath,
                                                 const std::string& md5,
                                                 const std::string& sha1,
                                                 const std::string& sha256,
                                                 ThreatCallback onThreat);

        mutable std::mutex m_mutex;
        std::vector<SignatureEntry> m_signatures;
        std::unordered_map<std::string, const SignatureEntry*> m_md5Index;
        std::unordered_map<std::string, const SignatureEntry*> m_sha1Index;
        std::unordered_map<std::string, const SignatureEntry*> m_sha256Index;
        std::unordered_map<uint64_t, size_t> m_idIndex;
        uint64_t m_nextId = 1;
    };

}
