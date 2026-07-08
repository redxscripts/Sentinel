#include "SignatureScanner.h"
#include "HashCalculator.h"
#include "Logger.h"
#include "FileUtils.h"

#include <fstream>
#include <sstream>
#include <algorithm>
#include <cstring>

namespace Sentinel {

    SignatureScanner& SignatureScanner::Instance() {
        static SignatureScanner instance;
        return instance;
    }

    bool SignatureScanner::LoadSignaturesFromFile(const std::string& filePath) {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::ifstream file(filePath);
        if (!file.is_open()) {
            Logger::Instance().Error("Failed to open signature file: " + filePath);
            return false;
        }

        std::string line;
        size_t loaded = 0;
        while (std::getline(file, line)) {
            if (line.empty() || line[0] == '#') continue;

            SignatureEntry entry;
            if (ParseSignatureLine(line, entry)) {
                m_signatures.push_back(entry);
                m_idIndex[entry.id] = m_signatures.size() - 1;

                if (!entry.hashMd5.empty()) {
                    m_md5Index[entry.hashMd5] = &m_signatures.back();
                }
                if (!entry.hashSha1.empty()) {
                    m_sha1Index[entry.hashSha1] = &m_signatures.back();
                }
                if (!entry.hashSha256.empty()) {
                    m_sha256Index[entry.hashSha256] = &m_signatures.back();
                }
                loaded++;
            }
        }

        Logger::Instance().Info("Loaded " + std::to_string(loaded) + " signatures from " + filePath);
        return loaded > 0;
    }

    bool SignatureScanner::LoadSignaturesFromDirectory(const std::string& directory) {
        if (!FileUtils::Instance().FileExists(directory)) return false;

        std::vector<std::string> files;
        FileUtils::Instance().EnumerateFiles(directory, files, false, {".db", ".tmp", ".log"});

        bool anyLoaded = false;
        for (const auto& file : files) {
            if (LoadSignaturesFromFile(file)) {
                anyLoaded = true;
            }
        }
        return anyLoaded;
    }

    bool SignatureScanner::LoadSignaturesFromMemory(const std::vector<SignatureEntry>& signatures) {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& entry : signatures) {
            SignatureEntry newEntry = entry;
            newEntry.id = m_nextId++;
            m_signatures.push_back(newEntry);
            m_idIndex[newEntry.id] = m_signatures.size() - 1;

            if (!newEntry.hashMd5.empty()) m_md5Index[newEntry.hashMd5] = &m_signatures.back();
            if (!newEntry.hashSha1.empty()) m_sha1Index[newEntry.hashSha1] = &m_signatures.back();
            if (!newEntry.hashSha256.empty()) m_sha256Index[newEntry.hashSha256] = &m_signatures.back();
        }
        return true;
    }

    size_t SignatureScanner::GetSignatureCount() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_signatures.size();
    }

    size_t SignatureScanner::GetActiveSignatureCount() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return std::count_if(m_signatures.begin(), m_signatures.end(),
                            [](const auto& s) { return s.active; });
    }

    std::vector<ScanMatchResult> SignatureScanner::ScanFile(const std::string& filePath,
                                                           ThreatCallback onThreat) {
        std::string md5, sha1, sha256;
        bool hashesOk = HashCalculator::Instance().CalculateAllHashes(filePath, md5, sha1, sha256);
        if (!hashesOk) {
            Logger::Instance().Warning("Failed to calculate hashes for: " + filePath);
            return {};
        }

        auto results = ScanHashes(filePath, md5, sha1, sha256, onThreat);

        std::vector<uint8_t> buffer;
        if (FileUtils::Instance().ReadFileToBuffer(filePath, buffer)) {
            auto patternResults = ScanBuffer(buffer.data(), buffer.size(), filePath, onThreat);
            results.insert(results.end(), patternResults.begin(), patternResults.end());
        }

        return results;
    }

    std::vector<ScanMatchResult> SignatureScanner::ScanBuffer(const uint8_t* buffer, size_t length,
                                                             const std::string& filePath,
                                                             ThreatCallback onThreat) {
        std::vector<ScanMatchResult> results;

        for (const auto& sig : m_signatures) {
            if (!sig.active) continue;
            if (sig.pattern.empty()) continue;

            std::vector<ScanMatchResult> matches;
            if (sig.patternOffsets.empty()) {
                if (MatchPattern(buffer, length, sig.pattern, {0})) {
                    ScanMatchResult result{};
                    result.signature = &sig;
                    result.filePath = filePath;
                    result.offset = 0;
                    result.severity = sig.severity;
                    result.confidence = 0.95;
                    matches.push_back(result);
                }
            } else {
                for (size_t offset : sig.patternOffsets) {
                    if (offset < length && MatchPattern(buffer + offset, length - offset, sig.pattern, {0})) {
                        ScanMatchResult result{};
                        result.signature = &sig;
                        result.filePath = filePath;
                        result.offset = offset;
                        result.severity = sig.severity;
                        result.confidence = 0.90;
                        matches.push_back(result);
                    }
                }
            }

            for (const auto& match : matches) {
                results.push_back(match);
                if (onThreat) {
                    ThreatInfo info;
                    info.id = match.signature->id;
                    info.name = match.signature->name;
                    info.displayName = match.signature->displayName;
                    info.type = match.signature->type;
                    info.severity = match.signature->severity;
                    info.filePath = match.filePath;
                    info.description = match.signature->description;
                    info.recommendation = "Quarantine or delete the infected file";
                    info.aiConfidence = match.confidence;
                    info.detectedAt = std::chrono::system_clock::now();
                    info.quarantined = false;
                    info.whitelisted = false;
                    onThreat(info);
                }
            }
        }

        return results;
    }

    bool SignatureScanner::IsKnownMalware(const std::string& hashSha256) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_sha256Index.find(hashSha256);
        if (it != m_sha256Index.end()) {
            return it->second->active;
        }
        return false;
    }

    bool SignatureScanner::IsKnownMalware(const std::string& hashMd5, const std::string& hashSha1) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto md5It = m_md5Index.find(hashMd5);
        if (md5It != m_md5Index.end()) return md5It->second->active;
        auto sha1It = m_sha1Index.find(hashSha1);
        if (sha1It != m_sha1Index.end()) return sha1It->second->active;
        return false;
    }

    void SignatureScanner::AddSignature(const SignatureEntry& signature) {
        std::lock_guard<std::mutex> lock(m_mutex);
        SignatureEntry newEntry = signature;
        newEntry.id = m_nextId++;
        newEntry.addedDate = std::chrono::system_clock::now();
        newEntry.active = true;
        m_signatures.push_back(newEntry);
        m_idIndex[newEntry.id] = m_signatures.size() - 1;

        if (!newEntry.hashMd5.empty()) m_md5Index[newEntry.hashMd5] = &m_signatures.back();
        if (!newEntry.hashSha1.empty()) m_sha1Index[newEntry.hashSha1] = &m_signatures.back();
        if (!newEntry.hashSha256.empty()) m_sha256Index[newEntry.hashSha256] = &m_signatures.back();
    }

    void SignatureScanner::RemoveSignature(uint64_t id) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_idIndex.find(id);
        if (it != m_idIndex.end()) {
            m_signatures[it->second].active = false;
            m_idIndex.erase(it);
            m_md5Index.clear();
            m_sha1Index.clear();
            m_sha256Index.clear();
            for (size_t i = 0; i < m_signatures.size(); ++i) {
                if (m_signatures[i].active) {
                    if (!m_signatures[i].hashMd5.empty()) m_md5Index[m_signatures[i].hashMd5] = &m_signatures[i];
                    if (!m_signatures[i].hashSha1.empty()) m_sha1Index[m_signatures[i].hashSha1] = &m_signatures[i];
                    if (!m_signatures[i].hashSha256.empty()) m_sha256Index[m_signatures[i].hashSha256] = &m_signatures[i];
                }
            }
        }
    }

    void SignatureScanner::UpdateSignature(const SignatureEntry& signature) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_idIndex.find(signature.id);
        if (it != m_idIndex.end()) {
            m_signatures[it->second] = signature;
        }
    }

    std::vector<SignatureEntry> SignatureScanner::QuerySignatures(ThreatType type,
                                                                  ThreatSeverity minSeverity,
                                                                  const std::string& family) {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<SignatureEntry> results;
        for (const auto& sig : m_signatures) {
            if (!sig.active) continue;
            if (type != ThreatType::Unknown && sig.type != type) continue;
            if (sig.severity < minSeverity) continue;
            if (!family.empty() && sig.family != family) continue;
            results.push_back(sig);
        }
        return results;
    }

    void SignatureScanner::ClearSignatures() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_signatures.clear();
        m_md5Index.clear();
        m_sha1Index.clear();
        m_sha256Index.clear();
        m_idIndex.clear();
        m_nextId = 1;
    }

    void SignatureScanner::EnableAllSignatures() {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto& sig : m_signatures) {
            sig.active = true;
        }
    }

    void SignatureScanner::DisableAllSignatures() {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto& sig : m_signatures) {
            sig.active = false;
        }
    }

    bool SignatureScanner::ParseSignatureLine(const std::string& line, SignatureEntry& outEntry) {
        std::istringstream iss(line);
        std::string token;
        std::vector<std::string> tokens;
        while (std::getline(iss, token, '|')) {
            tokens.push_back(token);
        }

        if (tokens.size() < 7) return false;

        outEntry.id = m_nextId++;
        outEntry.name = tokens[0];
        outEntry.description = tokens[1];
        outEntry.hashMd5 = tokens[2];
        outEntry.hashSha1 = tokens[3];
        outEntry.hashSha256 = tokens[4];
        outEntry.family = tokens[5];
        outEntry.active = true;
        outEntry.addedDate = std::chrono::system_clock::now();

        if (tokens[6] == "Virus") outEntry.type = ThreatType::Virus;
        else if (tokens[6] == "Worm") outEntry.type = ThreatType::Worm;
        else if (tokens[6] == "Trojan") outEntry.type = ThreatType::Trojan;
        else if (tokens[6] == "RAT") outEntry.type = ThreatType::RAT;
        else if (tokens[6] == "Ransomware") outEntry.type = ThreatType::Ransomware;
        else if (tokens[6] == "Spyware") outEntry.type = ThreatType::Spyware;
        else if (tokens[6] == "Rootkit") outEntry.type = ThreatType::Rootkit;
        else if (tokens[6] == "Cryptominer") outEntry.type = ThreatType::Cryptominer;
        else if (tokens[6] == "Backdoor") outEntry.type = ThreatType::Backdoor;
        else outEntry.type = ThreatType::Unknown;

        if (tokens.size() > 7) {
            if (tokens[7] == "Info") outEntry.severity = ThreatSeverity::Info;
            else if (tokens[7] == "Low") outEntry.severity = ThreatSeverity::Low;
            else if (tokens[7] == "Medium") outEntry.severity = ThreatSeverity::Medium;
            else if (tokens[7] == "High") outEntry.severity = ThreatSeverity::High;
            else if (tokens[7] == "Critical") outEntry.severity = ThreatSeverity::Critical;
            else outEntry.severity = ThreatSeverity::Medium;
        } else {
            outEntry.severity = ThreatSeverity::Medium;
        }

        return true;
    }

    bool SignatureScanner::MatchPattern(const uint8_t* buffer, size_t bufferLength,
                                       const std::vector<uint8_t>& pattern,
                                       const std::vector<size_t>& offsets) {
        if (pattern.empty() || bufferLength < pattern.size()) return false;

        for (size_t offset : offsets) {
            if (offset + pattern.size() > bufferLength) continue;

            bool match = true;
            for (size_t i = 0; i < pattern.size(); ++i) {
                if (buffer[offset + i] != pattern[i]) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }

        return false;
    }

    std::vector<ScanMatchResult> SignatureScanner::ScanHashes(const std::string& filePath,
                                                              const std::string& md5,
                                                              const std::string& sha1,
                                                              const std::string& sha256,
                                                              ThreatCallback onThreat) {
        std::vector<ScanMatchResult> results;

        if (!sha256.empty()) {
            auto it = m_sha256Index.find(sha256);
            if (it != m_sha256Index.end() && it->second->active) {
                ScanMatchResult result{};
                result.signature = it->second;
                result.filePath = filePath;
                result.offset = 0;
                result.severity = it->second->severity;
                result.confidence = 1.0;
                results.push_back(result);

                if (onThreat) {
                    ThreatInfo info;
                    info.id = result.signature->id;
                    info.name = result.signature->name;
                    info.displayName = result.signature->displayName;
                    info.type = result.signature->type;
                    info.severity = result.signature->severity;
                    info.filePath = filePath;
                    info.hashMd5 = md5;
                    info.hashSha1 = sha1;
                    info.hashSha256 = sha256;
                    info.description = result.signature->description;
                    info.recommendation = "Quarantine or delete the infected file";
                    info.aiConfidence = 1.0;
                    info.detectedAt = std::chrono::system_clock::now();
                    info.quarantined = false;
                    info.whitelisted = false;
                    onThreat(info);
                }
            }
        }

        if (results.empty()) {
            if (!md5.empty()) {
                auto md5It = m_md5Index.find(md5);
                if (md5It != m_md5Index.end() && md5It->second->active) {
                    ScanMatchResult result{};
                    result.signature = md5It->second;
                    result.filePath = filePath;
                    result.offset = 0;
                    result.severity = md5It->second->severity;
                    result.confidence = 0.99;
                    results.push_back(result);

                    if (onThreat) {
                        ThreatInfo info;
                        info.id = result.signature->id;
                        info.name = result.signature->name;
                        info.displayName = result.signature->displayName;
                        info.type = result.signature->type;
                        info.severity = result.signature->severity;
                        info.filePath = filePath;
                        info.hashMd5 = md5;
                        info.hashSha1 = sha1;
                        info.hashSha256 = sha256;
                        info.description = result.signature->description;
                        info.recommendation = "Quarantine or delete the infected file";
                        info.aiConfidence = 0.99;
                        info.detectedAt = std::chrono::system_clock::now();
                        info.quarantined = false;
                        info.whitelisted = false;
                        onThreat(info);
                    }
                }
            }

            if (results.empty() && !sha1.empty()) {
                auto sha1It = m_sha1Index.find(sha1);
                if (sha1It != m_sha1Index.end() && sha1It->second->active) {
                    ScanMatchResult result{};
                    result.signature = sha1It->second;
                    result.filePath = filePath;
                    result.offset = 0;
                    result.severity = sha1It->second->severity;
                    result.confidence = 0.99;
                    results.push_back(result);

                    if (onThreat) {
                        ThreatInfo info;
                        info.id = result.signature->id;
                        info.name = result.signature->name;
                        info.displayName = result.signature->displayName;
                        info.type = result.signature->type;
                        info.severity = result.signature->severity;
                        info.filePath = filePath;
                        info.hashMd5 = md5;
                        info.hashSha1 = sha1;
                        info.hashSha256 = sha256;
                        info.description = result.signature->description;
                        info.recommendation = "Quarantine or delete the infected file";
                        info.aiConfidence = 0.99;
                        info.detectedAt = std::chrono::system_clock::now();
                        info.quarantined = false;
                        info.whitelisted = false;
                        onThreat(info);
                    }
                }
            }
        }

        return results;
    }

}
