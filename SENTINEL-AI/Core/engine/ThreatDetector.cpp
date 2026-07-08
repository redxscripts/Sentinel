#include "ThreatDetector.h"
#include "FileUtils.h"
#include "HashCalculator.h"
#include "Logger.h"

#include <fstream>
#include <sstream>
#include <algorithm>
#include <cstring>
#include <cmath>
#include <regex>

#ifdef _WIN32
#include <tlhelp32.h>
#include <psapi.h>
#include <dbghelp.h>
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "dbghelp.lib")
#endif

namespace Sentinel {

    ThreatDetector& ThreatDetector::Instance() {
        static ThreatDetector instance;
        return instance;
    }

    bool ThreatDetector::Initialize(const std::string& signaturePath) {
        if (!signaturePath.empty()) {
            return SignatureScanner::Instance().LoadSignaturesFromFile(signaturePath) ||
                   SignatureScanner::Instance().LoadSignaturesFromDirectory(signaturePath);
        }
        return true;
    }

    void ThreatDetector::SetScanCallback(ThreatCallback onThreat) {
        SignatureScanner::Instance();
    }

    void ThreatDetector::SetProgressCallback(ProgressCallback onProgress) {
    }

    AnalysisResult ThreatDetector::AnalyzeFile(const std::string& filePath) {
        std::string ext = FileUtils::Instance().GetFileExtension(filePath);
        std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);

        if (ext == ".exe" || ext == ".dll" || ext == ".sys" || ext == ".ocx") {
            return AnalyzePE(filePath);
        } else if (ext == ".ps1" || ext == ".bat" || ext == ".cmd" || ext == ".vbs" || ext == ".js" || ext == ".hta") {
            return AnalyzeScript(filePath);
        } else if (ext == ".doc" || ext == ".docx" || ext == ".xls" || ext == ".xlsx" || ext == ".ppt" || ext == ".pptx" || ext == ".pdf") {
            return AnalyzeDocument(filePath);
        }

        AnalysisResult result{};
        result.filePath = filePath;
        result.detectedType = ThreatType::Unknown;
        result.severity = ThreatSeverity::Info;
        result.confidence = 0.0;

        std::vector<uint8_t> buffer;
        if (FileUtils::Instance().ReadFileToBuffer(filePath, buffer, 65536)) {
            result.confidence = static_cast<double>(buffer.size()) / 65536.0;
            std::vector<std::string> strings = ExtractStrings(buffer.data(), buffer.size(), 6);
            std::vector<std::string> indicators;

            for (const auto& str : strings) {
                if (str.find("http") != std::string::npos ||
                    str.find("cmd.exe") != std::string::npos ||
                    str.find("powershell") != std::string::npos ||
                    str.find("rundll32") != std::string::npos) {
                    indicators.push_back(str);
                }
            }

            if (!indicators.empty()) {
                result.severity = ThreatSeverity::Medium;
                result.confidence = 0.6;
                result.indicators = indicators;
                result.description = "File contains suspicious strings";
                result.recommendation = "Manual review recommended";
            }

            double entropy = CalculateEntropy(buffer.data(), buffer.size());
            if (entropy > 7.5) {
                result.severity = std::max(result.severity, ThreatSeverity::Medium);
                result.indicators.push_back("High entropy: possible packed/encrypted content");
                result.description += "; High entropy detected";
            }
        }

        return result;
    }

    AnalysisResult ThreatDetector::AnalyzeProcess(uint32_t pid, const std::string& processPath) {
        AnalysisResult result{};
        result.filePath = processPath;
        result.detectedType = ThreatType::Unknown;
        result.severity = ThreatSeverity::Info;
        result.confidence = 0.0;

#ifdef _WIN32
        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (hProcess == nullptr) {
            result.description = "Failed to open process";
            return result;
        }

        char exePath[MAX_PATH] = {0};
        if (GetModuleFileNameExA(hProcess, nullptr, exePath, MAX_PATH)) {
            result.filePath = exePath;
        }

        HMODULE hMods[1024];
        DWORD cbNeeded;
        if (EnumProcessModules(hProcess, hMods, sizeof(hMods), &cbNeeded)) {
            for (size_t i = 0; i < (cbNeeded / sizeof(HMODULE)); ++i) {
                char modName[MAX_PATH] = {0};
                if (GetModuleBaseNameA(hProcess, hMods[i], modName, sizeof(modName))) {
                    std::string moduleName = modName;
                    std::transform(moduleName.begin(), moduleName.end(), moduleName.begin(), ::tolower);
                    if (IsSuspiciousImport(moduleName)) {
                        result.indicators.push_back("Suspicious module: " + moduleName);
                        result.severity = std::max(result.severity, ThreatSeverity::High);
                    }
                }
            }
        }

        CloseHandle(hProcess);
#endif

        if (!result.indicators.empty()) {
            result.confidence = 0.85;
            result.description = "Process has suspicious characteristics";
            result.recommendation = "Investigate process activity and consider termination";
        }

        return result;
    }

    AnalysisResult ThreatDetector::AnalyzeNetworkConnection(const NetworkConnection& connection) {
        AnalysisResult result{};
        result.detectedType = ThreatType::Unknown;
        result.severity = ThreatSeverity::Info;
        result.confidence = 0.0;

        static const std::vector<std::string> suspiciousPorts = {
            "4444", "5555", "6666", "7777", "1337", "31337", "12345", "54321",
            "8080", "8443", "9001", "9030"
        };

        static const std::vector<std::string> suspiciousProcesses = {
            "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
            "spoolsv.exe", "explorer.exe"
        };

        std::string procName = connection.processName;
        std::transform(procName.begin(), procName.end(), procName.begin(), ::tolower);

        if (connection.isC2) {
            result.detectedType = ThreatType::C2Communication;
            result.severity = ThreatSeverity::Critical;
            result.confidence = 0.98;
            result.description = "Communication with known C2 server detected";
            result.recommendation = "Immediately block connection and terminate process";
            return result;
        }

        for (const auto& port : suspiciousPorts) {
            if (connection.localPort == static_cast<uint16_t>(std::stoi(port)) ||
                connection.remotePort == static_cast<uint16_t>(std::stoi(port))) {
                result.indicators.push_back("Suspicious port: " + port);
                result.severity = std::max(result.severity, ThreatSeverity::High);
            }
        }

        for (const auto& proc : suspiciousProcesses) {
            if (procName.find(proc) != std::string::npos && connection.remotePort != 0) {
                result.indicators.push_back("System process with network activity: " + procName);
                result.severity = std::max(result.severity, ThreatSeverity::Medium);
            }
        }

        if (!result.indicators.empty()) {
            result.confidence = 0.75;
            result.description = "Network connection exhibits suspicious patterns";
            result.recommendation = "Monitor connection and investigate process origin";
        }

        return result;
    }

    AnalysisResult ThreatDetector::AnalyzeRegistryKey(const RegistryKeyInfo& keyInfo) {
        AnalysisResult result{};
        result.detectedType = ThreatType::Unknown;
        result.severity = ThreatSeverity::Info;
        result.confidence = 0.0;

        if (keyInfo.isPersistenceMechanism) {
            result.detectedType = ThreatType::Backdoor;
            result.severity = keyInfo.riskLevel;
            result.confidence = 0.9;
            result.description = "Registry persistence mechanism detected";
            result.recommendation = "Remove registry entry and scan associated file";
            result.indicators.push_back(keyInfo.path);
        }

        if (!keyInfo.valueData.empty()) {
            if (keyInfo.valueData.find("powershell") != std::string::npos ||
                keyInfo.valueData.find("cmd.exe") != std::string::npos ||
                keyInfo.valueData.find("rundll32") != std::string::npos ||
                keyInfo.valueData.find("mshta") != std::string::npos) {
                result.indicators.push_back("Suspicious command in registry value");
                result.severity = std::max(result.severity, ThreatSeverity::High);
                result.confidence = std::max(result.confidence, 0.8);
            }
        }

        if (!result.indicators.empty()) {
            result.description = "Registry key contains suspicious content";
            result.recommendation = "Investigate and clean registry entry";
        }

        return result;
    }

    std::vector<AnalysisResult> ThreatDetector::AnalyzeFileEntropy(const std::string& filePath) {
        std::vector<AnalysisResult> results;
        std::vector<uint8_t> buffer;
        if (!FileUtils::Instance().ReadFileToBuffer(filePath, buffer)) {
            return results;
        }

        double entropy = CalculateEntropy(buffer.data(), buffer.size());
        if (entropy > 7.5) {
            AnalysisResult result{};
            result.filePath = filePath;
            result.detectedType = ThreatType::Unknown;
            result.severity = ThreatSeverity::Medium;
            result.confidence = 0.7;
            result.description = "High entropy file - possible packed or encrypted malware";
            result.indicators.push_back("Entropy: " + std::to_string(entropy));
            result.recommendation = "Deep analysis recommended - unpack and scan";
            results.push_back(result);
        }

        return results;
    }

    double ThreatDetector::CalculateEntropy(const uint8_t* data, size_t length) {
        if (length == 0) return 0.0;

        std::vector<int> counts(256, 0);
        for (size_t i = 0; i < length; ++i) {
            counts[data[i]]++;
        }

        double entropy = 0.0;
        for (int count : counts) {
            if (count > 0) {
                double p = static_cast<double>(count) / length;
                entropy -= p * std::log2(p);
            }
        }
        return entropy;
    }

    double ThreatDetector::CalculateFileEntropy(const std::string& filePath) {
        std::vector<uint8_t> buffer;
        if (!FileUtils::Instance().ReadFileToBuffer(filePath, buffer, 65536)) {
            return 0.0;
        }
        return CalculateEntropy(buffer.data(), buffer.size());
    }

    bool ThreatDetector::IsPackedExecutable(const std::string& filePath) {
        std::vector<uint8_t> buffer;
        if (!FileUtils::Instance().ReadFileToBuffer(filePath, buffer, 65536)) {
            return false;
        }

        double entropy = CalculateEntropy(buffer.data(), buffer.size());
        if (entropy > 7.0) return true;

        std::vector<std::string> packers = DetectPacker(buffer.data(), buffer.size());
        return !packers.empty();
    }

    bool ThreatDetector::HasSuspiciousImports(const std::string& filePath) {
        return false;
    }

    bool ThreatDetector::IsLOLBin(const std::string& processName, const std::string& commandLine) {
        static const std::vector<std::string> lolbins = {
            "certutil.exe", "bitsadmin.exe", "mshta.exe", "msbuild.exe",
            "msxsl.exe", "regsvr32.exe", "rundll32.exe", "cscript.exe",
            "wscript.exe", "powershell.exe", "pwsh.exe", "cmd.exe",
            "wmic.exe", "msiexec.exe", "installutil.exe", "regasm.exe",
            "regsvcs.exe", "mshta.exe", "ieexec.exe", "javaw.exe"
        };

        std::string name = processName;
        std::transform(name.begin(), name.end(), name.begin(), ::tolower);

        for (const auto& lolbin : lolbins) {
            if (name.find(lolbin) != std::string::npos) {
                if (commandLine.find("http") != std::string::npos ||
                    commandLine.find("download") != std::string::npos ||
                    commandLine.find("invoke") != std::string::npos ||
                    commandLine.find("expression") != std::string::npos ||
                    commandLine.find("enc") != std::string::npos ||
                    commandLine.find("base64") != std::string::npos) {
                    return true;
                }
            }
        }
        return false;
    }

    bool ThreatDetector::IsFilelessIndicator(const std::string& processPath, const std::string& commandLine) {
        std::transform(commandLine.begin(), commandLine.end(), const_cast<std::string&>(commandLine), ::tolower);

        if (commandLine.find("invoke-expression") != std::string::npos) return true;
        if (commandLine.find("iex") != std::string::npos) return true;
        if (commandLine.find("base64") != std::string::npos) return true;
        if (commandLine.find("encryptedcommand") != std::string::npos) return true;
        if (commandLine.find("-w hidden") != std::string::npos) return true;
        if (commandLine.find("nop") != std::string::npos) return true;

        return false;
    }

    std::vector<std::string> ThreatDetector::DetectPacker(const uint8_t* data, size_t length) {
        std::vector<std::string> packers;

        if (length >= 2 && data[0] == 'M' && data[1] == 'Z') {
            if (length > 100) {
                for (size_t i = 0; i < length - 4; ++i) {
                    if (data[i] == 'U' && data[i+1] == 'P' && data[i+2] == 'X' && data[i+3] == '0') {
                        packers.push_back("UPX");
                        break;
                    }
                    if (data[i] == 'M' && data[i+1] == 'P' && data[i+2] == 'R' && data[i+3] == 'E') {
                        packers.push_back("MPRESS");
                        break;
                    }
                    if (data[i] == 'A' && data[i+1] == 'S' && data[i+2] == 'P' && data[i+3] == 'A') {
                        packers.push_back("ASPack");
                        break;
                    }
                    if (data[i] == 'P' && data[i+1] == 'E' && data[i+2] == 'C' && data[i+3] == 'O') {
                        packers.push_back("PECoff");
                        break;
                    }
                }
            }
        }

        return packers;
    }

    std::vector<std::string> ThreatDetector::ExtractStrings(const uint8_t* data, size_t length, size_t minLength) {
        std::vector<std::string> strings;
        std::string current;

        for (size_t i = 0; i < length; ++i) {
            if (data[i] >= 0x20 && data[i] <= 0x7E) {
                current += static_cast<char>(data[i]);
            } else {
                if (current.length() >= minLength) {
                    strings.push_back(current);
                }
                current.clear();
            }
        }

        if (current.length() >= minLength) {
            strings.push_back(current);
        }

        return strings;
    }

    ThreatSeverity ThreatDetector::CalculateRiskLevel(const std::vector<std::string>& indicators,
                                                      double aiConfidence,
                                                      ThreatSeverity baseSeverity) {
        int riskScore = static_cast<int>(baseSeverity);

        for (const auto& indicator : indicators) {
            if (indicator.find("C2") != std::string::npos) riskScore += 2;
            if (indicator.find("injection") != std::string::npos) riskScore += 2;
            if (indicator.find("encrypted") != std::string::npos) riskScore += 1;
            if (indicator.find("packed") != std::string::npos) riskScore += 1;
            if (indicator.find("powershell") != std::string::npos) riskScore += 1;
        }

        riskScore += static_cast<int>(aiConfidence * 2);
        riskScore = std::clamp(riskScore, 0, 4);

        return static_cast<ThreatSeverity>(riskScore);
    }

    void ThreatDetector::QuarantineFile(const std::string& filePath) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_quarantineCache[filePath] = true;
    }

    bool ThreatDetector::DeleteFile(const std::string& filePath) {
        return FileUtils::Instance().DeleteFile(filePath);
    }

    bool ThreatDetector::IsQuarantined(const std::string& filePath) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_quarantineCache.find(filePath);
        return it != m_quarantineCache.end() && it->second;
    }

    std::vector<std::string> ThreatDetector::GetQuarantineList() {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<std::string> quarantined;
        for (const auto& [path, quarantined_] : m_quarantineCache) {
            if (quarantined_) {
                quarantined.push_back(path);
            }
        }
        return quarantined;
    }

    AnalysisResult ThreatDetector::AnalyzePE(const std::string& filePath) {
        AnalysisResult result{};
        result.filePath = filePath;
        result.detectedType = ThreatType::Unknown;
        result.severity = ThreatSeverity::Info;
        result.confidence = 0.0;

        std::vector<uint8_t> buffer;
        if (!FileUtils::Instance().ReadFileToBuffer(filePath, buffer, 65536)) {
            result.description = "Failed to read file";
            return result;
        }

        double entropy = CalculateEntropy(buffer.data(), buffer.size());
        if (entropy > 7.5) {
            result.indicators.push_back("High entropy (" + std::to_string(entropy) + ") - packed/encrypted");
            result.severity = std::max(result.severity, ThreatSeverity::Medium);
            result.confidence = std::max(result.confidence, 0.6);
        }

        std::vector<std::string> packers = DetectPacker(buffer.data(), buffer.size());
        if (!packers.empty()) {
            result.indicators.push_back("Packer detected: " + packers[0]);
            result.severity = std::max(result.severity, ThreatSeverity::Medium);
            result.confidence = std::max(result.confidence, 0.7);
        }

        std::vector<std::string> strings = ExtractStrings(buffer.data(), buffer.size(), 8);
        for (const auto& str : strings) {
            if (str.find("http") != std::string::npos ||
                str.find("ftp.") != std::string::npos ||
                str.find("tcp://") != std::string::npos ||
                str.find(".onion") != std::string::npos) {
                result.indicators.push_back("URL/Network string: " + str);
                result.severity = std::max(result.severity, ThreatSeverity::Medium);
            }
            if (str.find("password") != std::string::npos ||
                str.find("credential") != std::string::npos ||
                str.find("keylog") != std::string::npos ||
                str.find("inject") != std::string::npos) {
                result.indicators.push_back("Suspicious string: " + str);
                result.severity = std::max(result.severity, ThreatSeverity::High);
            }
        }

        if (!result.indicators.empty()) {
            result.description = "PE file exhibits suspicious characteristics";
            result.recommendation = "Deep analysis recommended - run in sandbox";
            result.confidence = std::min(result.confidence + 0.2, 0.95);
        } else {
            result.description = "No suspicious indicators found in PE file";
            result.confidence = 0.3;
        }

        return result;
    }

    AnalysisResult ThreatDetector::AnalyzeScript(const std::string& filePath) {
        AnalysisResult result{};
        result.filePath = filePath;
        result.detectedType = ThreatType::FilelessMalware;
        result.severity = ThreatSeverity::Medium;
        result.confidence = 0.0;

        std::vector<uint8_t> buffer;
        if (!FileUtils::Instance().ReadFileToBuffer(filePath, buffer)) {
            result.description = "Failed to read script file";
            return result;
        }

        std::string content(reinterpret_cast<char*>(buffer.data()), buffer.size());
        std::transform(content.begin(), content.end(), content.begin(), ::tolower);

        if (content.find("invoke-expression") != std::string::npos ||
            content.find("iex ") != std::string::npos ||
            content.find("base64") != std::string::npos) {
            result.indicators.push_back("Obfuscated PowerShell execution");
            result.severity = ThreatSeverity::High;
            result.confidence = 0.8;
        }

        if (content.find("downloadstring") != std::string::npos ||
            content.find("downloadfile") != std::string::npos) {
            result.indicators.push_back("PowerShell download cradle");
            result.severity = ThreatSeverity::High;
            result.confidence = 0.85;
        }

        if (content.find("createobject") != std::string::npos &&
            content.find("wscript.shell") != std::string::npos) {
            result.indicators.push_back("WScript shell automation");
            result.severity = ThreatSeverity::High;
            result.confidence = 0.8;
        }

        if (content.find("reg add") != std::string::npos ||
            content.find("reg delete") != std::string::npos) {
            result.indicators.push_back("Registry modification via script");
            result.severity = std::max(result.severity, ThreatSeverity::Medium);
            result.confidence = std::max(result.confidence, 0.6);
        }

        if (content.find("net user") != std::string::npos ||
            content.find("net localgroup") != std::string::npos) {
            result.indicators.push_back("User/group manipulation");
            result.severity = std::max(result.severity, ThreatSeverity::High);
            result.confidence = std::max(result.confidence, 0.75);
        }

        if (!result.indicators.empty()) {
            result.description = "Script contains malicious indicators";
            result.recommendation = "Review script content and remove if malicious";
            result.confidence = std::min(result.confidence + 0.1, 0.95);
        } else {
            result.description = "No obvious malicious patterns found";
            result.confidence = 0.4;
        }

        return result;
    }

    AnalysisResult ThreatDetector::AnalyzeDocument(const std::string& filePath) {
        AnalysisResult result{};
        result.filePath = filePath;
        result.detectedType = ThreatType::Exploit;
        result.severity = ThreatSeverity::Medium;
        result.confidence = 0.0;

        std::vector<uint8_t> buffer;
        if (!FileUtils::Instance().ReadFileToBuffer(filePath, buffer, 65536)) {
            result.description = "Failed to read document";
            return result;
        }

        std::string content(reinterpret_cast<char*>(buffer.data()), buffer.size());
        std::transform(content.begin(), content.end(), content.begin(), ::tolower);

        if (content.find("shell") != std::string::npos &&
            content.find("activex") != std::string::npos) {
            result.indicators.push_back("Potential ActiveX exploit");
            result.severity = ThreatSeverity::High;
            result.confidence = 0.7;
        }

        if (content.find("autoexec") != std::string::npos ||
            content.find("auto_open") != std::string::npos) {
            result.indicators.push_back("Auto-execution macro trigger");
            result.severity = ThreatSeverity::High;
            result.confidence = 0.8;
        }

        if (content.find("powershell") != std::string::npos ||
            content.find("cmd.exe") != std::string::npos) {
            result.indicators.push_back("Command execution in document");
            result.severity = ThreatSeverity::High;
            result.confidence = 0.75;
        }

        if (!result.indicators.empty()) {
            result.description = "Document contains potential exploit content";
            result.recommendation = "Open in sandboxed environment or reject file";
        } else {
            result.description = "No obvious exploit patterns found";
            result.confidence = 0.3;
        }

        return result;
    }

    bool ThreatDetector::IsSuspiciousImport(const std::string& importName) {
        static const std::vector<std::string> suspiciousImports = {
            "WriteProcessMemory", "VirtualAllocEx", "CreateRemoteThread",
            "SetWindowsHookEx", "CallNextHookEx", "GetAsyncKeyState",
            "GetForegroundWindow", "InternetOpenUrl", "URLDownloadToFile",
            "WinExec", "ShellExecute", "CreateProcess", "RegSetValueEx",
            "AdjustTokenPrivileges", "LookupPrivilegeValue", "NtUnmapViewOfSection",
            "NtQueueApcThread", "NtSetInformationThread"
        };

        std::string lower = importName;
        std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
        for (const auto& imp : suspiciousImports) {
            std::string lowerImp = imp;
            std::transform(lowerImp.begin(), lowerImp.end(), lowerImp.begin(), ::tolower);
            if (lower == lowerImp) return true;
        }
        return false;
    }

    bool ThreatDetector::IsObfuscated(const uint8_t* data, size_t length) {
        if (length < 256) return false;

        size_t zeroCount = 0;
        size_t highEntropyCount = 0;

        for (size_t i = 0; i < length; i += 256) {
            size_t chunkSize = std::min<size_t>(256, length - i);
            double entropy = CalculateEntropy(data + i, chunkSize);
            if (entropy > 7.0) highEntropyCount++;

            for (size_t j = i; j < i + chunkSize; ++j) {
                if (data[j] == 0) zeroCount++;
            }
        }

        return (highEntropyCount > length / 512) || (zeroCount > length / 4);
    }

    bool ThreatDetector::ContainsExploitPatterns(const uint8_t* data, size_t length) {
        static const std::vector<std::vector<uint8_t>> patterns = {
            {0x90, 0x90, 0x90, 0x90, 0xCC},
            {0xEB, 0xFE},
            {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
        };

        for (const auto& pattern : patterns) {
            for (size_t i = 0; i <= length - pattern.size(); ++i) {
                bool match = true;
                for (size_t j = 0; j < pattern.size(); ++j) {
                    if (data[i + j] != pattern[j]) {
                        match = false;
                        break;
                    }
                }
                if (match) return true;
            }
        }
        return false;
    }

    std::vector<std::string> ThreatDetector::GetSuspiciousStrings(const uint8_t* data, size_t length) {
        std::vector<std::string> suspicious;
        std::vector<std::string> strings = ExtractStrings(data, length, 8);

        for (const auto& str : strings) {
            if (str.find("http") != std::string::npos) suspicious.push_back(str);
            else if (str.find("cmd.exe") != std::string::npos) suspicious.push_back(str);
            else if (str.find("powershell") != std::string::npos) suspicious.push_back(str);
            else if (str.find("password") != std::string::npos) suspicious.push_back(str);
        }

        return suspicious;
    }

    std::vector<std::string> ThreatDetector::GetNetworkIndicators(const uint8_t* data, size_t length) {
        std::vector<std::string> indicators;
        std::vector<std::string> strings = ExtractStrings(data, length, 7);

        for (const auto& str : strings) {
            if (str.find("http://") != std::string::npos || str.find("https://") != std::string::npos) {
                indicators.push_back(str);
            } else if (str.find(".onion") != std::string::npos) {
                indicators.push_back("Tor hidden service: " + str);
            } else if (std::regex_match(str, std::regex("^\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$"))) {
                indicators.push_back("IP address: " + str);
            }
        }

        return indicators;
    }

}
