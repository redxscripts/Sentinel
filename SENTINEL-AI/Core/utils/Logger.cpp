#include "Logger.h"
#include <cstdio>
#include <cstdarg>
#include <filesystem>

#ifdef _WIN32
#include <windows.h>
#endif

namespace Sentinel {

    Logger& Logger::Instance() {
        static Logger instance;
        return instance;
    }

    void Logger::Initialize(const std::string& logDirectory) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_initialized) return;

        m_logDirectory = logDirectory;
        std::filesystem::create_directories(logDirectory);

        auto now = std::chrono::system_clock::now();
        auto time = std::chrono::system_clock::to_time_t(now);
        std::stringstream ss;
        ss << logDirectory << "/sentinel_" << std::put_time(std::localtime(&time), "%Y%m%d_%H%M%S") << ".log";

        m_fileStream.open(ss.str(), std::ios::app);
        if (m_fileStream.is_open()) {
            m_fileStream << "=== SENTINEL AI Engine Log Started ===\n";
            m_fileStream.flush();
        }

        m_initialized = true;
        Info("Logger initialized successfully");
    }

    void Logger::SetLogLevel(LogLevel level) {
        m_minLevel = level;
    }

    void Logger::Log(LogLevel level, const std::string& message) {
        if (level < m_minLevel) return;
        std::lock_guard<std::mutex> lock(m_mutex);
        std::stringstream ss;
        ss << "[" << GetTimestamp() << "] "
           << std::setw(8) << LogLevelToString(level) << " | "
           << message;
        WriteToFile(ss.str());
    }

    void Logger::Log(LogLevel level, const char* format, ...) {
        if (level < m_minLevel) return;
        char buffer[4096];
        va_list args;
        va_start(args, format);
        vsnprintf(buffer, sizeof(buffer), format, args);
        va_end(args);
        Log(level, std::string(buffer));
    }

    void Logger::Trace(const std::string& message) { Log(LogLevel::Trace, message); }
    void Logger::Debug(const std::string& message) { Log(LogLevel::Debug, message); }
    void Logger::Info(const std::string& message) { Log(LogLevel::Info, message); }
    void Logger::Warning(const std::string& message) { Log(LogLevel::Warning, message); }
    void Logger::Error(const std::string& message) { Log(LogLevel::Error, message); }
    void Logger::Critical(const std::string& message) { Log(LogLevel::Critical, message); }

    void Logger::Flush() {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_fileStream.is_open()) {
            m_fileStream.flush();
        }
    }

    std::string Logger::GetTimestamp() const {
        auto now = std::chrono::system_clock::now();
        auto time = std::chrono::system_clock::to_time_t(now);
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            now.time_since_epoch()) % 1000;

        std::stringstream ss;
        ss << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S");
        ss << '.' << std::setfill('0') << std::setw(3) << ms.count();
        return ss.str();
    }

    std::string Logger::LogLevelToString(LogLevel level) const {
        switch (level) {
            case LogLevel::Trace: return "TRACE";
            case LogLevel::Debug: return "DEBUG";
            case LogLevel::Info: return "INFO";
            case LogLevel::Warning: return "WARN";
            case LogLevel::Error: return "ERROR";
            case LogLevel::Critical: return "CRIT";
            default: return "UNKNOWN";
        }
    }

    void Logger::WriteToFile(const std::string& formattedMessage) {
        if (m_fileStream.is_open()) {
            m_fileStream << formattedMessage << std::endl;
#ifdef _WIN32
            OutputDebugStringA((formattedMessage + "\n").c_str());
#endif
        }
    }

}
