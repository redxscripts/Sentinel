#pragma once

#include "CommonTypes.h"
#include <string>
#include <mutex>
#include <fstream>
#include <chrono>
#include <iomanip>
#include <sstream>

namespace Sentinel {

    enum class LogLevel {
        Trace = 0,
        Debug = 1,
        Info = 2,
        Warning = 3,
        Error = 4,
        Critical = 5
    };

    class Logger {
    public:
        static Logger& Instance();

        void Initialize(const std::string& logDirectory = "logs");
        void SetLogLevel(LogLevel level);
        void Log(LogLevel level, const std::string& message);
        void Log(LogLevel level, const char* format, ...);

        void Trace(const std::string& message);
        void Debug(const std::string& message);
        void Info(const std::string& message);
        void Warning(const std::string& message);
        void Error(const std::string& message);
        void Critical(const std::string& message);

        void Flush();

    private:
        Logger() = default;
        Logger(const Logger&) = delete;
        Logger& operator=(const Logger&) = delete;

        std::string GetTimestamp() const;
        std::string LogLevelToString(LogLevel level) const;
        void WriteToFile(const std::string& formattedMessage);

        std::mutex m_mutex;
        std::ofstream m_fileStream;
        LogLevel m_minLevel = LogLevel::Info;
        std::string m_logDirectory;
        bool m_initialized = false;
    };

}
