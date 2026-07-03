/*
 * Wazuh logging helper
 * Copyright (C) 2015, Wazuh Inc.
 * September 15, 2022.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef LOGGER_HELPER_H
#define LOGGER_HELPER_H

#include "commonDefs.h"
#include <cstdarg>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>

auto constexpr LOGGER_DEFAULT_TAG {"logger-helper"};

// We can't use std::source_location until C++20
#define LogEndl                                                                                                        \
    Log::SourceFile                                                                                                    \
    {                                                                                                                  \
        __FILE__, __LINE__, __func__                                                                                   \
    }
#define logInfo(X, Y, ...)   Log::Logger::info(X, LogEndl, Y, ##__VA_ARGS__)
#define logWarn(X, Y, ...)   Log::Logger::warning(X, LogEndl, Y, ##__VA_ARGS__)
#define logDebug1(X, Y, ...) Log::Logger::debug(X, LogEndl, Y, ##__VA_ARGS__)
#define logDebug2(X, Y, ...) Log::Logger::debugVerbose(X, LogEndl, Y, ##__VA_ARGS__)
#define logError(X, Y, ...)  Log::Logger::error(X, LogEndl, Y, ##__VA_ARGS__)
constexpr auto MAXLEN {65536};
// clang-format off
// Macros for use with Log::LogFn instances.
// Lazy: debug macros short-circuit when Log::GLOBAL_LOG_LEVEL > DEBUG, so expensive
// argument expressions are never evaluated when debug logging is inactive.
#define LOGFN_INFO(fn, fmt, ...)   do { if (Log::isLevelEnabled(Log::LOGLEVEL_INFO))   { (fn).info(  {__FILE__, __LINE__, __func__}, fmt, ##__VA_ARGS__); } } while (0)
#define LOGFN_WARN(fn, fmt, ...)   do { if (Log::isLevelEnabled(Log::LOGLEVEL_WARNING)) { (fn).warn(  {__FILE__, __LINE__, __func__}, fmt, ##__VA_ARGS__); } } while (0)
#define LOGFN_DEBUG1(fn, fmt, ...) do { if (Log::isLevelEnabled(Log::LOGLEVEL_DEBUG))  { (fn).debug1({__FILE__, __LINE__, __func__}, fmt, ##__VA_ARGS__); } } while (0)
#define LOGFN_DEBUG2(fn, fmt, ...) do { if (Log::isLevelEnabled(Log::LOGLEVEL_DEBUG_VERBOSE)) { (fn).debug2({__FILE__, __LINE__, __func__}, fmt, ##__VA_ARGS__); } } while (0)
#define LOGFN_ERROR(fn, fmt, ...)  do { if (Log::isLevelEnabled(Log::LOGLEVEL_ERROR))  { (fn).error( {__FILE__, __LINE__, __func__}, fmt, ##__VA_ARGS__); } } while (0)
// clang-format on

namespace Log
{
    auto constexpr LOGLEVEL_DEBUG_VERBOSE {5};
    auto constexpr LOGLEVEL_CRITICAL {4};
    auto constexpr LOGLEVEL_ERROR {3};
    auto constexpr LOGLEVEL_WARNING {2};
    auto constexpr LOGLEVEL_INFO {1};
    auto constexpr LOGLEVEL_DEBUG {0};
    struct SourceFile
    {
        const char* file;
        int line;
        const char* func;
    };
// Remove visibility of this extern function
#pragma GCC visibility push(hidden)

    extern std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>
        GLOBAL_LOG_FUNCTION;

    // Minimum level that LOGFN_* macros pass through. Default: LOGLEVEL_DEBUG (0) — all levels.
    // Set via setLogLevel() to short-circuit debug macros when debug is inactive.
    // Defined inline so every DSO gets its own copy without a separate .cpp definition.
    inline int GLOBAL_LOG_LEVEL {LOGLEVEL_DEBUG};
#pragma GCC visibility pop

    inline bool isLevelEnabled(int level) noexcept
    {
        return GLOBAL_LOG_FUNCTION && level >= GLOBAL_LOG_LEVEL;
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"

    /**
     * @brief Assign the global log function.
     *
     * @param logFunction callback function that is going to be called on every message logging operation.
     */
    static void assignLogFunction(
        const std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>&
            logFunction)
    {
        if (!GLOBAL_LOG_FUNCTION)
        {
            GLOBAL_LOG_FUNCTION = logFunction;
        }
    }

    /**
     * @brief Set the minimum log level for LOGFN_* macro short-circuiting.
     *
     * @param level One of the LOGLEVEL_* constants. Messages below this level are discarded
     *              at the macro expansion point — argument expressions are never evaluated.
     */
    static void setLogLevel(int level)
    {
        GLOBAL_LOG_LEVEL = level;
    }

    /**
     * @brief Deassign the global log function.
     *        Use it with care!
     *        Take into account that running it, you will disable the previous set logging functionality in the running
     *        executable.
     *
     */
    static void deassignLogFunction()
    {
        GLOBAL_LOG_FUNCTION = nullptr;
    }

#pragma GCC diagnostic pop

    /**
     * @brief Logging helper class.
     *
     */
    class Logger final
    {
    public:
        /**
         * @brief INFO log.
         *
         * @param tag Module tag.
         * @param msg Message to be logged.
         * @param sourceFile Log location.
         */
        static void info(const char* tag, SourceFile sourceFile, const char* msg, ...)
        {
            if (GLOBAL_LOG_FUNCTION)
            {
                std::va_list args;
                va_start(args, msg);

                GLOBAL_LOG_FUNCTION(LOGLEVEL_INFO,
                                    tag ? tag : LOGGER_DEFAULT_TAG,
                                    sourceFile.file,
                                    sourceFile.line,
                                    sourceFile.func,
                                    msg,
                                    args);

                va_end(args);
            }
        }

        /**
         * @brief WARNING LOG.
         *
         * @param tag Module tag.
         * @param msg Message to be logged.
         * @param sourceFile Log location.
         */
        static void warning(const char* tag, SourceFile sourceFile, const char* msg, ...)
        {
            if (GLOBAL_LOG_FUNCTION)
            {
                std::va_list args;
                va_start(args, msg);

                GLOBAL_LOG_FUNCTION(LOGLEVEL_WARNING,
                                    tag ? tag : LOGGER_DEFAULT_TAG,
                                    sourceFile.file,
                                    sourceFile.line,
                                    sourceFile.func,
                                    msg,
                                    args);

                va_end(args);
            }
        }

        /**
         * @brief DEBUG log.
         *
         * @param tag Module tag.
         * @param msg Message to be logged.
         * @param sourceFile Log location.
         */
        static void debug(const char* tag, SourceFile sourceFile, const char* msg, ...)
        {
            if (GLOBAL_LOG_FUNCTION)
            {
                std::va_list args;
                va_start(args, msg);

                GLOBAL_LOG_FUNCTION(LOGLEVEL_DEBUG,
                                    tag ? tag : LOGGER_DEFAULT_TAG,
                                    sourceFile.file,
                                    sourceFile.line,
                                    sourceFile.func,
                                    msg,
                                    args);

                va_end(args);
            }
        }

        /**
         * @brief DEBUG VERBOSE log.
         *
         * @param tag Module tag.
         * @param msg Message to be logged.
         * @param sourceFile Log location.
         */
        static void debugVerbose(const char* tag, SourceFile sourceFile, const char* msg, ...)
        {
            if (GLOBAL_LOG_FUNCTION)
            {
                std::va_list args;
                va_start(args, msg);

                GLOBAL_LOG_FUNCTION(LOGLEVEL_DEBUG_VERBOSE,
                                    tag ? tag : LOGGER_DEFAULT_TAG,
                                    sourceFile.file,
                                    sourceFile.line,
                                    sourceFile.func,
                                    msg,
                                    args);

                va_end(args);
            }
        }

        /**
         * @brief ERROR log.
         *
         * @param tag Module tag.
         * @param msg Message to be logged.
         * @param sourceFile Log location.
         */
        static void error(const char* tag, SourceFile sourceFile, const char* msg, ...)
        {
            if (GLOBAL_LOG_FUNCTION)
            {
                std::va_list args;
                va_start(args, msg);

                GLOBAL_LOG_FUNCTION(LOGLEVEL_ERROR,
                                    tag ? tag : LOGGER_DEFAULT_TAG,
                                    sourceFile.file,
                                    sourceFile.line,
                                    sourceFile.func,
                                    msg,
                                    args);

                va_end(args);
            }
        }
    };
    /**
     * @brief Pre-bound log wrapper — stores a tag and calls GLOBAL_LOG_FUNCTION with it.
     *
     * Each component receives a LogFn from its caller and calls compose("myname") to
     * build its own LogFn. The tag shown in every log line is always
     * "<process>(<current-library>)" — only the library currently executing, not the
     * full call chain.
     *
     * Use the LOGFN_WARN / LOGFN_INFO / LOGFN_DEBUG1 / LOGFN_DEBUG2 / LOGFN_ERROR macros
     * so that __FILE__ / __LINE__ / __func__ are captured at the actual call site.
     */
    struct LogFn
    {
        std::string m_tag;

        LogFn()
            : m_tag(LOGGER_DEFAULT_TAG)
        {
        }
        LogFn(std::string_view tag)
            : m_tag(tag)
        {
        } // NOLINT(google-explicit-constructor)
        LogFn(std::string tag)
            : m_tag(std::move(tag))
        {
        } // NOLINT(google-explicit-constructor)
        LogFn(const char* tag)
            : m_tag(tag ? tag : LOGGER_DEFAULT_TAG)
        {
        } // NOLINT(google-explicit-constructor)

        /**
         * Returns a new LogFn for @p component within the same process.
         * Replaces the library part of the tag — does NOT accumulate a chain.
         *   LogFn{"proc"}.compose("rocksdb")          → "proc(rocksdb)"
         *   LogFn{"proc(keystore)"}.compose("rocksdb") → "proc(rocksdb)"
         */
        LogFn compose(std::string_view component) const
        {
            const auto open = m_tag.find('(');
            const auto base = (open != std::string::npos) ? m_tag.substr(0, open) : m_tag;
            if (base.empty())
                return LogFn {std::string(component)};
            return LogFn {base + "(" + std::string(component) + ")"};
        }

        const char* c_str() const
        {
            return m_tag.c_str();
        }

        void info(SourceFile src, const char* fmt, ...) const
        {
            if (GLOBAL_LOG_FUNCTION)
            {
                std::va_list args;
                va_start(args, fmt);
                GLOBAL_LOG_FUNCTION(LOGLEVEL_INFO, m_tag.c_str(), src.file, src.line, src.func, fmt, args);
                va_end(args);
            }
        }

        void warn(SourceFile src, const char* fmt, ...) const
        {
            if (GLOBAL_LOG_FUNCTION)
            {
                std::va_list args;
                va_start(args, fmt);
                GLOBAL_LOG_FUNCTION(LOGLEVEL_WARNING, m_tag.c_str(), src.file, src.line, src.func, fmt, args);
                va_end(args);
            }
        }

        void debug1(SourceFile src, const char* fmt, ...) const
        {
            if (GLOBAL_LOG_FUNCTION)
            {
                std::va_list args;
                va_start(args, fmt);
                GLOBAL_LOG_FUNCTION(LOGLEVEL_DEBUG, m_tag.c_str(), src.file, src.line, src.func, fmt, args);
                va_end(args);
            }
        }

        void debug2(SourceFile src, const char* fmt, ...) const
        {
            if (GLOBAL_LOG_FUNCTION)
            {
                std::va_list args;
                va_start(args, fmt);
                GLOBAL_LOG_FUNCTION(LOGLEVEL_DEBUG_VERBOSE, m_tag.c_str(), src.file, src.line, src.func, fmt, args);
                va_end(args);
            }
        }

        void error(SourceFile src, const char* fmt, ...) const
        {
            if (GLOBAL_LOG_FUNCTION)
            {
                std::va_list args;
                va_start(args, fmt);
                GLOBAL_LOG_FUNCTION(LOGLEVEL_ERROR, m_tag.c_str(), src.file, src.line, src.func, fmt, args);
                va_end(args);
            }
        }
    }; // struct LogFn

    /**
     * @brief Returns the thread-local LogFn for the current module/process context.
     *
     * Each module thread sets this once via setModuleLogFn() so that shared
     * libraries can read the right base tag without being explicitly passed one.
     */
    inline LogFn& currentModuleLogFn()
    {
        thread_local LogFn tl_logFn;
        return tl_logFn;
    }

    /**
     * @brief Sets the module log context for the calling thread.
     *
     * Call this once per module thread before creating any shared-library objects.
     * Example: Log::setModuleLogFn(LogFn{WM_INVENTORY_SYNC_LOGTAG});
     */
    inline void setModuleLogFn(LogFn fn)
    {
        currentModuleLogFn() = std::move(fn);
    }

    /**
     * @brief RAII guard that temporarily installs a module LogFn on the calling thread.
     *
     * Saves the current thread-local LogFn on construction, installs the provided one,
     * and restores the saved value on destruction. Use before constructing objects that
     * call makeLibLogFn() so they inherit the correct caller context rather than the
     * default "logger-helper" fallback.
     *
     * The guard must not outlive the thread that created it — do not store it on the heap
     * or pass it to another thread.
     *
     * Example:
     *   {
     *       const Log::ScopedModuleLogFn guard {LogFn {callerName}};
     *       m_queue = std::make_unique<RocksDBQueue>(...);  // picks up callerName
     *   }  // previous context restored here
     */
    class ScopedModuleLogFn
    {
        LogFn m_saved;

    public:
        explicit ScopedModuleLogFn(LogFn fn)
            : m_saved(currentModuleLogFn())
        {
            setModuleLogFn(std::move(fn));
        }
        ~ScopedModuleLogFn()
        {
            setModuleLogFn(std::move(m_saved));
        }
        ScopedModuleLogFn(const ScopedModuleLogFn&) = delete;
        ScopedModuleLogFn& operator=(const ScopedModuleLogFn&) = delete;
    };
    /**
     * @brief Creates a LogFn for a shared library by composing the library name
     *        onto the current thread's module LogFn.
     *
     * Result: "<process>:<module>(<libName>)"  e.g. "wazuh-manager-modulesd:inventory-sync(rocksdb)"
     *         or "<process>(<libName>)"         e.g. "wazuh-manager-analysisd(indexer-connector)"
     *
     * The base context must have been set with Log::setModuleLogFn() on this thread before calling
     * this function. If it has not been set, the thread-local defaults to LogFn{"logger-helper"} and
     * the result will be "logger-helper(<libName>)" — a valid fallback, but without module context.
     */
    inline LogFn makeLibLogFn(std::string_view libName)
    {
        return currentModuleLogFn().compose(libName);
    }
} // namespace Log

// Backward-compatible aliases so existing callers keep working without changes.
using LogFn = Log::LogFn;
using Log::makeLibLogFn;

#endif // LOGGER_HELPER_H
