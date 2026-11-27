/*
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include "privilege.h"
#include "traffic.h"

#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace fw {

// Keeps one `ipdoit-helper watch` running (a single sudo call) and feeds what it streams
// into a TrafficLog. New connections and ufw log events are also appended to a log file.
class TrafficWatcher {
public:
    struct Snapshot {
        uint32_t revision = 0;
        bool running = false;      // the helper is streaming
        std::string error;         // why it stopped, when it did
        std::vector<TrafficEntry> entries;
    };

    TrafficWatcher(Privilege& privilege, std::string helper_path);
    ~TrafficWatcher();

    TrafficWatcher(const TrafficWatcher&) = delete;
    TrafficWatcher& operator=(const TrafficWatcher&) = delete;

    void start();   // no-op when already running
    void stop();
    void clear();   // forget what was seen (the log file is kept)

    Snapshot snapshot() const;
    uint32_t revision() const { return revision_.load(); }

    // $XDG_STATE_HOME/ipdoit-for-cardputer-zero/traffic.log (or ~/.local/state/...)
    static std::string log_path();

private:
    void loop();
    void handle_frame(std::map<std::string, std::string>& sections);
    void append_log(const std::vector<std::string>& lines);

    Privilege& privilege_;
    std::string helper_path_;
    std::thread thread_;
    std::atomic<bool> stop_{false};
    std::atomic<uint32_t> revision_{0};

    mutable std::mutex mutex_;
    TrafficLog log_;
    bool running_ = false;
    std::string error_;
};

} // namespace fw
