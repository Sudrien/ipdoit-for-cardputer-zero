/*
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include "privilege.h"
#include "traffic.h"
#include "traffic_db.h"

#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace fw {

// Keeps one `ipdoit-helper watch` running (a single sudo call) and feeds what it streams
// into a TrafficLog. New connections and ufw log events are kept in a SQLite history,
// written in batches (see kFlushSeconds) to spare the microSD card.
class TrafficWatcher {
public:
    struct Snapshot {
        uint32_t revision = 0;
        bool running = false;      // the helper is streaming
        std::string error;         // why it stopped, when it did
        std::string db_error;      // history database problem, empty when fine
        size_t unsaved = 0;        // rows waiting for the next batched write
        std::vector<TrafficEntry> entries;
    };

    TrafficWatcher(Privilege& privilege, std::string helper_path);
    ~TrafficWatcher();

    TrafficWatcher(const TrafficWatcher&) = delete;
    TrafficWatcher& operator=(const TrafficWatcher&) = delete;

    void start();   // no-op when already running
    void stop();
    void clear();   // forget what is listed (the history database is kept)

    Snapshot snapshot() const;
    uint32_t revision() const { return revision_.load(); }

    // $XDG_STATE_HOME/ipdoit-for-cardputer-zero/traffic.db (or ~/.local/state/...)
    static std::string db_path();

    static constexpr int kFlushSeconds = 300;     // write the history at most this often...
    static constexpr size_t kFlushRows = 2000;    // ...unless this many rows are waiting
    static constexpr int kKeepDays = 30;          // older rows are deleted on start
    static constexpr int kHistoryDays = 7;        // listed on the Log page when it opens

private:
    void loop();
    void handle_frame(std::map<std::string, std::string>& sections);
    void open_history();

    Privilege& privilege_;
    std::string helper_path_;
    std::thread thread_;
    std::atomic<bool> stop_{false};
    std::atomic<uint32_t> revision_{0};

    mutable std::mutex mutex_;
    TrafficLog log_;
    bool running_ = false;
    std::string error_;
    std::string db_error_;
    size_t unsaved_ = 0;
    TrafficDb db_; // only touched on the watcher thread
};

} // namespace fw
