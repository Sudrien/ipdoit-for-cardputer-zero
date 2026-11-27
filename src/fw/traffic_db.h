/*
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include "traffic.h"

#include <ctime>
#include <string>
#include <vector>

struct sqlite3;

namespace fw {

// Traffic history in SQLite. Rows are queued in memory and written in one transaction per
// flush, so the microSD card sees a few page writes every few minutes instead of a write
// for every connection.
//
// Schema (PRAGMA user_version = 1), one row per connection or ufw log event:
//   event(id, ts, dir 'in'|'out', kind 'conn'|'ufw', action, proto, port,
//         program, exe, package, store, peer, iface)
// and a view `summary` with counts per (dir, kind, action, proto, port, program, package).
class TrafficDb {
public:
    TrafficDb() = default;
    ~TrafficDb();

    TrafficDb(const TrafficDb&) = delete;
    TrafficDb& operator=(const TrafficDb&) = delete;

    // Opens (creating if needed) and deletes rows older than `keep_days`.
    bool open(const std::string& path, int keep_days, std::string& error);
    bool is_open() const { return db_ != nullptr; }
    void close(); // flushes first

    void queue(std::vector<TrafficRow> rows);
    size_t pending() const { return queue_.size(); }

    // True when it is time to write: `interval` seconds since the last flush (and something
    // queued), or the queue reached `max_rows`.
    bool due(std::time_t now, int interval, size_t max_rows) const;
    // Writes everything queued in one transaction. On failure the rows stay queued.
    bool flush(std::time_t now, std::string* error = nullptr);

    // One entry per (dir, kind, action, proto, port, program, exe) seen since `since`.
    std::vector<TrafficEntry> load_summary(std::time_t since) const;

private:
    bool exec(const char* sql, std::string* error = nullptr);

    sqlite3* db_ = nullptr;
    std::vector<TrafficRow> queue_;
    std::time_t last_flush_ = 0;
};

} // namespace fw
