/*
 * SPDX-License-Identifier: MIT
 */

#include "traffic_db.h"

#include <sqlite3.h>

#include <filesystem>

namespace fs = std::filesystem;

namespace fw {
namespace {

constexpr int kSchemaVersion = 1;

const char* kSchema = R"sql(
CREATE TABLE IF NOT EXISTS event(
    id      INTEGER PRIMARY KEY,
    ts      INTEGER NOT NULL,          -- unix time
    dir     TEXT    NOT NULL,          -- 'in' or 'out'
    kind    TEXT    NOT NULL,          -- 'conn' (seen with ss) or 'ufw' (kernel log)
    action  TEXT,                      -- ufw: BLOCK, ALLOW, LIMIT BLOCK, ...
    proto   TEXT    NOT NULL,
    port    INTEGER NOT NULL,          -- in: local port; out: remote port
    program TEXT,                      -- process name, '?' when unknown
    exe     TEXT,                      -- executable (or script) path
    package TEXT,                      -- dpkg package owning exe; NULL when none
    store   INTEGER NOT NULL DEFAULT 0,-- 1: CardputerZero store app
    peer    TEXT,                      -- remote address
    iface   TEXT                       -- ufw: interface
);
CREATE INDEX IF NOT EXISTS event_ts ON event(ts);
CREATE INDEX IF NOT EXISTS event_package ON event(package);
CREATE INDEX IF NOT EXISTS event_port ON event(port, proto);
CREATE VIEW IF NOT EXISTS summary AS
    SELECT dir, kind, action, proto, port, program, package, store,
           COUNT(*) AS n, COUNT(DISTINCT peer) AS peers,
           datetime(MIN(ts), 'unixepoch', 'localtime') AS first,
           datetime(MAX(ts), 'unixepoch', 'localtime') AS last
    FROM event GROUP BY dir, kind, action, proto, port, program, package
    ORDER BY MAX(ts) DESC;
)sql";

std::string text_col(sqlite3_stmt* st, int i) {
    const auto* t = sqlite3_column_text(st, i);
    return t ? reinterpret_cast<const char*>(t) : "";
}

void bind_text(sqlite3_stmt* st, int i, const std::string& s, bool null_if_empty = true) {
    if (s.empty() && null_if_empty) sqlite3_bind_null(st, i);
    else sqlite3_bind_text(st, i, s.c_str(), static_cast<int>(s.size()), SQLITE_TRANSIENT);
}

} // namespace

TrafficDb::~TrafficDb() {
    close();
}

bool TrafficDb::exec(const char* sql, std::string* error) {
    char* msg = nullptr;
    if (sqlite3_exec(db_, sql, nullptr, nullptr, &msg) == SQLITE_OK) return true;
    if (error) *error = msg ? msg : "sqlite error";
    sqlite3_free(msg);
    return false;
}

bool TrafficDb::open(const std::string& path, int keep_days, std::string& error) {
    close();
    std::error_code ec;
    fs::create_directories(fs::path(path).parent_path(), ec);
    if (sqlite3_open_v2(path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                        nullptr) != SQLITE_OK) {
        error = db_ ? sqlite3_errmsg(db_) : "cannot open database";
        sqlite3_close(db_);
        db_ = nullptr;
        return false;
    }
    sqlite3_busy_timeout(db_, 2000); // someone may be reading it with sqlite3 over SSH
    // Flash-friendly: a rollback journal that is truncated, not deleted (no directory
    // updates per transaction), and no fsync of the journal on every commit. Transactions
    // are rare (batched), so WAL's extra checkpoint copy would not pay off.
    exec("PRAGMA journal_mode=TRUNCATE; PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY;");
    if (!exec(kSchema, &error)) {
        close();
        return false;
    }
    exec(("PRAGMA user_version=" + std::to_string(kSchemaVersion) + ";").c_str());
    if (keep_days > 0) {
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db_, "DELETE FROM event WHERE ts < ?", -1, &st, nullptr) ==
            SQLITE_OK) {
            sqlite3_bind_int64(st, 1, std::time(nullptr) - keep_days * 86400LL);
            sqlite3_step(st);
        }
        sqlite3_finalize(st);
    }
    last_flush_ = std::time(nullptr);
    return true;
}

void TrafficDb::close() {
    if (!db_) return;
    flush(std::time(nullptr));
    sqlite3_close(db_);
    db_ = nullptr;
}

void TrafficDb::queue(std::vector<TrafficRow> rows) {
    if (queue_.empty()) {
        queue_ = std::move(rows);
        return;
    }
    queue_.insert(queue_.end(), std::make_move_iterator(rows.begin()),
                  std::make_move_iterator(rows.end()));
}

bool TrafficDb::due(std::time_t now, int interval, size_t max_rows) const {
    if (queue_.empty()) return false;
    return queue_.size() >= max_rows || now - last_flush_ >= interval;
}

bool TrafficDb::flush(std::time_t now, std::string* error) {
    if (!db_ || queue_.empty()) {
        last_flush_ = now;
        return db_ != nullptr;
    }
    if (!exec("BEGIN", error)) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_,
                           "INSERT INTO event(ts, dir, kind, action, proto, port, program, exe,"
                           " package, store, peer, iface) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                           -1, &st, nullptr) != SQLITE_OK) {
        if (error) *error = sqlite3_errmsg(db_);
        exec("ROLLBACK");
        return false;
    }
    bool ok = true;
    for (const auto& r : queue_) {
        sqlite3_reset(st);
        sqlite3_bind_int64(st, 1, r.ts);
        sqlite3_bind_text(st, 2, r.in ? "in" : "out", -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 3, r.ufw ? "ufw" : "conn", -1, SQLITE_STATIC);
        bind_text(st, 4, r.action);
        bind_text(st, 5, r.proto, false);
        sqlite3_bind_int(st, 6, r.port);
        bind_text(st, 7, r.program);
        bind_text(st, 8, r.exe);
        bind_text(st, 9, r.package);
        sqlite3_bind_int(st, 10, r.store ? 1 : 0);
        bind_text(st, 11, r.peer);
        bind_text(st, 12, r.iface);
        if (sqlite3_step(st) != SQLITE_DONE) {
            if (error) *error = sqlite3_errmsg(db_);
            ok = false;
            break;
        }
    }
    sqlite3_finalize(st);
    if (!ok || !exec("COMMIT", error)) {
        exec("ROLLBACK");
        return false;
    }
    queue_.clear();
    last_flush_ = now;
    return true;
}

std::vector<TrafficEntry> TrafficDb::load_summary(std::time_t since) const {
    std::vector<TrafficEntry> out;
    if (!db_) return out;
    // SQLite returns the bare columns (peer, package, store) from the row holding MAX(ts).
    const char* sql =
        "SELECT dir, kind, COALESCE(action,''), proto, port, COALESCE(program,''),"
        " COALESCE(exe,''), COUNT(*), MIN(ts), MAX(ts), COALESCE(peer,''),"
        " COALESCE(package,''), store, group_concat(DISTINCT peer)"
        " FROM event WHERE ts >= ?"
        " GROUP BY dir, kind, action, proto, port, program, exe";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK) return out;
    sqlite3_bind_int64(st, 1, since);
    while (sqlite3_step(st) == SQLITE_ROW) {
        TrafficEntry e;
        e.in = text_col(st, 0) == "in";
        e.ufw = text_col(st, 1) == "ufw";
        e.action = text_col(st, 2);
        e.proto = text_col(st, 3);
        e.port = sqlite3_column_int(st, 4);
        e.process = text_col(st, 5);
        e.exe = text_col(st, 6);
        e.count = sqlite3_column_int(st, 7);
        e.first = static_cast<std::time_t>(sqlite3_column_int64(st, 8));
        e.last = static_cast<std::time_t>(sqlite3_column_int64(st, 9));
        e.last_peer = text_col(st, 10);
        e.package = text_col(st, 11);
        e.store = sqlite3_column_int(st, 12) != 0;
        const auto peers = text_col(st, 13);
        size_t start = 0;
        while (start < peers.size() && e.peers.size() < TrafficLog::kMaxPeers) {
            const auto comma = peers.find(',', start);
            const auto p = peers.substr(start, comma == std::string::npos ? std::string::npos
                                                                          : comma - start);
            if (!p.empty()) e.peers.insert(p);
            if (comma == std::string::npos) break;
            start = comma + 1;
        }
        out.push_back(std::move(e));
    }
    sqlite3_finalize(st);
    return out;
}

} // namespace fw
