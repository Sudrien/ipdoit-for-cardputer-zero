/*
 * SPDX-License-Identifier: MIT
 */

#include "traffic_watch.h"

#include "parse.h"
#include "process.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
namespace fw {
namespace {

void wipe(std::string& s) {
    volatile char* p = s.empty() ? nullptr : &s[0];
    for (size_t i = 0; i < s.size(); ++i) p[i] = 0;
    s.clear();
}

} // namespace

TrafficWatcher::TrafficWatcher(Privilege& privilege, std::string helper_path)
    : privilege_(privilege), helper_path_(std::move(helper_path)) {}

TrafficWatcher::~TrafficWatcher() {
    stop();
}

std::string TrafficWatcher::db_path() {
    std::string base;
    if (const char* x = std::getenv("XDG_STATE_HOME"); x && x[0] == '/') {
        base = x;
    }
    else if (const char* h = std::getenv("HOME"); h && h[0] == '/') {
        base = std::string(h) + "/.local/state";
    }
    else {
        base = "/tmp";
    }
    return base + "/ipdoit-for-cardputer-zero/traffic.db";
}

void TrafficWatcher::start() {
    if (thread_.joinable()) return;
    stop_ = false;
    thread_ = std::thread([this]() { loop(); });
}

void TrafficWatcher::stop() {
    stop_ = true;
    if (thread_.joinable()) thread_.join();
}

void TrafficWatcher::clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    log_.clear();
    ++revision_;
}

TrafficWatcher::Snapshot TrafficWatcher::snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    Snapshot s;
    s.revision = revision_.load();
    s.running = running_;
    s.error = error_;
    s.db_error = db_error_;
    s.unsaved = unsaved_;
    s.entries = log_.entries();
    return s;
}

void TrafficWatcher::open_history() {
    std::string err;
    const bool ok = db_.open(db_path(), kKeepDays, err);
    std::vector<TrafficEntry> history;
    if (ok) history = db_.load_summary(std::time(nullptr) - kHistoryDays * 86400LL);
    std::lock_guard<std::mutex> lock(mutex_);
    db_error_ = ok ? "" : err;
    log_.add_history(history);
    ++revision_;
}

void TrafficWatcher::handle_frame(std::map<std::string, std::string>& sections) {
    const std::time_t now = std::time(nullptr);
    const auto listening = parse_ss(sections["listen"]);
    const auto conns = parse_connections(sections["conns"]);
    const auto procs = parse_procs(sections["procs"]);
    const auto events = parse_ufw_log(sections["ufw"]);
    // ufw lines from before this session: shown only when nothing was saved yet, since the
    // history already has the ones seen in earlier sessions
    const auto before = db_.is_open() ? std::vector<UfwEvent>{} : parse_ufw_log(sections["ufwold"]);
    std::vector<TrafficRow> rows;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        running_ = true;
        error_.clear();
        log_.add_ufw(before, now, nullptr);
        log_.add_ufw(events, now, &rows);
        log_.add_snapshot(listening, conns, procs, now, &rows);
    }
    std::string err;
    bool flushed_ok = true;
    if (db_.is_open()) {
        db_.queue(std::move(rows));
        if (db_.due(now, kFlushSeconds, kFlushRows)) flushed_ok = db_.flush(now, &err);
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        unsaved_ = db_.pending();
        if (!flushed_ok) db_error_ = err;
        else if (db_.is_open()) db_error_.clear();
    }
    ++revision_;
}

void TrafficWatcher::loop() {
    open_history();
    while (!stop_) {
        std::map<std::string, std::string> sections;
        std::string current;
        std::string stray; // output that is not part of a frame (errors)
        RunOptions run;
        run.argv = privilege_.wrap({helper_path_, "watch"}, run.stdin_data);
        run.cancel = &stop_;
        run.on_line = [&](const std::string& line) {
            if (!line.empty() && line[0] == '@') {
                current = line.substr(1);
                if (current == "end") {
                    handle_frame(sections);
                    sections.clear();
                    current.clear();
                }
                else {
                    sections[current];
                }
                return;
            }
            if (current.empty()) {
                if (stray.size() < 1000) stray += line + "\n";
            }
            else {
                sections[current] += line + "\n";
            }
        };
        const int code = run_process(run);
        wipe(run.stdin_data);
        {
            std::lock_guard<std::mutex> lock(mutex_);
            running_ = false;
            if (code != kCancelled) {
                error_ = stray.empty() ? "traffic watch stopped (exit " + std::to_string(code) + ")"
                                       : stray;
            }
        }
        ++revision_;
        // retry after a pause, unless asked to stop
        for (int i = 0; i < 50 && !stop_; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
    db_.close(); // writes what is still queued
}

} // namespace fw
