/*
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include "model.h"

#include <cstddef>
#include <ctime>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace fw {

// One non-listening socket from `ss -H -tunp`.
struct Connection {
    std::string proto;      // tcp / udp
    std::string local_addr; // without brackets / zone; IPv4-mapped IPv6 shown as IPv4
    int local_port = 0;
    std::string peer_addr;
    int peer_port = 0;
    std::string process;    // may be empty (e.g. TIME-WAIT, or not run as root)
    int pid = 0;            // first process, 0 when unknown
    std::string id() const;
};

// One "[UFW BLOCK]" (or ALLOW / AUDIT / LIMIT BLOCK) kernel log line.
struct UfwEvent {
    std::string time;   // as logged: ISO 8601 (journalctl -o short-iso) or "Nov 27 10:00:01"
    std::string action; // "BLOCK", "ALLOW", "AUDIT", "LIMIT BLOCK", ...
    bool in = true;     // OUT= empty -> incoming
    std::string iface;
    std::string proto;  // tcp / udp / icmp / ... (lower case)
    std::string src, dst;
    int sport = 0, dport = 0;
};

// The program behind a pid, from the helper's "@procs" lines.
struct ProcInfo {
    std::string exe;     // executable, or the script an interpreter runs
    std::string package; // dpkg package that owns it, empty when none
    bool store = false;  // a CardputerZero store app (ships files under /usr/share/APPLaunch)
};
using ProcMap = std::map<int, ProcInfo>;

// "<pid>\t<exe>\t<package or ->\t<0|1>" lines
ProcMap parse_procs(const std::string& text);

// `ss -H -tunp` (non-listening). Skips TIME-WAIT, unconnected UDP and loopback-only pairs.
std::vector<Connection> parse_connections(const std::string& text);
// Kernel log text; lines without "[UFW " are ignored.
std::vector<UfwEvent> parse_ufw_log(const std::string& text);

// One thing seen, as stored in the history database.
struct TrafficRow {
    std::time_t ts = 0;
    bool in = false;
    bool ufw = false;
    std::string action;  // ufw only
    std::string proto;
    int port = 0;
    std::string program; // process name ("?" unknown); empty for ufw
    std::string exe, package;
    bool store = false;
    std::string peer;
    std::string iface;   // ufw only
};

// One line of the traffic log: a program using a port in one direction, or ufw log events
// for a port in one direction.
struct TrafficEntry {
    bool in = false;          // incoming (to a listening port) or outgoing
    bool ufw = false;         // from the ufw log rather than from ss
    std::string action;       // ufw entries: BLOCK / ALLOW / ...
    std::string proto;
    int port = 0;             // in: local port; out: remote port
    std::string process;      // ss entries; "?" when unknown
    std::string exe;          // ss entries, when the helper could resolve it
    std::string package;      // dpkg package owning exe, empty when none / unknown
    bool store = false;       // package is a CardputerZero store app
    std::string last_peer;    // remote address of the latest connection / event
    std::set<std::string> peers; // distinct remote addresses (capped)
    int count = 0;            // connections (or events) seen
    int active = 0;           // connections open in the latest snapshot
    std::time_t first = 0, last = 0;
};

// Accumulates traffic seen while Ipdoit runs. Not thread-safe; guard it from outside.
class TrafficLog {
public:
    // A new ss snapshot. Connections not seen in the previous snapshot are counted as new;
    // for each, a log line is appended to `new_lines` if given.
    void add_snapshot(const std::vector<Socket>& listening,
                      const std::vector<Connection>& conns, const ProcMap& procs,
                      std::time_t now, std::vector<TrafficRow>* rows = nullptr);
    void add_ufw(const std::vector<UfwEvent>& events, std::time_t now,
                 std::vector<TrafficRow>* rows = nullptr);
    // Entries summarised from earlier sessions (count/first/last/peers); merged, inactive.
    void add_history(const std::vector<TrafficEntry>& history);
    void clear();

    // Most recently seen first.
    std::vector<TrafficEntry> entries() const;
    std::size_t size() const { return entries_.size(); }

    static constexpr std::size_t kMaxEntries = 400;
    static constexpr std::size_t kMaxPeers = 32;

private:
    TrafficEntry& entry(bool in, bool ufw, const std::string& action, const std::string& proto,
                        int port, const std::string& process, const std::string& exe,
                        std::time_t now);
    void trim();

    std::map<std::string, TrafficEntry> entries_;
    std::set<std::string> open_; // connection ids in the previous snapshot
};

// True when a connection's local end is a port something listens on (same protocol).
bool is_incoming(const Connection& c, const std::vector<Socket>& listening);

// Name for a list line: the process, plus the script / binary name when it differs
// ("python3:monitor.py").
std::string display_name(const TrafficEntry& e);

} // namespace fw
