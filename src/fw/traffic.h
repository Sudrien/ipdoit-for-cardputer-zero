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

// `ss -H -tunp` (non-listening). Skips TIME-WAIT, unconnected UDP and loopback-only pairs.
std::vector<Connection> parse_connections(const std::string& text);
// Kernel log text; lines without "[UFW " are ignored.
std::vector<UfwEvent> parse_ufw_log(const std::string& text);

// One line of the traffic log: a program using a port in one direction, or ufw log events
// for a port in one direction.
struct TrafficEntry {
    bool in = false;          // incoming (to a listening port) or outgoing
    bool ufw = false;         // from the ufw log rather than from ss
    std::string action;       // ufw entries: BLOCK / ALLOW / ...
    std::string proto;
    int port = 0;             // in: local port; out: remote port
    std::string process;      // ss entries; "?" when unknown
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
                      const std::vector<Connection>& conns, std::time_t now,
                      std::vector<std::string>* new_lines = nullptr);
    void add_ufw(const std::vector<UfwEvent>& events, std::time_t now,
                 std::vector<std::string>* new_lines = nullptr);
    void clear();

    // Most recently seen first.
    std::vector<TrafficEntry> entries() const;
    std::size_t size() const { return entries_.size(); }

    static constexpr std::size_t kMaxEntries = 400;
    static constexpr std::size_t kMaxPeers = 32;

private:
    TrafficEntry& entry(bool in, bool ufw, const std::string& action, const std::string& proto,
                        int port, const std::string& process, std::time_t now);
    void trim();

    std::map<std::string, TrafficEntry> entries_;
    std::set<std::string> open_; // connection ids in the previous snapshot
};

// True when a connection's local end is a port something listens on (same protocol).
bool is_incoming(const Connection& c, const std::vector<Socket>& listening);

// "2026-11-27T10:00:01 OUT tcp 443 firefox 93.184.216.34"
std::string format_log_line(std::time_t when, const std::string& dir, const std::string& proto,
                            int port, const std::string& who, const std::string& peer);

} // namespace fw
