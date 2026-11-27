/*
 * SPDX-License-Identifier: MIT
 */

#include "traffic.h"

#include "net.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <sstream>

namespace fw {
namespace {

std::vector<std::string> split_ws(const std::string& s) {
    std::istringstream in(s);
    std::vector<std::string> out;
    std::string w;
    while (in >> w) out.push_back(w);
    return out;
}

bool all_digits(const std::string& s) {
    return !s.empty() && std::all_of(s.begin(), s.end(),
                                     [](unsigned char c) { return std::isdigit(c) != 0; });
}

// "1.2.3.4:22", "[::1]:22", "[fe80::1%wlan0]:5353", "*:*" -> address, port
bool split_endpoint(const std::string& text, std::string& addr, int& port) {
    const auto colon = text.rfind(':');
    if (colon == std::string::npos) return false;
    const auto p = text.substr(colon + 1);
    port = all_digits(p) ? std::atoi(p.c_str()) : 0;
    addr = text.substr(0, colon);
    if (addr.size() >= 2 && addr.front() == '[' && addr.back() == ']') {
        addr = addr.substr(1, addr.size() - 2);
    }
    const auto pct = addr.find('%');
    if (pct != std::string::npos) addr = addr.substr(0, pct);
    if (addr.rfind("::ffff:", 0) == 0 && addr.find('.') != std::string::npos) {
        addr = addr.substr(7);
    }
    return all_digits(p);
}

std::string field(const std::string& line, const std::string& key) {
    // " KEY=value" (KEY at line start is not possible in kernel log lines)
    const auto pos = line.find(" " + key + "=");
    if (pos == std::string::npos) return {};
    const auto start = pos + key.size() + 2;
    const auto end = line.find(' ', start);
    return line.substr(start, end == std::string::npos ? std::string::npos : end - start);
}

std::string lower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string iso_time(std::time_t t) {
    char buf[32];
    std::tm tm{};
    localtime_r(&t, &tm);
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &tm);
    return buf;
}

} // namespace

std::string Connection::id() const {
    return proto + " " + local_addr + " " + std::to_string(local_port) + " " + peer_addr + " " +
           std::to_string(peer_port);
}

std::vector<Connection> parse_connections(const std::string& text) {
    std::vector<Connection> out;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        const auto f = split_ws(line);
        // Netid State Recv-Q Send-Q Local:Port Peer:Port [Process]
        if (f.size() < 6 || (f[0] != "tcp" && f[0] != "udp")) continue;
        const std::string& state = f[1];
        if (state == "LISTEN" || state == "UNCONN" || state == "TIME-WAIT" || state == "CLOSE") {
            continue;
        }
        Connection c;
        c.proto = f[0];
        if (!split_endpoint(f[4], c.local_addr, c.local_port)) continue;
        if (!split_endpoint(f[5], c.peer_addr, c.peer_port)) continue; // "*:*"
        const auto local = Cidr::parse(c.local_addr);
        const auto peer = Cidr::parse(c.peer_addr);
        if (local.valid && peer.valid && local.is_loopback() && peer.is_loopback()) continue;
        const auto users = line.find("users:((\"");
        if (users != std::string::npos) {
            const auto start = users + 9;
            const auto end = line.find('"', start);
            if (end != std::string::npos) c.process = line.substr(start, end - start);
        }
        out.push_back(std::move(c));
    }
    return out;
}

std::vector<UfwEvent> parse_ufw_log(const std::string& text) {
    std::vector<UfwEvent> out;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        const auto tag = line.find("[UFW ");
        if (tag == std::string::npos) continue;
        const auto close = line.find(']', tag);
        if (close == std::string::npos) continue;
        UfwEvent e;
        e.action = line.substr(tag + 5, close - tag - 5);
        const auto words = split_ws(line.substr(0, tag));
        if (!words.empty()) {
            // ISO (journalctl -o short-iso): one token; syslog: "Nov 27 10:00:01"
            if (words[0].find('T') != std::string::npos || words.size() < 3) e.time = words[0];
            else e.time = words[0] + " " + words[1] + " " + words[2];
        }
        const std::string rest = " " + line.substr(close + 1);
        const auto iface_in = field(rest, "IN");
        const auto iface_out = field(rest, "OUT");
        e.in = iface_out.empty();
        e.iface = e.in ? iface_in : iface_out;
        e.proto = lower(field(rest, "PROTO"));
        e.src = field(rest, "SRC");
        e.dst = field(rest, "DST");
        const auto spt = field(rest, "SPT");
        const auto dpt = field(rest, "DPT");
        e.sport = all_digits(spt) ? std::atoi(spt.c_str()) : 0;
        e.dport = all_digits(dpt) ? std::atoi(dpt.c_str()) : 0;
        if (e.proto.empty()) continue;
        out.push_back(std::move(e));
    }
    return out;
}

bool is_incoming(const Connection& c, const std::vector<Socket>& listening) {
    for (const auto& s : listening) {
        if (s.proto == c.proto && s.port == c.local_port) return true;
    }
    return false;
}

std::string format_log_line(std::time_t when, const std::string& dir, const std::string& proto,
                            int port, const std::string& who, const std::string& peer) {
    std::string w = who.empty() ? "?" : who;
    for (auto& ch : w) {
        if (std::isspace(static_cast<unsigned char>(ch))) ch = '_';
    }
    return iso_time(when) + " " + dir + " " + proto + " " + std::to_string(port) + " " + w +
           " " + (peer.empty() ? "-" : peer);
}

TrafficEntry& TrafficLog::entry(bool in, bool ufw, const std::string& action,
                                const std::string& proto, int port, const std::string& process,
                                std::time_t now) {
    const std::string key = std::string(in ? "i" : "o") + (ufw ? "u" + action : "s") + " " +
                            proto + " " + std::to_string(port) + " " + process;
    auto it = entries_.find(key);
    if (it == entries_.end()) {
        TrafficEntry e;
        e.in = in;
        e.ufw = ufw;
        e.action = action;
        e.proto = proto;
        e.port = port;
        e.process = process;
        e.first = now;
        it = entries_.emplace(key, std::move(e)).first;
    }
    it->second.last = now;
    return it->second;
}

void TrafficLog::add_snapshot(const std::vector<Socket>& listening,
                              const std::vector<Connection>& conns, std::time_t now,
                              std::vector<std::string>* new_lines) {
    for (auto& kv : entries_) kv.second.active = 0;
    std::set<std::string> open;
    for (const auto& c : conns) {
        const bool in = is_incoming(c, listening);
        const int port = in ? c.local_port : c.peer_port;
        const std::string who = c.process.empty() ? "?" : c.process;
        auto& e = entry(in, false, "", c.proto, port, who, now);
        ++e.active;
        const auto id = c.id();
        open.insert(id);
        if (open_.count(id)) continue;
        ++e.count;
        e.last_peer = c.peer_addr;
        if (e.peers.size() < kMaxPeers) e.peers.insert(c.peer_addr);
        if (new_lines) {
            new_lines->push_back(format_log_line(now, in ? "IN" : "OUT", c.proto, port, who,
                                                 c.peer_addr));
        }
    }
    open_ = std::move(open);
    trim();
}

void TrafficLog::add_ufw(const std::vector<UfwEvent>& events, std::time_t now,
                         std::vector<std::string>* new_lines) {
    for (const auto& ev : events) {
        const std::string peer = ev.in ? ev.src : ev.dst;
        auto& e = entry(ev.in, true, ev.action, ev.proto, ev.dport, "", now);
        ++e.count;
        e.last_peer = peer;
        if (e.peers.size() < kMaxPeers) e.peers.insert(peer);
        if (new_lines) {
            std::string tag = "UFW_" + ev.action;
            for (auto& ch : tag) {
                if (ch == ' ') ch = '_';
            }
            new_lines->push_back(format_log_line(now, ev.in ? "IN" : "OUT", ev.proto, ev.dport,
                                                 tag, peer));
        }
    }
    trim();
}

void TrafficLog::clear() {
    entries_.clear();
    // keep open_ so connections that are still open are not counted again
}

std::vector<TrafficEntry> TrafficLog::entries() const {
    std::vector<TrafficEntry> out;
    out.reserve(entries_.size());
    for (const auto& kv : entries_) out.push_back(kv.second);
    std::stable_sort(out.begin(), out.end(), [](const TrafficEntry& a, const TrafficEntry& b) {
        if (a.last != b.last) return a.last > b.last;
        if (a.active != b.active) return a.active > b.active;
        return a.count > b.count;
    });
    return out;
}

void TrafficLog::trim() {
    while (entries_.size() > kMaxEntries) {
        auto oldest = entries_.begin();
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if (it->second.active == 0 && it->second.last < oldest->second.last) oldest = it;
        }
        entries_.erase(oldest);
    }
}

} // namespace fw
