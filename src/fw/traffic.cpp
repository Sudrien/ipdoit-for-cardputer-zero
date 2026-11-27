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

std::string entry_key(bool in, bool ufw, const std::string& action, const std::string& proto,
                      int port, const std::string& process, const std::string& exe) {
    return std::string(in ? "i" : "o") + (ufw ? "u" + action : "s") + " " + proto + " " +
           std::to_string(port) + " " + process + "|" + exe;
}

} // namespace

std::string Connection::id() const {
    return proto + " " + local_addr + " " + std::to_string(local_port) + " " + peer_addr + " " +
           std::to_string(peer_port);
}

ProcMap parse_procs(const std::string& text) {
    ProcMap out;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        std::vector<std::string> f;
        size_t start = 0;
        while (true) {
            const auto tab = line.find('\t', start);
            f.push_back(line.substr(start, tab == std::string::npos ? std::string::npos
                                                                    : tab - start));
            if (tab == std::string::npos) break;
            start = tab + 1;
        }
        if (f.size() < 4 || !all_digits(f[0])) continue;
        ProcInfo p;
        p.exe = f[1];
        p.package = f[2] == "-" ? "" : f[2];
        p.store = f[3] == "1";
        out[std::atoi(f[0].c_str())] = std::move(p);
    }
    return out;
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
            const auto pid = line.find("pid=", start);
            if (pid != std::string::npos) c.pid = std::atoi(line.c_str() + pid + 4);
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

std::string display_name(const TrafficEntry& e) {
    if (e.ufw) return "[" + e.action + "]";
    if (e.exe.empty()) return e.process;
    const auto slash = e.exe.rfind('/');
    const std::string base = slash == std::string::npos ? e.exe : e.exe.substr(slash + 1);
    // comm is cut to 15 characters, so a prefix match counts as the same name
    if (base == e.process || (e.process.size() >= 15 && base.rfind(e.process, 0) == 0)) {
        return e.process;
    }
    return e.process + ":" + base;
}

TrafficEntry& TrafficLog::entry(bool in, bool ufw, const std::string& action,
                                const std::string& proto, int port, const std::string& process,
                                const std::string& exe, std::time_t now) {
    const std::string key = entry_key(in, ufw, action, proto, port, process, exe);
    auto it = entries_.find(key);
    if (it == entries_.end()) {
        TrafficEntry e;
        e.in = in;
        e.ufw = ufw;
        e.action = action;
        e.proto = proto;
        e.port = port;
        e.process = process;
        e.exe = exe;
        e.first = now;
        it = entries_.emplace(key, std::move(e)).first;
    }
    it->second.last = now;
    return it->second;
}

void TrafficLog::add_snapshot(const std::vector<Socket>& listening,
                              const std::vector<Connection>& conns, const ProcMap& procs,
                              std::time_t now, std::vector<TrafficRow>* rows) {
    for (auto& kv : entries_) kv.second.active = 0;
    std::set<std::string> open;
    for (const auto& c : conns) {
        const bool in = is_incoming(c, listening);
        const int port = in ? c.local_port : c.peer_port;
        const std::string who = c.process.empty() ? "?" : c.process;
        const auto proc = procs.find(c.pid);
        const ProcInfo info = proc == procs.end() ? ProcInfo{} : proc->second;
        auto& e = entry(in, false, "", c.proto, port, who, info.exe, now);
        if (!info.exe.empty()) {
            e.package = info.package;
            e.store = info.store;
        }
        ++e.active;
        const auto id = c.id();
        open.insert(id);
        if (open_.count(id)) continue;
        ++e.count;
        e.last_peer = c.peer_addr;
        if (e.peers.size() < kMaxPeers) e.peers.insert(c.peer_addr);
        if (rows) {
            TrafficRow r;
            r.ts = now;
            r.in = in;
            r.proto = c.proto;
            r.port = port;
            r.program = who;
            r.exe = info.exe;
            r.package = info.package;
            r.store = info.store;
            r.peer = c.peer_addr;
            rows->push_back(std::move(r));
        }
    }
    open_ = std::move(open);
    trim();
}

void TrafficLog::add_ufw(const std::vector<UfwEvent>& events, std::time_t now,
                         std::vector<TrafficRow>* rows) {
    for (const auto& ev : events) {
        const std::string peer = ev.in ? ev.src : ev.dst;
        auto& e = entry(ev.in, true, ev.action, ev.proto, ev.dport, "", "", now);
        ++e.count;
        e.last_peer = peer;
        if (e.peers.size() < kMaxPeers) e.peers.insert(peer);
        if (rows) {
            TrafficRow r;
            r.ts = now;
            r.in = ev.in;
            r.ufw = true;
            r.action = ev.action;
            r.proto = ev.proto;
            r.port = ev.dport;
            r.peer = peer;
            r.iface = ev.iface;
            rows->push_back(std::move(r));
        }
    }
    trim();
}

void TrafficLog::add_history(const std::vector<TrafficEntry>& history) {
    for (const auto& h : history) {
        const auto key = entry_key(h.in, h.ufw, h.action, h.proto, h.port, h.process, h.exe);
        auto it = entries_.find(key);
        if (it == entries_.end()) {
            TrafficEntry e = h;
            e.active = 0;
            entries_.emplace(key, std::move(e));
            continue;
        }
        auto& e = it->second;
        e.count += h.count;
        e.first = std::min(e.first, h.first);
        if (h.last > e.last) {
            e.last = h.last;
            e.last_peer = h.last_peer;
        }
        for (const auto& p : h.peers) {
            if (e.peers.size() < kMaxPeers) e.peers.insert(p);
        }
        if (e.package.empty()) {
            e.package = h.package;
            e.store = h.store;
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
