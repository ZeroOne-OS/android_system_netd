/*
 * SPDX-FileCopyrightText: 2026 Fakhri Adi Saputra
 * SPDX-License-Identifier: Apache-2.0
 */

#define LOG_TAG "NetdDnsFilter"

#include "DnsFilter.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <log/log.h>

#ifndef DNS_FILTER_DIR
#define DNS_FILTER_DIR "/data/misc/zeroone_dnsfilter"
#endif

namespace android::net::dnsfilter {
namespace {

constexpr char kDir[] = DNS_FILTER_DIR;
constexpr char kConfig[] = "config";   // written by the Hub: the settings, as text
constexpr char kList[] = "list.bin";   // written by the Hub: hashes of the blocked names
constexpr char kAsk[] = "ask";         // written by the Hub: it wants fresh numbers now
constexpr char kStats[] = "stats";     // written here: today's numbers and the record

constexpr char kListMagic[8] = {'Z', 'O', 'D', 'N', 'S', '0', '0', '1'};
constexpr uint64_t kMaxNames = 3'000'000;
constexpr off_t kMaxConfig = 512 * 1024;
constexpr size_t kMaxRecords = 400;
constexpr int kFlushMs = 10 * 60 * 1000;
constexpr int kRetryMs = 60 * 1000;
constexpr time_t kDay = 24 * 60 * 60;

constexpr uint64_t kFnvStart = 0xcbf29ce484222325ULL;
constexpr uint64_t kFnvPrime = 0x100000001b3ULL;

using Hashes = std::vector<uint64_t>;

struct Settings {
    bool on = false;
    bool vpn = true;
    bool record = false;
    int64_t pausedUntil = 0;
    std::vector<uint32_t> apps;  // app ids that are left alone
    Hashes allow, block, ways;   // own rules, and servers that would go around the filter
};

struct Record {
    time_t time;
    uid_t uid;
    uint32_t count;
    std::string name;
};

std::atomic<bool> gOn = false;

std::mutex gRulesLock;
std::shared_ptr<const Settings> gSettings;
std::shared_ptr<const Hashes> gList;

std::mutex gStatsLock;
int gStatsDay = 0;
uint64_t gTotal = 0, gBlocked = 0;
std::deque<Record> gRecords;  // oldest first
bool gDirty = false;

int today(time_t now) {
    struct tm t = {};
    localtime_r(&now, &t);
    return (t.tm_year + 1900) * 10000 + (t.tm_mon + 1) * 100 + t.tm_mday;
}

/** FNV-1a. The Hub computes the same for the list, see AdBlock.hash. */
uint64_t hashName(const char* s, size_t len) {
    uint64_t h = kFnvStart;
    for (size_t i = 0; i < len; i++) h = (h ^ static_cast<unsigned char>(s[i])) * kFnvPrime;
    return h;
}

bool has(const Hashes& sorted, uint64_t h) {
    return std::binary_search(sorted.begin(), sorted.end(), h);
}

/** Reads a whole file, or nothing when it is missing, too large or changes meanwhile. */
bool readFile(const char* name, off_t max, std::string* out) {
    const std::string path = std::string(kDir) + "/" + name;
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st = {};
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= max;
    if (ok) {
        out->resize(st.st_size);
        size_t done = 0;
        while (done < out->size()) {
            const ssize_t n = TEMP_FAILURE_RETRY(read(fd, out->data() + done, out->size() - done));
            if (n <= 0) break;
            done += n;
        }
        ok = done == out->size();
    }
    close(fd);
    return ok;
}

void loadSettings() {
    auto s = std::make_shared<Settings>();
    std::string text;
    if (readFile(kConfig, kMaxConfig, &text)) {
        size_t at = 0;
        while (at < text.size()) {
            size_t end = text.find('\n', at);
            if (end == std::string::npos) end = text.size();
            const std::string line = text.substr(at, end - at);
            at = end + 1;
            const size_t space = line.find(' ');
            if (space == std::string::npos) continue;
            const std::string key = line.substr(0, space), value = line.substr(space + 1);
            if (value.empty()) continue;
            if (key == "on") {
                s->on = value == "1";
            } else if (key == "vpn") {
                s->vpn = value == "1";
            } else if (key == "record") {
                s->record = value == "1";
            } else if (key == "paused") {
                s->pausedUntil = strtoll(value.c_str(), nullptr, 10);
            } else if (key == "app") {
                s->apps.push_back(strtoul(value.c_str(), nullptr, 10));
            } else if (key == "allow") {
                s->allow.push_back(hashName(value.data(), value.size()));
            } else if (key == "block") {
                s->block.push_back(hashName(value.data(), value.size()));
            } else if (key == "way") {
                s->ways.push_back(hashName(value.data(), value.size()));
            }
        }
    }
    std::sort(s->apps.begin(), s->apps.end());
    for (Hashes* h : {&s->allow, &s->block, &s->ways}) std::sort(h->begin(), h->end());
    if (!s->record) {
        std::lock_guard lock(gStatsLock);
        if (!gRecords.empty()) gDirty = true;
        gRecords.clear();
    }
    const bool on = s->on;
    {
        std::lock_guard lock(gRulesLock);
        gSettings = std::move(s);
    }
    gOn = on;
    ALOGI("filter %s", on ? "on" : "off");
}

/** The magic, the number of hashes, their checksum, then the hashes in ascending order. */
void loadList() {
    struct Header {
        char magic[8];
        uint64_t count;
        uint64_t sum;
    } head = {};
    const std::string path = std::string(kDir) + "/" + kList;
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        // Removed on purpose: nothing is blocked by a list any more
        if (errno == ENOENT) {
            std::lock_guard lock(gRulesLock);
            gList.reset();
        }
        return;
    }
    struct stat st = {};
    std::shared_ptr<Hashes> list;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        TEMP_FAILURE_RETRY(read(fd, &head, sizeof(head))) == static_cast<ssize_t>(sizeof(head)) &&
        memcmp(head.magic, kListMagic, sizeof(kListMagic)) == 0 && head.count <= kMaxNames &&
        st.st_size == static_cast<off_t>(sizeof(head) + head.count * sizeof(uint64_t))) {
        list = std::make_shared<Hashes>(head.count);
        char* to = reinterpret_cast<char*>(list->data());
        const size_t want = head.count * sizeof(uint64_t);
        size_t done = 0;
        while (done < want) {
            const ssize_t n = TEMP_FAILURE_RETRY(read(fd, to + done, want - done));
            if (n <= 0) break;
            done += n;
        }
        if (done != want || hashName(to, want) != head.sum ||
            !std::is_sorted(list->begin(), list->end())) {
            list.reset();
        }
    }
    close(fd);
    if (list == nullptr) {
        ALOGE("the list is damaged, the one before it stays");
        return;
    }
    ALOGI("list with %zu names", list->size());
    std::lock_guard lock(gRulesLock);
    gList = std::move(list);
}

void loadStats() {
    std::string text;
    if (!readFile(kStats, kMaxConfig, &text)) return;
    const time_t now = time(nullptr);
    std::lock_guard lock(gStatsLock);
    int version = 0, day = 0, used = 0;
    uint64_t total = 0, blocked = 0;
    if (sscanf(text.c_str(), "%d %d %" SCNu64 " %" SCNu64 "%n", &version, &day, &total, &blocked,
               &used) != 4 || version != 1) {
        return;
    }
    if (day == today(now)) {
        gStatsDay = day;
        gTotal = total;
        gBlocked = blocked;
    }
    size_t at = text.find('\n', used);
    while (at != std::string::npos && at + 1 < text.size() && gRecords.size() < kMaxRecords) {
        const char* line = text.c_str() + at + 1;
        int64_t when = 0;
        uint32_t uid = 0, count = 0;
        char name[256] = {};
        if (sscanf(line, "%" SCNd64 " %" SCNu32 " %" SCNu32 " %255s", &when, &uid, &count, name) == 4 &&
            when > now - kDay && when <= now) {
            gRecords.push_back({static_cast<time_t>(when), uid, count, name});
        }
        at = text.find('\n', at + 1);
    }
}

void flushStats() {
    std::string text;
    {
        std::lock_guard lock(gStatsLock);
        const time_t now = time(nullptr);
        if (gStatsDay != today(now)) {
            gStatsDay = today(now);
            gTotal = gBlocked = 0;
        }
        while (!gRecords.empty() && gRecords.front().time <= now - kDay) gRecords.pop_front();
        char line[360];
        snprintf(line, sizeof(line), "1 %d %" PRIu64 " %" PRIu64 "\n", gStatsDay, gTotal, gBlocked);
        text = line;
        for (const Record& r : gRecords) {
            snprintf(line, sizeof(line), "%" PRId64 " %u %u %s\n", static_cast<int64_t>(r.time), r.uid,
                     r.count, r.name.c_str());
            text += line;
        }
        gDirty = false;
    }
    const std::string path = std::string(kDir) + "/" + kStats, fresh = path + ".new";
    const int fd = open(fresh.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (fd < 0) return;
    size_t done = 0;
    while (done < text.size()) {
        const ssize_t n = TEMP_FAILURE_RETRY(write(fd, text.data() + done, text.size() - done));
        if (n <= 0) break;
        done += n;
    }
    // netd's umask must not hide it from the Hub
    const bool ok = done == text.size() && fchmod(fd, 0644) == 0;
    close(fd);
    if (!ok || rename(fresh.c_str(), path.c_str()) != 0) unlink(fresh.c_str());
}

void watch() {
    pthread_setname_np(pthread_self(), "DnsFilter");
    const int fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    if (fd < 0) {
        ALOGE("no inotify: %s", strerror(errno));
        return;
    }
    int dir = -1;
    loadStats();
    while (true) {
        if (dir < 0) {
            // Watch first, then read: a change in between is seen once too often, never missed
            dir = inotify_add_watch(fd, kDir, IN_MOVED_TO | IN_CLOSE_WRITE | IN_DELETE | IN_ONLYDIR);
            loadList();
            loadSettings();
        }
        pollfd p = {.fd = fd, .events = POLLIN, .revents = 0};
        const int ready = poll(&p, 1, dir < 0 ? kRetryMs : kFlushMs);
        if (ready < 0 && errno != EINTR) {
            sleep(1);
            continue;
        }
        bool settings = false, list = false, flush = false;
        if (ready > 0) {
            alignas(inotify_event) char buffer[4096];
            ssize_t n;
            while ((n = read(fd, buffer, sizeof(buffer))) > 0) {
                for (ssize_t at = 0; at + static_cast<ssize_t>(sizeof(inotify_event)) <= n;) {
                    const auto* e = reinterpret_cast<const inotify_event*>(buffer + at);
                    at += sizeof(inotify_event) + e->len;
                    if (e->mask & IN_IGNORED) dir = -1;
                    if (e->mask & IN_Q_OVERFLOW) settings = list = true;
                    if (e->len == 0) continue;
                    if (strcmp(e->name, kConfig) == 0) settings = true;
                    if (strcmp(e->name, kList) == 0) list = true;
                    if (strcmp(e->name, kAsk) == 0) flush = true;
                }
            }
        }
        if (list) loadList();
        if (settings) loadSettings();
        if (!flush) {
            std::lock_guard lock(gStatsLock);
            flush = gDirty && (ready == 0 || settings);
        }
        if (flush) flushStats();
    }
}

void count(uid_t uid, const char* name, size_t len, bool blocked, bool record) {
    const time_t now = time(nullptr);
    const int day = today(now);
    std::lock_guard lock(gStatsLock);
    if (day != gStatsDay) {
        gStatsDay = day;
        gTotal = gBlocked = 0;
    }
    gTotal++;
    gDirty = true;
    if (!blocked) return;
    gBlocked++;
    if (!record) return;
    for (auto r = gRecords.rbegin(); r != gRecords.rend(); ++r) {
        if (r->uid == uid && r->name.size() == len && memcmp(r->name.data(), name, len) == 0) {
            Record again = std::move(*r);
            gRecords.erase(std::next(r).base());
            again.time = now;
            again.count++;
            gRecords.push_back(std::move(again));
            return;
        }
    }
    if (gRecords.size() >= kMaxRecords) gRecords.pop_front();
    gRecords.push_back({now, uid, 1, std::string(name, len)});
}

/** Whether [name] is let through by the rules, the ways around and the list, in that order. */
bool passes(const Settings& s, const Hashes* list, const char* name, size_t len) {
    // From the full name to its parents: the closest rule counts
    bool way = false, listed = false;
    for (size_t at = 0; at < len;) {
        const uint64_t h = hashName(name + at, len - at);
        if (has(s.allow, h)) return true;
        if (has(s.block, h)) return false;
        const char* dot = static_cast<const char*>(memchr(name + at, '.', len - at));
        // A bare ending such as "com" is only for the user's own rules
        if (dot != nullptr) {
            way = way || has(s.ways, h);
            listed = listed || (list != nullptr && has(*list, h));
        }
        if (dot == nullptr) break;
        at = dot - name + 1;
    }
    return !way && !listed;
}

}  // namespace

bool active() {
    return gOn.load(std::memory_order_relaxed);
}

bool allows(uid_t uid, const char* raw, bool vpn) {
    if (raw == nullptr || !active()) return true;
    // Only apps. The system itself has to reach its servers whatever is on the list.
    uint32_t app = uid % 100000;
    if (app < 10000) return true;
    // An SDK's sandbox belongs to the app that uses it
    if (app >= 20000 && app < 30000) app -= 10000;

    std::shared_ptr<const Settings> s;
    std::shared_ptr<const Hashes> list;
    {
        std::lock_guard lock(gRulesLock);
        s = gSettings;
        list = gList;
    }
    if (s == nullptr || !s->on || (vpn && !s->vpn)) return true;
    if (s->pausedUntil > 0 && time(nullptr) < s->pausedUntil) return true;
    if (std::binary_search(s->apps.begin(), s->apps.end(), app)) return true;

    // Lower case, without the dot at the end
    char name[256];
    size_t len = strnlen(raw, sizeof(name));
    if (len > 0 && raw[len - 1] == '.') len--;
    if (len == 0 || len >= sizeof(name) || memchr(raw, '.', len) == nullptr) return true;
    for (size_t i = 0; i < len; i++) {
        const char c = raw[i];
        // Nothing with spaces or control characters: it would break the record's lines
        if (c <= ' ' || c == 0x7f) return true;
        name[i] = c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
    }
    const bool ok = passes(*s, list.get(), name, len);
    count(uid, name, len, !ok, s->record);
    return ok;
}

void start() {
    std::thread(watch).detach();
}

}  // namespace android::net::dnsfilter
