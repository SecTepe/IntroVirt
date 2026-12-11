/*
 * Copyright 2026 SecTepe.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *         http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#pragma once

/*
 * Plausible guest uptime for Windows x64 guests (ivuptime, ivsyscallmon
 * --min-uptime-ms).
 *
 * Analysis guests are cold-booted per run, so a sample sees ~1-2 minutes of
 * uptime; anti-sandbox checks (e.g. Pafish gensandbox_uptime:
 * GetTickCount() < 720500 ms) use exactly that. The user-mode tick count is
 * computed from KUSER_SHARED_DATA (kernel VA 0xFFFFF78000000000, mapped
 * read-only into every process at 0x7FFE0000):
 *
 *   0x000 ULONG        TickCountLowDeprecated
 *   0x004 ULONG        TickCountMultiplier
 *   0x008 KSYSTEM_TIME InterruptTime   (100 ns units)
 *   0x320 KSYSTEM_TIME TickCount       (union with ULONG64 TickCountQuad)
 *
 *   KSYSTEM_TIME = { ULONG LowPart @0; LONG High1Time @4; LONG High2Time @8; }
 *   GetTickCount64() = (TickCountQuad * TickCountMultiplier) >> 24
 *
 * The offsets are checked against the kernel's own PDB type information
 * (_KUSER_SHARED_DATA / _KSYSTEM_TIME) when the PDB carries the types; a
 * mismatch throws before anything is mapped or written.
 *
 * Threading: the constructor and raise() use the IntroVirt API and belong on
 * the thread that attached (raise() with the guest paused). read_shared(),
 * read_kernel() and verify() only read through the guest pages mapped in the
 * constructor (live MAP_SHARED mappings of guest RAM) with the KSYSTEM_TIME
 * reader protocol, so they need no pause and may run on another thread while
 * the domain's event loop is polling.
 *
 * Steps are reported as (step, JSON body) through an Emit callback: ivuptime
 * prints {"step":...} lines on stdout, ivsyscallmon "SECTEPE-UPTIME {...}"
 * lines on stderr.
 */

#include "UptimeMath.hh"

#include <introvirt/introvirt.hh>

#include <cstdint>
#include <functional>
#include <optional>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>

namespace sectepe {
namespace uptime {

constexpr uint64_t KUSER_SHARED_DATA_VA = 0xFFFFF78000000000ull;
constexpr uint64_t OFF_TICK_COUNT_LOW_DEPRECATED = 0x000;
constexpr uint64_t OFF_TICK_COUNT_MULTIPLIER = 0x004;
constexpr uint64_t OFF_INTERRUPT_TIME = 0x008;
constexpr uint64_t OFF_TICK_COUNT = 0x320;
constexpr uint64_t KUSER_MAPPED_BYTES = OFF_TICK_COUNT + 0xC;

// KSYSTEM_TIME member offsets
constexpr uint64_t KST_LOW = 0x0;
constexpr uint64_t KST_HIGH1 = 0x4;
constexpr uint64_t KST_HIGH2 = 0x8;
constexpr uint64_t KST_SIZE = 0xC;

struct KSystemTime {
    uint32_t low = 0;
    int32_t high1 = 0;
    int32_t high2 = 0;
    uint64_t quad() const { return (uint64_t(uint32_t(high1)) << 32) | low; }
    bool consistent() const { return high1 == high2; }
};

struct SharedTime {
    uint32_t low_deprecated = 0;
    uint32_t multiplier = 0;
    KSystemTime interrupt_time;
    KSystemTime tick_count;
};

struct KernelCounters {
    bool ke_tick_count_found = false;
    KSystemTime ke_tick_count;
    bool ke_boot_time_found = false;
    uint64_t ke_boot_time = 0;
};

struct RaiseResult {
    bool wrote = false;
    bool wrote_kernel = false;
    uint64_t before_quad = 0;
    uint64_t written_quad = 0;
};

using Emit = std::function<void(const std::string& step, const std::string& body)>;

inline std::string hex(uint64_t v) {
    std::ostringstream os;
    os << "\"0x" << std::hex << v << '"';
    return os.str();
}

inline std::string json_escape(const std::string& in) {
    std::string out;
    for (char c : in) {
        switch (c) {
        case '"':
            out += "\\\"";
            break;
        case '\\':
            out += "\\\\";
            break;
        case '\n':
            out += "\\n";
            break;
        default:
            out += (static_cast<unsigned char>(c) < 0x20) ? ' ' : c;
        }
    }
    return out;
}

// Raw access to host-mapped guest memory. 32-bit aligned atomics: the guest
// reads these fields concurrently, so no torn or reordered accesses.
inline uint32_t load32(const uint8_t* p) {
    return __atomic_load_n(reinterpret_cast<const uint32_t*>(p), __ATOMIC_SEQ_CST);
}
inline void store32(uint8_t* p, uint32_t v) {
    __atomic_store_n(reinterpret_cast<uint32_t*>(p), v, __ATOMIC_SEQ_CST);
}

/// Reader protocol: High1Time, LowPart, High2Time; retry until High1 == High2.
inline KSystemTime read_ksystem_time(const uint8_t* p) {
    KSystemTime t;
    for (int i = 0; i < 100000; ++i) {
        t.high1 = static_cast<int32_t>(load32(p + KST_HIGH1));
        t.low = load32(p + KST_LOW);
        t.high2 = static_cast<int32_t>(load32(p + KST_HIGH2));
        if (t.consistent())
            break;
    }
    return t;
}

/// Writer protocol: High2Time, LowPart, High1Time (sequentially consistent).
inline void write_ksystem_time(uint8_t* p, uint64_t quad) {
    const uint32_t high = static_cast<uint32_t>(quad >> 32);
    store32(p + KST_HIGH2, high);
    store32(p + KST_LOW, static_cast<uint32_t>(quad));
    store32(p + KST_HIGH1, high);
}

/// Offset check against the kernel PDB. Returns "verified", "unavailable"
/// (types not in the PDB -> the documented constants are used) or throws on
/// a mismatch.
inline std::string verify_offsets_with_pdb(const introvirt::windows::nt::NtKernel& kernel) {
    const auto& pdb = kernel.pdb();
    const auto* kusd = pdb.find_struct("_KUSER_SHARED_DATA");
    const auto* kst = pdb.find_struct("_KSYSTEM_TIME");
    if (kusd == nullptr || kst == nullptr)
        return "unavailable";

    auto check = [](const mspdb::LF_FIELDLIST_CONTAINER* lf, const std::string& name,
                    uint64_t expected, const std::string& type_name) {
        size_t offset = 0;
        if (lf->find_member_recursive(name, offset) == nullptr)
            throw std::runtime_error("PDB: " + type_name + "." + name + " not found");
        if (offset != expected) {
            std::ostringstream os;
            os << "PDB: " << type_name << "." << name << " at 0x" << std::hex << offset
               << ", expected 0x" << expected;
            throw std::runtime_error(os.str());
        }
    };
    check(kusd, "TickCountLowDeprecated", OFF_TICK_COUNT_LOW_DEPRECATED, "_KUSER_SHARED_DATA");
    check(kusd, "TickCountMultiplier", OFF_TICK_COUNT_MULTIPLIER, "_KUSER_SHARED_DATA");
    check(kusd, "InterruptTime", OFF_INTERRUPT_TIME, "_KUSER_SHARED_DATA");
    check(kusd, "TickCount", OFF_TICK_COUNT, "_KUSER_SHARED_DATA");
    check(kst, "LowPart", KST_LOW, "_KSYSTEM_TIME");
    check(kst, "High1Time", KST_HIGH1, "_KSYSTEM_TIME");
    check(kst, "High2Time", KST_HIGH2, "_KSYSTEM_TIME");
    return "verified";
}

/// KeTickCount is only written when it holds the same count as the shared
/// copy (within a few ticks); anything else means we do not understand the
/// variable on this build, so it is left alone.
inline bool ke_tick_count_matches(const KernelCounters& k, uint64_t shared_quad) {
    if (!k.ke_tick_count_found || !k.ke_tick_count.consistent())
        return false;
    const uint64_t q = k.ke_tick_count.quad();
    const uint64_t diff = q > shared_quad ? q - shared_quad : shared_quad - q;
    return diff <= 4;
}

class GuestUptime {
  public:
    /**
     * Checks the guest (Windows, x64), the PDB offsets, and maps the guest
     * pages. With @p with_kernel also resolves KeTickCount, KeBootTime and
     * MmWriteableUserSharedData via the kernel PDB (each optional).
     * Throws std::exception on any failure; nothing has been written then.
     */
    GuestUptime(const introvirt::Domain& domain, bool with_kernel) : with_kernel_(with_kernel) {
        using namespace introvirt;
        using namespace introvirt::windows;

        const Guest* guest = domain.guest();
        if (guest == nullptr || guest->os() != OS::Windows)
            throw std::runtime_error("guest is not Windows");
        const auto& kernel = static_cast<const WindowsGuest*>(guest)->kernel();
        if (!kernel.x64())
            throw std::runtime_error("only x64 Windows guests are supported");

        pdb_offsets_ = verify_offsets_with_pdb(kernel);
        domain_name_ = domain.name();
        build_ = kernel.NtBuildNumber();

        const auto& base = kernel.ptr();
        kusd_.reset(base.clone(KUSER_SHARED_DATA_VA), KUSER_MAPPED_BYTES);
        try {
            kusd_pa_ =
                domain.page_directory().translate(KUSER_SHARED_DATA_VA, base.page_directory());
        } catch (...) {
        }

        if (with_kernel_) {
            if (auto va = try_symbol(kernel, "KeTickCount")) {
                ke_tick_count_va_ = *va;
                ke_tick_count_.reset(base.clone(*va), KST_SIZE);
            }
            if (auto va = try_symbol(kernel, "KeBootTime")) {
                ke_boot_time_va_ = *va;
                ke_boot_time_.reset(base.clone(*va), 8);
            }
            if (auto va = try_symbol(kernel, "MmWriteableUserSharedData")) {
                guest_ptr<uint64_t> p(base.clone(*va));
                alias_ = *p;
                try {
                    alias_pa_ = domain.page_directory().translate(*alias_, base.page_directory());
                } catch (...) {
                }
            }
        }
    }

    const std::string& pdb_offsets() const { return pdb_offsets_; }

    SharedTime read_shared() const {
        const uint8_t* p = kusd_.get();
        SharedTime s;
        s.low_deprecated = load32(p + OFF_TICK_COUNT_LOW_DEPRECATED);
        s.multiplier = load32(p + OFF_TICK_COUNT_MULTIPLIER);
        s.interrupt_time = read_ksystem_time(p + OFF_INTERRUPT_TIME);
        s.tick_count = read_ksystem_time(p + OFF_TICK_COUNT);
        return s;
    }

    KernelCounters read_kernel() const {
        KernelCounters k;
        if (ke_tick_count_va_) {
            k.ke_tick_count_found = true;
            k.ke_tick_count = read_ksystem_time(ke_tick_count_.get());
        }
        if (ke_boot_time_va_) {
            k.ke_boot_time_found = true;
            k.ke_boot_time =
                __atomic_load_n(reinterpret_cast<const uint64_t*>(ke_boot_time_.get()),
                                __ATOMIC_SEQ_CST);
        }
        return k;
    }

    static std::string shared_fields(const SharedTime& s) {
        std::ostringstream os;
        os << "\"uptime_ms\":" << ticks_to_ms(s.tick_count.quad(), s.multiplier)
           << ",\"tick_quad\":" << s.tick_count.quad() << ",\"multiplier\":" << s.multiplier
           << ",\"interrupt_time_ms\":" << (s.interrupt_time.quad() / 10000)
           << ",\"tick_low_deprecated\":" << s.low_deprecated
           << ",\"tick_count_consistent\":" << (s.tick_count.consistent() ? "true" : "false");
        return os.str();
    }

    std::string kernel_fields(const KernelCounters& k, uint64_t shared_quad,
                              uint32_t multiplier) const {
        std::ostringstream os;
        if (k.ke_tick_count_found) {
            os << "\"ke_tick_count\":{\"va\":" << hex(*ke_tick_count_va_)
               << ",\"tick_quad\":" << k.ke_tick_count.quad()
               << ",\"uptime_ms\":" << ticks_to_ms(k.ke_tick_count.quad(), multiplier)
               << ",\"high1\":" << k.ke_tick_count.high1 << ",\"high2\":" << k.ke_tick_count.high2
               << ",\"matches_shared\":"
               << (ke_tick_count_matches(k, shared_quad) ? "true" : "false") << "}";
        } else {
            os << "\"ke_tick_count\":null";
        }
        if (k.ke_boot_time_found) {
            // FILETIME (100 ns since 1601-01-01) -> Unix seconds
            const int64_t unix_s =
                static_cast<int64_t>(k.ke_boot_time / 10000000ull) - 11644473600ll;
            os << ",\"ke_boot_time\":{\"va\":" << hex(*ke_boot_time_va_)
               << ",\"filetime\":" << k.ke_boot_time << ",\"unix_s\":" << unix_s << "}";
        } else {
            os << ",\"ke_boot_time\":null";
        }
        if (alias_) {
            os << ",\"writeable_kusd_alias\":" << hex(*alias_) << ",\"writeable_kusd_alias_pa\":"
               << (alias_pa_ ? hex(*alias_pa_) : std::string("null"));
        }
        return os.str();
    }

    /**
     * Emits "before" (and "kernel" with with_kernel), then raises the uptime
     * to min_ms + random(0..jitter_ms) if it is lower ("written"), or emits
     * "skipped". Without min_ms it only reads. KeTickCount is written as
     * well when write_kernel is set and it matches the shared copy.
     *
     * The caller must hold the guest paused. Throws on an implausible
     * KUSER_SHARED_DATA (nothing written) or a failed read-back.
     */
    RaiseResult raise(std::optional<uint64_t> min_ms, uint64_t jitter_ms, bool write_kernel,
                      const Emit& emit) {
        RaiseResult r;
        const SharedTime before = read_shared();
        r.before_quad = before.tick_count.quad();
        {
            std::ostringstream os;
            os << "\"domain\":\"" << json_escape(domain_name_) << "\",\"build\":" << build_
               << ",\"pdb_offsets\":\"" << pdb_offsets_
               << "\",\"kuser_va\":" << hex(KUSER_SHARED_DATA_VA)
               << ",\"kuser_pa\":" << (kusd_pa_ ? hex(*kusd_pa_) : std::string("null")) << ","
               << shared_fields(before);
            emit("before", os.str());
        }

        if (before.multiplier == 0 || !before.tick_count.consistent()) {
            std::ostringstream os;
            os << "KUSER_SHARED_DATA looks invalid (multiplier " << before.multiplier
               << ", High1Time " << before.tick_count.high1 << ", High2Time "
               << before.tick_count.high2 << "); nothing written";
            throw std::runtime_error(os.str());
        }

        KernelCounters kc;
        if (with_kernel_) {
            kc = read_kernel();
            emit("kernel", kernel_fields(kc, r.before_quad, before.multiplier));
        }

        if (!min_ms)
            return r;

        if (ticks_to_ms(r.before_quad, before.multiplier) >= *min_ms) {
            std::ostringstream os;
            os << "\"reason\":\"uptime_already_at_least_min\",\"min_ms\":" << *min_ms << ","
               << shared_fields(before);
            emit("skipped", os.str());
            return r;
        }

        uint64_t jitter = 0;
        if (jitter_ms > 0) {
            std::random_device rd;
            std::mt19937_64 rng((uint64_t(rd()) << 32) ^ rd());
            jitter = std::uniform_int_distribution<uint64_t>(0, jitter_ms)(rng);
        }
        const uint64_t target_ms = *min_ms + jitter;
        r.written_quad = ms_to_ticks_ceil(target_ms, before.multiplier);

        uint8_t* p = kusd_.get();
        write_ksystem_time(p + OFF_TICK_COUNT, r.written_quad);

        // TickCountLowDeprecated is only kept in step if the kernel maintains
        // it (non-zero); a value in a field the kernel leaves at 0 would
        // itself be an anomaly.
        const bool low_dep = before.low_deprecated != 0;
        if (low_dep)
            store32(p + OFF_TICK_COUNT_LOW_DEPRECATED, static_cast<uint32_t>(r.written_quad));

        if (with_kernel_ && write_kernel && ke_tick_count_matches(kc, r.before_quad)) {
            write_ksystem_time(ke_tick_count_.get(), r.written_quad);
            r.wrote_kernel = true;
        }
        r.wrote = true;

        const SharedTime now = read_shared();
        std::ostringstream os;
        os << "\"min_ms\":" << *min_ms << ",\"jitter_ms\":" << jitter
           << ",\"target_ms\":" << target_ms
           << ",\"added_ticks\":" << (r.written_quad - r.before_quad)
           << ",\"low_deprecated_written\":" << (low_dep ? "true" : "false")
           << ",\"ke_tick_count_written\":" << (r.wrote_kernel ? "true" : "false") << ","
           << shared_fields(now);
        emit("written", os.str());

        if (now.tick_count.quad() != r.written_quad)
            throw std::runtime_error("read-back mismatch after write");
        return r;
    }

    /// Re-reads (no pause needed) and emits "after_verify" with the verdict.
    void verify(const RaiseResult& r, int64_t host_elapsed_ms, const Emit& emit) const {
        const SharedTime after = read_shared();
        std::ostringstream os;
        os << shared_fields(after) << ",\"host_elapsed_ms\":" << host_elapsed_ms;
        if (r.wrote) {
            const uint64_t written_ms = ticks_to_ms(r.written_quad, after.multiplier);
            const uint64_t after_quad = after.tick_count.quad();
            const int64_t delta_ms =
                static_cast<int64_t>(ticks_to_ms(after_quad, after.multiplier)) -
                static_cast<int64_t>(written_ms);
            // advanced / snapped_back / inconclusive -- see UptimeMath.hh
            const std::string verdict =
                uptime_verdict(r.before_quad, r.written_quad, after_quad, after.multiplier,
                               static_cast<uint64_t>(host_elapsed_ms < 0 ? 0 : host_elapsed_ms));
            os << ",\"written_tick_quad\":" << r.written_quad
               << ",\"written_uptime_ms\":" << written_ms
               << ",\"delta_from_written_ms\":" << delta_ms
               << ",\"ke_tick_count_written\":" << (r.wrote_kernel ? "true" : "false")
               << ",\"verdict\":\"" << verdict << "\"";
        } else {
            os << ",\"verdict\":\"no_write\"";
        }
        if (with_kernel_)
            os << "," << kernel_fields(read_kernel(), after.tick_count.quad(), after.multiplier);
        emit("after_verify", os.str());
    }

  private:
    static std::optional<uint64_t> try_symbol(const introvirt::windows::nt::NtKernel& kernel,
                                              const std::string& name) {
        try {
            return kernel.symbol(name).address();
        } catch (const introvirt::windows::SymbolNotFoundException&) {
            return std::nullopt;
        }
    }

    const bool with_kernel_;
    std::string pdb_offsets_;
    std::string domain_name_;
    unsigned build_ = 0;
    introvirt::guest_ptr<uint8_t[]> kusd_;
    std::optional<uint64_t> kusd_pa_;
    std::optional<uint64_t> ke_tick_count_va_;
    introvirt::guest_ptr<uint8_t[]> ke_tick_count_;
    std::optional<uint64_t> ke_boot_time_va_;
    introvirt::guest_ptr<uint8_t[]> ke_boot_time_;
    std::optional<uint64_t> alias_;
    std::optional<uint64_t> alias_pa_;
};

} // namespace uptime
} // namespace sectepe
