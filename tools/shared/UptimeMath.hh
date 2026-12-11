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
 * Tick-count arithmetic for ivuptime (pure logic, covered by
 * tests/unit_tests.cc).
 *
 * Windows keeps the tick count in KUSER_SHARED_DATA.TickCount (a KSYSTEM_TIME,
 * read as the 64-bit TickCountQuad) and the scale in TickCountMultiplier
 * (ms per tick as a 8.24 fixed-point number; 0x0FA00000 = 15.625 ms).
 * GetTickCount64() returns (TickCountQuad * TickCountMultiplier) >> 24 and
 * GetTickCount() the low 32 bits of that.
 */

#include <cstdint>
#include <string>

namespace sectepe {

/// GetTickCount64() for a tick count and multiplier.
inline uint64_t ticks_to_ms(uint64_t ticks, uint32_t multiplier) {
    return static_cast<uint64_t>((static_cast<unsigned __int128>(ticks) * multiplier) >> 24);
}

/// Smallest tick count for which GetTickCount64() >= ms (multiplier != 0).
inline uint64_t ms_to_ticks_ceil(uint64_t ms, uint32_t multiplier) {
    const unsigned __int128 num = static_cast<unsigned __int128>(ms) << 24;
    return static_cast<uint64_t>((num + multiplier - 1) / multiplier);
}

/**
 * What became of a written tick count after the guest ran for a while.
 *
 *  - "snapped_back": the value is now below what we wrote -- the kernel
 *    overwrote it from a private counter, the write does not stick.
 *  - "advanced": the value kept counting from ours (the kernel increments the
 *    shared copy in place, or its source was rewritten as well).
 *  - "inconclusive": the bump was not larger than the wait (+1 s margin), so
 *    a value above ours could also come from the kernel's own counter.
 */
inline std::string uptime_verdict(uint64_t before_ticks, uint64_t written_ticks,
                                  uint64_t after_ticks, uint32_t multiplier,
                                  uint64_t host_elapsed_ms) {
    if (after_ticks < written_ticks)
        return "snapped_back";
    const uint64_t bump_ms =
        ticks_to_ms(written_ticks, multiplier) - ticks_to_ms(before_ticks, multiplier);
    if (bump_ms <= host_elapsed_ms + 1000)
        return "inconclusive";
    return "advanced";
}

} // namespace sectepe
