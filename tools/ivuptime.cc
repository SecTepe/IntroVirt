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

/**
 * @example ivuptime.cc
 *
 * SecTepe addition. Reads (and optionally raises) the OS uptime a Windows x64
 * guest reports to GetTickCount()/GetTickCount64(). The logic lives in
 * shared/GuestUptime.hh (also used by ivsyscallmon --min-uptime-ms, which
 * is the way to use it while ivsyscallmon holds the domain: a second
 * introspection session cannot attach then).
 *
 * Output: one JSON object per line on stdout (steps "before", "kernel",
 * "written" / "skipped", "after_verify"); diagnostics on stderr; exit != 0 on
 * failure. Nothing is ever written unless a Windows x64 guest was detected
 * and the KUSER_SHARED_DATA offsets passed the PDB check.
 */

#include "shared/GuestUptime.hh"

#include <introvirt/introvirt.hh>

#include <boost/program_options.hpp>

#include <chrono>
#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <thread>

using namespace introvirt;

namespace po = boost::program_options;

namespace {

/// Resumes the domain if we still hold it paused (exceptions, early returns).
class PauseGuard {
  public:
    explicit PauseGuard(Domain& domain) : domain_(domain) {
        domain_.pause();
        paused_ = true;
    }
    void resume() {
        if (paused_) {
            domain_.resume();
            paused_ = false;
        }
    }
    ~PauseGuard() {
        try {
            resume();
        } catch (...) {
        }
    }

  private:
    Domain& domain_;
    bool paused_ = false;
};

void emit(const std::string& step, const std::string& body) {
    std::cout << "{\"step\":\"" << step << "\"" << (body.empty() ? "" : ",") << body << "}\n"
              << std::flush;
}

void parse_program_options(int argc, char** argv, po::options_description& desc,
                           po::variables_map& vm) {
    try {
        po::store(po::parse_command_line(argc, argv, desc), vm);
        if (vm.count("help")) {
            std::cout << "ivuptime - Read or raise the uptime a Windows x64 guest reports" << '\n';
            std::cout << desc << '\n';
            exit(0);
        }
        po::notify(vm);
    } catch (po::error& e) {
        std::cerr << "ERROR: " << e.what() << std::endl << std::endl;
        std::cerr << desc << std::endl;
        exit(1);
    }
}

int run(const po::variables_map& vm, const std::string& domain_name) {
    std::optional<uint64_t> min_ms;
    if (vm.count("min-ms"))
        min_ms = vm["min-ms"].as<uint64_t>();
    const uint64_t jitter_ms = vm["jitter-ms"].as<uint64_t>();
    const uint32_t verify_s = vm.count("verify-s") ? vm["verify-s"].as<uint32_t>() : 0;
    const bool also_kernel = vm.count("also-kernel") > 0;

    auto hypervisor = Hypervisor::instance();
    auto domain = hypervisor->attach_domain(domain_name);

    if (!domain->detect_guest()) {
        std::cerr << "ivuptime: failed to detect guest operating system; nothing written\n";
        return 1;
    }

    std::unique_ptr<sectepe::uptime::GuestUptime> uptime;
    try {
        uptime = std::make_unique<sectepe::uptime::GuestUptime>(*domain, also_kernel);
    } catch (const std::exception& ex) {
        std::cerr << "ivuptime: " << ex.what() << "; nothing written\n";
        return 1;
    }
    if (uptime->pdb_offsets() == "unavailable")
        std::cerr << "ivuptime: warning: _KUSER_SHARED_DATA not in the kernel PDB, using the "
                     "documented offsets\n";

    sectepe::uptime::RaiseResult result;
    {
        PauseGuard pause(*domain);
        result = uptime->raise(min_ms, jitter_ms, also_kernel, &emit);
        pause.resume();
    }

    if (verify_s == 0)
        return 0;

    const auto t0 = std::chrono::steady_clock::now();
    std::this_thread::sleep_for(std::chrono::seconds(verify_s));
    const auto host_elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now() - t0)
                                     .count();
    uptime->verify(result, host_elapsed_ms, &emit);
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    po::options_description desc("Options");
    std::string domain_name;

    // clang-format off
    desc.add_options()
      ("domain,D", po::value<std::string>(&domain_name)->required(), "The domain name or ID attach to")
      ("min-ms", po::value<uint64_t>(), "Raise the guest uptime to at least this many ms (no-op if already >=)")
      ("jitter-ms", po::value<uint64_t>()->default_value(0), "Add a random 0..J ms on top of --min-ms")
      ("verify-s", po::value<uint32_t>(), "After resuming, wait S seconds and report whether the written value advanced or snapped back")
      ("also-kernel", "Also resolve KeTickCount/KeBootTime via the kernel PDB; KeTickCount is written with --min-ms when it holds the same count as the shared copy")
      ("help", "Display program help");
    // clang-format on

    po::variables_map vm;
    parse_program_options(argc, argv, desc, vm);

    if (vm.count("min-ms") && vm["min-ms"].as<uint64_t>() > (1ull << 40)) {
        std::cerr << "ivuptime: --min-ms out of range\n";
        return 1;
    }
    if (vm["jitter-ms"].as<uint64_t>() > (1ull << 32)) {
        std::cerr << "ivuptime: --jitter-ms out of range\n";
        return 1;
    }

    try {
        return run(vm, domain_name);
    } catch (const std::exception& ex) {
        std::cerr << "ivuptime: " << ex.what() << '\n';
        return 1;
    }
}
