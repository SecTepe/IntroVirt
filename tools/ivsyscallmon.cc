/*
 * Copyright 2021 Assured Information Security, Inc.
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
 * @example ivsyscallmon.cc
 *
 * Monitors Windows system calls in the guest. Filters selected syscalls
 * and prints arguments/return values (optionally JSON). Demonstrates
 * system-call filtering, WindowsEvent, and SystemCallMonitor usage.
 *
 * SECTEPE: --bp arms out-of-VM breakpoints in one guest process from inside the
 * same attach (see shared/BreakpointMonitor.hh); without --bp nothing changes.
 *
 * SECTEPE: --min-uptime-ms raises the uptime a Windows x64 guest reports
 * (GetTickCount) on this same attach, before tracing starts (see
 * shared/GuestUptime.hh): a second session cannot attach while ivsyscallmon
 * holds the domain. Reported as "SECTEPE-UPTIME {json}" lines on stderr only
 * (stdout is the syscall stream); a failure is logged and the trace goes on.
 * Without --min-uptime-ms nothing changes.
 */

#include "shared/BreakpointMonitor.hh"
#include "shared/GuestUptime.hh"
#include "shared/SystemCallMonitor.hh"

#include <introvirt/introvirt.hh>

#include <boost/algorithm/string.hpp>
#include <boost/program_options.hpp>

#include <chrono>
#include <condition_variable>
#include <csignal>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

using namespace introvirt;
using namespace introvirt::windows;

namespace po = boost::program_options;

void parse_program_options(int argc, char** argv, po::options_description& desc,
                           po::variables_map& vm);

bool interrupted = false;
std::unique_ptr<Domain> domain;

void sig_handler(int signum) {
    interrupted = true;
    domain->interrupt();
}

namespace {

/// One "SECTEPE-UPTIME {json}" line on stderr (never stdout).
void uptime_line(const std::string& step, const std::string& body) {
    std::string line = "SECTEPE-UPTIME {\"step\":\"" + step + "\"";
    if (!body.empty())
        line += "," + body;
    line += "}\n";
    std::cerr << line << std::flush;
}

void uptime_error(const std::string& stage, const std::string& what) {
    uptime_line("error", "\"stage\":\"" + stage + "\",\"error\":\"" +
                             sectepe::uptime::json_escape(what) + "\"");
}

/**
 * Raises the guest uptime on ivsyscallmon's own attach (pause, raise,
 * resume) and, ~10 s later, re-reads it from a background thread and prints
 * the verdict. The re-read only touches the guest pages mapped up front, with
 * the KSYSTEM_TIME reader protocol -- no pause, no IntroVirt calls while the
 * event loop runs. Never throws: failures become an "error" line.
 */
class UptimeRaise {
  public:
    static constexpr auto VERIFY_AFTER = std::chrono::seconds(10);

    UptimeRaise(Domain& domain, uint64_t min_ms, uint64_t jitter_ms) {
        try {
            uptime_ = std::make_unique<sectepe::uptime::GuestUptime>(domain, true);
        } catch (const std::exception& ex) {
            uptime_error("setup", ex.what());
            return;
        } catch (...) {
            uptime_error("setup", "unknown error");
            return;
        }

        bool paused = false;
        try {
            domain.pause();
            paused = true;
            result_ = uptime_->raise(min_ms, jitter_ms, true, &uptime_line);
        } catch (const std::exception& ex) {
            uptime_error("raise", ex.what());
        } catch (...) {
            uptime_error("raise", "unknown error");
        }
        if (paused) {
            try {
                domain.resume();
            } catch (const std::exception& ex) {
                uptime_error("resume", ex.what());
            } catch (...) {
                uptime_error("resume", "unknown error");
            }
        }

        if (result_.wrote)
            verifier_ = std::thread([this] { verify(); });
    }

    ~UptimeRaise() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            stop_ = true;
        }
        cv_.notify_all();
        if (verifier_.joinable())
            verifier_.join();
    }

  private:
    void verify() {
        const auto t0 = std::chrono::steady_clock::now();
        {
            std::unique_lock<std::mutex> lock(mutex_);
            if (cv_.wait_for(lock, VERIFY_AFTER, [this] { return stop_; }))
                return; // trace ended first
        }
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - t0)
                                 .count();
        try {
            uptime_->verify(result_, elapsed, &uptime_line);
        } catch (const std::exception& ex) {
            uptime_error("verify", ex.what());
        } catch (...) {
            uptime_error("verify", "unknown error");
        }
    }

    std::unique_ptr<sectepe::uptime::GuestUptime> uptime_;
    sectepe::uptime::RaiseResult result_;
    std::thread verifier_;
    std::mutex mutex_;
    std::condition_variable cv_;
    bool stop_ = false;
};

} // namespace

int main(int argc, char** argv) {
    po::options_description desc("Options");
    std::string domain_name;
    std::string process_name;
    std::vector<std::string> bp_args;
    std::string bp_process;

    // clang-format off
    desc.add_options()
      ("domain,D", po::value<std::string>(&domain_name)->required(), "The domain name or ID attach to")
      ("procname", po::value<std::string>(&process_name), "A process name to filter for")
      ("bp", po::value<std::vector<std::string>>(&bp_args), "Breakpoint, repeatable: target=<0xADDR|module!export|ep+0xNN>[,action=trace|dump|step|custom|scan][,access=exec|write|readwrite][,hits=N]. Windows guests; needs --bp-process or --procname")
      ("bp-process", po::value<std::string>(&bp_process), "Process the breakpoints belong to (default: --procname)")
      ("min-uptime-ms", po::value<uint64_t>(), "Windows x64: before tracing, raise the guest uptime (GetTickCount) to at least this many ms (no-op if already >=); SECTEPE-UPTIME lines on stderr")
      ("uptime-jitter-ms", po::value<uint64_t>()->default_value(0), "Add a random 0..J ms on top of --min-uptime-ms")
      ("no-flush", "Don't flush the output buffer after each event")
      ("json", "Output JSON format")
      ("help", "Display program help")
      ("unsupported", "Display system calls that we don't have handlers for");
    // clang-format on

    for (auto& category : WindowsGuest::syscall_categories()) {
        desc.add_options()(category.c_str(),
                           std::string("Enable " + category + " related system calls").c_str());
    }

    // We're not mixing with printf, improve cout performance.
    std::cout.sync_with_stdio(false);

    po::variables_map vm;
    parse_program_options(argc, argv, desc, vm);

    // Validate the breakpoint specs before touching the domain: a bad spec must
    // fail here, not after the guest has been attached and hooked.
    std::vector<sectepe::BreakpointSpec> breakpoints;
    if (!bp_args.empty()) {
        if (bp_process.empty())
            bp_process = process_name;
        if (bp_process.empty()) {
            std::cerr << "ERROR: --bp needs --bp-process (or --procname)\n";
            return 1;
        }
        for (const auto& text : bp_args) {
            sectepe::BreakpointSpec spec;
            std::string error;
            if (!sectepe::parse_breakpoint_spec(text, spec, error)) {
                std::cerr << "ERROR: --bp '" << text << "': " << error << '\n';
                return 1;
            }
            breakpoints.push_back(std::move(spec));
        }
    }

    // Get a hypervisor instance
    // This will automatically select the correct type of hypervisor.
    auto hypervisor = Hypervisor::instance();

    // Attach to the domain
    signal(SIGINT, &sig_handler);
    domain = hypervisor->attach_domain(domain_name);

    // Detect the guest OS
    if (!domain->detect_guest()) {
        std::cerr << "Failed to detect guest OS\n";
        return 1;
    }

    // Plausible uptime on this attach, before any hook is installed. Errors
    // are logged as SECTEPE-UPTIME lines; the trace starts regardless.
    std::unique_ptr<UptimeRaise> uptime_raise;
    if (vm.count("min-uptime-ms")) {
        const uint64_t min_ms = vm["min-uptime-ms"].as<uint64_t>();
        const uint64_t jitter_ms = vm["uptime-jitter-ms"].as<uint64_t>();
        if (min_ms > (1ull << 40) || jitter_ms > (1ull << 32))
            uptime_error("options", "--min-uptime-ms/--uptime-jitter-ms out of range");
        else
            uptime_raise = std::make_unique<UptimeRaise>(*domain, min_ms, jitter_ms);
    }

    // Configure filtering
    if (!process_name.empty()) {
        domain->task_filter().add_name(process_name);
    }

    // Turn on system call filtering unless hooking all calls. Category-based
    // filtering is Windows-only for now; on a Linux guest we leave the filter
    // disabled so intercept_system_calls() below captures every syscall (an
    // enabled-but-empty filter would otherwise mask them all).
    if (vm.count("unsupported") == 0 && domain->guest()->os() == OS::Windows) {
        bool category_used = false;
        domain->system_call_filter().enabled(true);

        for (auto& category : WindowsGuest::syscall_categories()) {
            if (vm.count(category)) {
                auto* guest = static_cast<WindowsGuest*>(domain->guest());
                guest->enable_category(category, domain->system_call_filter());
                category_used = true;
            }
        }

        if (!category_used) {
            // Default to all supported calls
            auto* guest = static_cast<WindowsGuest*>(domain->guest());
            guest->default_syscall_filter(domain->system_call_filter());
        }
    }

    // Enable system call hooking on all vcpus
    domain->intercept_system_calls(true);

    // Start the poll
    SystemCallMonitor monitor(!vm.count("no-flush"), vm.count("json"), vm.count("unsupported"));

    // Breakpoints ride on the syscall monitor's events (one attach per domain).
    std::unique_ptr<sectepe::BreakpointMonitor> breakpoint_monitor;
    if (!breakpoints.empty()) {
        breakpoint_monitor = std::make_unique<sectepe::BreakpointMonitor>(
            std::move(breakpoints), bp_process, monitor.output_mutex(), !vm.count("no-flush"));
        if (domain->guest()->os() == OS::Windows) {
            monitor.set_event_hook(
                [bp = breakpoint_monitor.get()](Event& event) { bp->on_event(event); });
        } else {
            breakpoint_monitor->unsupported("breakpoints are only implemented for Windows guests");
        }
    }

    domain->poll(monitor);

    return 0;
}

/**
 * Parse command line options here
 */
void parse_program_options(int argc, char** argv, po::options_description& desc,
                           po::variables_map& vm) {
    try {
        po::store(po::parse_command_line(argc, argv, desc), vm);
        /*
         * --help option
         */
        if (vm.count("help")) {
            std::cout << "ivsyscallmon - Watch guest system calls" << '\n';
            std::cout << desc << '\n';
            exit(0);
        }

        po::notify(vm); // throws on error, so do after help in case
                        // there are any problems
    } catch (po::error& e) {
        std::cerr << "ERROR: " << e.what() << std::endl << std::endl;
        std::cerr << desc << std::endl;
        exit(1);
    }
}
