/**
 * @file src/session/pen_feedback_win32.cpp
 * @brief Turn Windows pen feedback off for the console user during a stream.
 *
 * Two settings draw the circles artists see on every pen click:
 *
 * - Pen visualization (SPI_SETPENVISUALIZATION), the ripple on a tap. It is
 *   changed without SPIF_UPDATEINIFILE, so it applies at once and only to this
 *   sign-in: signing out always brings the user's own value back, even if the
 *   host died before restoring it.
 * - Wisp HoldMode (HKCU\Software\Microsoft\Wisp\Pen\SysEventParameters), the
 *   press-and-hold right-click ring. Windows reads it when the user signs in,
 *   so the change shows from the next sign-in; it is a registry value and does
 *   persist, which is why the old value is written down and put back.
 *
 * Both are per-user settings in the user's own session, which a SYSTEM service
 * in session 0 cannot reach with SystemParametersInfo. The host starts its own
 * executable as the console user (the same launch path as applications) with
 * helper_argument, and the helper prints what it changed.
 */
#include "pen_feedback.h"

#include <windows.h>
#include <wtsapi32.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <utility>

#include "src/config.h"
#include "src/logging.h"
#include "src/plank_pen_feedback.h"
#include "src/platform/common.h"
#include "src/platform/windows/misc.h"
#include "src/platform/windows/utf_utils.h"

#ifndef SPI_GETPENVISUALIZATION
  #define SPI_GETPENVISUALIZATION 0x201E
#endif
#ifndef SPI_SETPENVISUALIZATION
  #define SPI_SETPENVISUALIZATION 0x201F
#endif

using namespace std::literals;

namespace plank::pen_feedback {
  namespace {
    /// Long enough for a cold start of the helper on a busy workstation.
    constexpr auto helper_timeout = 10s;

    constexpr wchar_t wisp_pen_key[] = L"Software\\Microsoft\\Wisp\\Pen\\SysEventParameters";
    constexpr wchar_t hold_mode_name[] = L"HoldMode";

    // ---------------------------------------------------------------------
    // Helper side: runs as the console user, in that user's session.
    // ---------------------------------------------------------------------

    /**
     * @brief Put the helper on the interactive window station and desktop.
     *
     * A process started from a service may inherit a window station that is
     * not the user's; SystemParametersInfo changes apply to the caller's.
     */
    void attach_to_user_desktop() {
      if (HWINSTA station = OpenWindowStationW(L"WinSta0", FALSE, MAXIMUM_ALLOWED)) {
        SetProcessWindowStation(station);
      }
      if (HDESK desktop = OpenDesktopW(L"Default", 0, FALSE, MAXIMUM_ALLOWED)) {
        SetThreadDesktop(desktop);
      }
    }

    std::optional<std::uint32_t> read_pen_visualization() {
      DWORD value = 0;
      if (!SystemParametersInfoW(SPI_GETPENVISUALIZATION, 0, &value, 0)) {
        return std::nullopt;
      }
      return value;
    }

    /**
     * @brief Set pen visualization for this sign-in only.
     *
     * The documentation is unclear whether the value is passed in pvParam or
     * pointed to by it, so each form is tried and the one that reads back wins.
     */
    bool write_pen_visualization(const std::uint32_t value) {
      DWORD pointed_to = value;
      const std::array attempts {
        std::pair {UINT {0}, reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(value))},
        std::pair {UINT {0}, static_cast<PVOID>(&pointed_to)},
        std::pair {static_cast<UINT>(value), PVOID {nullptr}},
      };
      for (const auto &[ui_param, pv_param] : attempts) {
        if (SystemParametersInfoW(SPI_SETPENVISUALIZATION, ui_param, pv_param, SPIF_SENDCHANGE) &&
            read_pen_visualization() == value) {
          return true;
        }
      }
      return false;
    }

    /**
     * @brief Read HoldMode.
     *
     * @return No value on error; otherwise the value, itself empty when HoldMode does not exist.
     */
    std::optional<std::optional<std::uint32_t>> read_hold_mode() {
      DWORD value = 0;
      DWORD size = sizeof(value);
      const auto status = RegGetValueW(HKEY_CURRENT_USER, wisp_pen_key, hold_mode_name, RRF_RT_REG_DWORD, nullptr, &value, &size);
      if (status == ERROR_SUCCESS) {
        return std::optional<std::uint32_t> {value};
      }
      if (status == ERROR_FILE_NOT_FOUND) {
        return std::optional<std::uint32_t> {};
      }
      return std::nullopt;
    }

    bool write_hold_mode(const std::uint32_t value) {
      const DWORD data = value;
      return RegSetKeyValueW(HKEY_CURRENT_USER, wisp_pen_key, hold_mode_name, REG_DWORD, &data, sizeof(data)) == ERROR_SUCCESS;
    }

    bool delete_hold_mode() {
      const auto status = RegDeleteKeyValueW(HKEY_CURRENT_USER, wisp_pen_key, hold_mode_name);
      return status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND;
    }

    int helper_suppress() {
      saved_t changed;
      if (const auto old = read_pen_visualization(); old && write_pen_visualization(pen_visualization_off)) {
        changed.pen_visualization = old;
      }
      if (const auto old = read_hold_mode(); old && write_hold_mode(hold_mode_off)) {
        changed.hold_mode_saved = true;
        changed.hold_mode = *old;
      }
      std::fputs(format_saved(changed).c_str(), stdout);
      std::fflush(stdout);
      return changed.pen_visualization && changed.hold_mode_saved ? 0 : 1;
    }

    int helper_restore(const int argc, char *argv[]) {
      std::string text;
      for (int index = 0; index < argc; ++index) {
        text.append(argv[index]).append("\n");
      }
      const auto saved = parse_saved(text);
      bool restored = true;
      if (saved.pen_visualization) {
        restored = write_pen_visualization(*saved.pen_visualization) && restored;
      }
      if (saved.hold_mode_saved) {
        restored = (saved.hold_mode ? write_hold_mode(*saved.hold_mode) : delete_hold_mode()) && restored;
      }
      return restored ? 0 : 1;
    }

    // ---------------------------------------------------------------------
    // Host side.
    // ---------------------------------------------------------------------

    std::mutex &state_mutex() {
      static std::mutex mutex;
      return mutex;
    }

    /// Guarded by state_mutex().
    tracker_t &tracker() {
      static tracker_t instance;
      return instance;
    }

    /// Serialises helper runs, so a restore never overtakes a suppress.
    std::mutex &work_mutex() {
      static std::mutex mutex;
      return mutex;
    }

    /// What was saved this run, in case the state file could not be written. Guarded by work_mutex().
    std::optional<saved_t> &remembered() {
      static std::optional<saved_t> saved;
      return saved;
    }

    std::atomic_bool &exiting() {
      static std::atomic_bool flag {false};
      return flag;
    }

    std::filesystem::path state_file() {
      return platf::appdata() / "pen-feedback.state";
    }

    std::optional<saved_t> load_state() {
      const auto path = state_file();
      std::error_code error;
      if (!std::filesystem::exists(path, error)) {
        return std::nullopt;
      }
      std::ifstream file {path, std::ios::binary};
      std::stringstream text;
      text << file.rdbuf();
      return parse_saved(text.str());
    }

    void save_state(const saved_t &saved) {
      try {
        std::ofstream file {state_file(), std::ios::binary | std::ios::trunc};
        file << format_saved(saved);
        if (!file) {
          BOOST_LOG(warning) << "Couldn't save the pen feedback settings to restore"sv;
        }
      } catch (const std::exception &error) {
        BOOST_LOG(warning) << "Couldn't save the pen feedback settings to restore: "sv << error.what();
      }
    }

    void remove_state() {
      std::error_code error;
      std::filesystem::remove(state_file(), error);
    }

    /**
     * @brief DOMAIN\\user signed in at the console, or empty when nobody is.
     */
    std::string console_account() {
      const DWORD session_id = WTSGetActiveConsoleSessionId();
      if (session_id == 0xFFFFFFFF) {
        return {};
      }
      LPWSTR user = nullptr;
      DWORD user_bytes = 0;
      if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id, WTSUserName, &user, &user_bytes) ||
          user == nullptr) {
        return {};
      }
      std::wstring account {user};
      WTSFreeMemory(user);
      if (account.empty()) {
        return {};
      }
      LPWSTR domain = nullptr;
      DWORD domain_bytes = 0;
      if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id, WTSDomainName, &domain, &domain_bytes) &&
          domain != nullptr) {
        std::wstring domain_name {domain};
        WTSFreeMemory(domain);
        if (!domain_name.empty()) {
          account = domain_name + L"\\" + account;
        }
      }
      return utf_utils::to_utf8(account);
    }

    std::string helper_command(const std::string &arguments) {
      std::wstring path(MAX_PATH, L'\0');
      const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
      path.resize(length);
      return '"' + utf_utils::to_utf8(path) + "\" "s + std::string {helper_argument} + ' ' + arguments;
    }

    /**
     * @brief Put the saved settings back, if their owner is the one signed in. Holds work_mutex().
     */
    void restore_locked() {
      auto saved = load_state();
      if (!saved) {
        saved = remembered();
      }
      if (!saved) {
        return;
      }
      if (saved->empty()) {
        remove_state();
        remembered().reset();
        return;
      }

      const auto account = console_account();
      if (account.empty()) {
        BOOST_LOG(info) << "Nobody is signed in at the console; Windows pen feedback for "sv
                        << saved->account << " will be restored when they are"sv;
        return;
      }
      if (!saved->account.empty() && account != saved->account) {
        BOOST_LOG(info) << "Windows pen feedback settings of "sv << saved->account << " wait to be restored; "sv
                        << account << " is signed in, so nothing is changed"sv;
        return;
      }

      auto values = saved.value();
      values.account.clear();
      std::string arguments = "restore";
      std::istringstream lines {format_saved(values)};
      for (std::string line; std::getline(lines, line);) {
        arguments += ' ' + line;
      }

      std::string output;
      const auto exit_code = platf::run_hidden_as_console_user(helper_command(arguments), output, helper_timeout);
      if (!exit_code || *exit_code != 0) {
        BOOST_LOG(warning) << "Couldn't restore Windows pen feedback for "sv << account
                           << "; trying again after the next stream"sv;
        return;
      }
      remove_state();
      remembered().reset();
      BOOST_LOG(info) << "Restored Windows pen feedback for "sv << account;
    }

    /**
     * @brief Turn pen feedback off for the console user and record the old values. Holds work_mutex().
     */
    void suppress_locked() {
      const auto account = console_account();
      if (account.empty()) {
        BOOST_LOG(info) << "Nobody is signed in at the console; leaving Windows pen feedback alone"sv;
        return;
      }

      auto existing = load_state();
      if (!existing) {
        existing = remembered();
      }
      if (existing && !existing->empty() && !existing->account.empty() && existing->account != account) {
        BOOST_LOG(info) << "Windows pen feedback settings of "sv << existing->account << " still wait to be restored; "sv
                        << "leaving those of "sv << account << " alone"sv;
        return;
      }

      std::string output;
      const auto exit_code = platf::run_hidden_as_console_user(helper_command("suppress"), output, helper_timeout);
      if (!exit_code) {
        return;
      }

      auto changed = parse_saved(output);
      changed.account = account;
      // Settings left off by an earlier host are already PLANK's; keep the
      // user's real values from back then.
      if (existing && !existing->empty()) {
        if (existing->pen_visualization) {
          changed.pen_visualization = existing->pen_visualization;
        }
        if (existing->hold_mode_saved) {
          changed.hold_mode_saved = true;
          changed.hold_mode = existing->hold_mode;
        }
      }
      if (changed.empty()) {
        BOOST_LOG(warning) << "Couldn't turn Windows pen feedback off for "sv << account;
        return;
      }

      save_state(changed);
      remembered() = changed;
      if (*exit_code != 0) {
        BOOST_LOG(warning) << "Turned only part of Windows pen feedback off for "sv << account
                           << (changed.pen_visualization ? ""sv : " (pen visualization unchanged)"sv)
                           << (changed.hold_mode_saved ? ""sv : " (press and hold unchanged)"sv);
      } else {
        BOOST_LOG(info) << "Turned Windows pen feedback off for "sv << account
                        << " while the stream runs; press and hold changes from the next sign-in"sv;
      }
    }

    void reconcile() {
      std::lock_guard work {work_mutex()};
      if (exiting()) {
        return;
      }
      bool suppress = false;
      {
        std::lock_guard lock {state_mutex()};
        suppress = tracker().suppressing();
      }
      if (suppress) {
        suppress_locked();
      } else {
        restore_locked();
      }
    }

    /**
     * @brief Run reconcile() off the stream's thread; the helper can take a moment.
     */
    void reconcile_in_background() {
      try {
        std::thread {reconcile}.detach();
      } catch (const std::system_error &error) {
        BOOST_LOG(warning) << "Couldn't change Windows pen feedback: "sv << error.what();
      }
    }
  }  // namespace

  void stream_started(const shared_screen::role_e role, const bool has_pen) {
    action_e action;
    {
      std::lock_guard lock {state_mutex()};
      action = tracker().stream_started(role, has_pen, config::input.pen_feedback_suppression);
    }
    if (action != action_e::none) {
      reconcile_in_background();
    }
  }

  void stream_ended(const shared_screen::role_e role) {
    action_e action;
    {
      std::lock_guard lock {state_mutex()};
      action = tracker().stream_ended(role);
    }
    if (action != action_e::none) {
      reconcile_in_background();
    }
  }

  void restore_saved_if_any() {
    std::lock_guard work {work_mutex()};
    if (load_state()) {
      BOOST_LOG(info) << "Restoring Windows pen feedback left off by an earlier PLANK session"sv;
    }
    restore_locked();
  }

  void restore_before_exit() {
    exiting() = true;
    std::lock_guard work {work_mutex()};
    restore_locked();
  }

  int helper_main(const int argc, char *argv[]) {
    if (argc < 1) {
      return 2;
    }
    attach_to_user_desktop();
    const std::string_view mode {argv[0]};
    if (mode == "suppress"sv) {
      return helper_suppress();
    }
    if (mode == "restore"sv) {
      return helper_restore(argc - 1, argv + 1);
    }
    return 2;
  }
}  // namespace plank::pen_feedback
