/**
 * @file src/session/pen_feedback_win32.cpp
 * @brief Turn Windows pen feedback off for the console user during a stream.
 *
 * Two SystemParametersInfo settings may draw the circles artists see on pen
 * clicks, and both are cleared only of their tap and hold bits:
 *
 * - Pen visualization: the ripple on a tap and double tap. The cursor bit stays.
 * - Gesture visualization: tap, double tap, press-and-tap, press-and-hold and
 *   right-tap feedback. Which of the two removes the press-and-hold ring is to
 *   be confirmed on a workstation.
 *
 * They are changed without SPIF_UPDATEINIFILE, so the change applies at once
 * and lasts only for this sign-in: signing out always brings the user's own
 * values back, even if the host died before restoring them.
 *
 * Both are per-user settings in the user's own session, which a SYSTEM service
 * in session 0 cannot reach. The host starts its own executable as the console
 * user with helper_argument. The helper prints every old value before it
 * writes any, so the host learns the originals even if it has to kill it.
 *
 * The originals are kept in %ProgramData%\PLANK\pen-feedback, a folder only
 * SYSTEM and Administrators can write; if it is any less protected the
 * feature turns itself off.
 */
#include "pen_feedback.h"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <wtsapi32.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "src/config.h"
#include "src/logging.h"
#include "src/plank_pen_feedback.h"
#include "src/platform/common.h"
#include "src/platform/windows/misc.h"
#include "src/platform/windows/utf_utils.h"
#include "src/utility.h"

#ifndef SPI_GETGESTUREVISUALIZATION
  #define SPI_GETGESTUREVISUALIZATION 0x201A
#endif
#ifndef SPI_SETGESTUREVISUALIZATION
  #define SPI_SETGESTUREVISUALIZATION 0x201B
#endif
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

    // ---------------------------------------------------------------------
    // Helper side: runs as the console user, in that user's session.
    // ---------------------------------------------------------------------

    /**
     * @brief Report one line to the host, which logs it from the helper's output.
     *
     * The helper runs in the user's session and has no log of its own; the
     * host reads these lines back and writes them to its log. parse_saved()
     * ignores them.
     */
    void helper_note(const std::string &text) {
      std::fputs((std::string {diagnostic_key} + "=" + text + "\n").c_str(), stdout);
      std::fflush(stdout);
    }

    /**
     * @brief Read a visualization setting; the value, or no value when Windows refuses.
     *
     * Documented as a pointer to a ULONG with uiParam 0. Some builds want the
     * size of the ULONG in uiParam, so that is tried when the first call fails.
     */
    std::optional<std::uint32_t> read_setting(const UINT get_action, const char *name = nullptr) {
      ULONG value = 0;
      if (SystemParametersInfoW(get_action, 0, &value, 0)) {
        return static_cast<std::uint32_t>(value);
      }
      const auto first_error = GetLastError();
      value = 0;
      if (SystemParametersInfoW(get_action, sizeof(value), &value, 0)) {
        return static_cast<std::uint32_t>(value);
      }
      if (name != nullptr) {
        helper_note("get "s + name + " failed: error " + std::to_string(first_error) + " (uiParam 0), error " +
                    std::to_string(GetLastError()) + " (uiParam sizeof(ULONG))");
      }
      return std::nullopt;
    }

    /**
     * @brief Set a visualization setting for this sign-in only, and check it took.
     *
     * Nothing is written when the setting already has the wanted value, so a
     * restore of a value that never changed cannot fail on the SET call.
     * Otherwise the calls are tried in turn until one reads back as the wanted
     * value: a pointer to a ULONG with uiParam 0 (the documented form), the same
     * with uiParam = sizeof(ULONG), then the value itself in pvParam. Each
     * failure is reported with its Windows error so the host log names it.
     */
    bool write_setting(const UINT set_action, const UINT get_action, const std::uint32_t value, const char *name) {
      if (read_setting(get_action) == value) {
        return true;
      }

      constexpr const char *forms[] = {"pointer, uiParam 0", "pointer, uiParam sizeof(ULONG)", "value in pvParam"};
      for (int form = 0; form < 3; ++form) {
        ULONG setting = value;
        BOOL ok = FALSE;
        if (form == 0) {
          ok = SystemParametersInfoW(set_action, 0, &setting, SPIF_SENDCHANGE);
        } else if (form == 1) {
          ok = SystemParametersInfoW(set_action, sizeof(setting), &setting, SPIF_SENDCHANGE);
        } else {
          ok = SystemParametersInfoW(set_action, 0, reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(value)), SPIF_SENDCHANGE);
        }
        const auto error = ok ? ERROR_SUCCESS : GetLastError();
        const auto now = read_setting(get_action);
        if (ok && now == value) {
          if (form != 0) {
            helper_note("set "s + name + " needed the form: " + forms[form]);
          }
          return true;
        }
        helper_note("set "s + name + " to " + std::to_string(value) + " (" + forms[form] + ") " +
                    (ok ? "returned success but reads back " + (now ? std::to_string(*now) : "nothing"s) :
                          "failed: error " + std::to_string(error)));
      }
      return false;
    }

    int helper_suppress() {
      // Report every original before changing anything.
      saved_t old;
      old.pen_visualization = read_setting(SPI_GETPENVISUALIZATION, "pen visualization");
      old.gesture_visualization = read_setting(SPI_GETGESTUREVISUALIZATION, "gesture visualization");
      std::fputs(format_saved(old).c_str(), stdout);
      std::fflush(stdout);

      bool changed = !old.empty();
      if (old.pen_visualization) {
        changed = write_setting(SPI_SETPENVISUALIZATION, SPI_GETPENVISUALIZATION, suppressed_pen_visualization(*old.pen_visualization), "pen visualization") && changed;
      }
      if (old.gesture_visualization) {
        changed = write_setting(SPI_SETGESTUREVISUALIZATION, SPI_GETGESTUREVISUALIZATION, suppressed_gesture_visualization(*old.gesture_visualization), "gesture visualization") && changed;
      }
      return changed && old.pen_visualization && old.gesture_visualization ? 0 : 1;
    }

    int helper_restore(const int argc, char *argv[]) {
      std::string text;
      for (int index = 0; index < argc; ++index) {
        text.append(argv[index]).append("\n");
      }
      const auto saved = parse_saved(text);
      bool restored = true;
      if (saved.pen_visualization) {
        restored = write_setting(SPI_SETPENVISUALIZATION, SPI_GETPENVISUALIZATION, *saved.pen_visualization, "pen visualization") && restored;
      }
      if (saved.gesture_visualization) {
        restored = write_setting(SPI_SETGESTUREVISUALIZATION, SPI_GETGESTUREVISUALIZATION, *saved.gesture_visualization, "gesture visualization") && restored;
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

    /// The originals saved this run, in case the state file is lost or damaged. Guarded by work_mutex().
    std::optional<saved_t> &remembered() {
      static std::optional<saved_t> saved;
      return saved;
    }

    /// Whether the state folder passed its check at host start. Guarded by work_mutex().
    bool &state_folder_safe() {
      static bool safe = false;
      return safe;
    }

    std::atomic_bool &exiting() {
      static std::atomic_bool flag {false};
      return flag;
    }

    std::filesystem::path state_folder() {
      return platf::appdata() / L"pen-feedback";
    }

    std::filesystem::path state_file() {
      return state_folder() / L"pen-feedback.state";
    }

    /**
     * @brief The SID of the account this host runs as.
     */
    std::vector<std::uint8_t> own_sid() {
      HANDLE token = nullptr;
      if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return {};
      }
      auto close_token = util::fail_guard([token]() {
        CloseHandle(token);
      });
      DWORD size = 0;
      GetTokenInformation(token, TokenUser, nullptr, 0, &size);
      std::vector<std::uint8_t> buffer(size);
      if (size == 0 || !GetTokenInformation(token, TokenUser, buffer.data(), size, &size)) {
        return {};
      }
      const auto sid = reinterpret_cast<TOKEN_USER *>(buffer.data())->User.Sid;
      const auto *bytes = static_cast<const std::uint8_t *>(sid);
      return {bytes, bytes + GetLengthSid(sid)};
    }

    /**
     * @brief Whether a SID is trusted to write the state folder.
     */
    bool trusted_writer(PSID sid, const std::vector<std::uint8_t> &self) {
      return IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ||
             (!self.empty() && EqualSid(sid, const_cast<std::uint8_t *>(self.data())));
    }

    /**
     * @brief Check the state folder is a real folder that only trusted accounts can change.
     */
    bool folder_is_protected(const std::filesystem::path &folder) {
      const DWORD attributes = GetFileAttributesW(folder.c_str());
      if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
          (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
      }

      PSID owner = nullptr;
      PACL dacl = nullptr;
      PSECURITY_DESCRIPTOR descriptor = nullptr;
      if (GetNamedSecurityInfoW(folder.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                &owner, nullptr, &dacl, nullptr, &descriptor) != ERROR_SUCCESS) {
        return false;
      }
      auto free_descriptor = util::fail_guard([descriptor]() {
        LocalFree(descriptor);
      });

      const auto self = own_sid();
      if (owner == nullptr || !trusted_writer(owner, self) || dacl == nullptr) {
        return false;  // a NULL DACL lets everyone in
      }
      constexpr ACCESS_MASK write_rights = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_DELETE_CHILD |
                                           DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
      for (DWORD index = 0; index < dacl->AceCount; ++index) {
        ACE_HEADER *header = nullptr;
        if (!GetAce(dacl, index, reinterpret_cast<LPVOID *>(&header))) {
          return false;
        }
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || (header->AceFlags & INHERIT_ONLY_ACE) != 0) {
          continue;
        }
        const auto ace = reinterpret_cast<ACCESS_ALLOWED_ACE *>(header);
        if ((ace->Mask & write_rights) != 0 && !trusted_writer(reinterpret_cast<PSID>(&ace->SidStart), self)) {
          return false;
        }
      }
      return true;
    }

    /**
     * @brief Put the SYSTEM and Administrators only, non-inheriting DACL back on an existing state folder.
     */
    void relock_state_folder(const std::filesystem::path &folder, PSECURITY_DESCRIPTOR descriptor) {
      BOOL present = FALSE;
      BOOL defaulted = FALSE;
      PACL dacl = nullptr;
      if (!GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) || !present || dacl == nullptr) {
        return;
      }
      const HANDLE handle = CreateFileW(folder.c_str(), READ_CONTROL | WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
      if (handle == INVALID_HANDLE_VALUE) {
        return;
      }
      auto close_handle = util::fail_guard([handle]() {
        CloseHandle(handle);
      });
      BY_HANDLE_FILE_INFORMATION information {};
      if (!GetFileInformationByHandle(handle, &information) ||
          (information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
          (information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return;
      }
      const auto status = SetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                          nullptr, nullptr, dacl, nullptr);
      if (status == ERROR_SUCCESS) {
        BOOST_LOG(info) << "Restored SYSTEM and Administrators only access on "sv << folder.string();
      } else {
        BOOST_LOG(warning) << "Couldn't restore the access rules on "sv << folder.string() << " (error "sv << status << ')';
      }
    }

    /**
     * @brief Create the state folder for SYSTEM and Administrators only, then check it.
     *
     * %ProgramData% lets ordinary users add files to the folders under it, so
     * the state does not live directly in %ProgramData%\PLANK.
     */
    bool prepare_state_folder() {
      const auto folder = state_folder();
      PSECURITY_DESCRIPTOR descriptor = nullptr;
      if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr)) {
        SECURITY_ATTRIBUTES security {sizeof(security), descriptor, FALSE};
        CreateDirectoryW(folder.c_str(), &security);
        if (!folder_is_protected(folder)) {
          // An installer or a recursive permission reset can leave the folder
          // inheriting from %ProgramData%\PLANK. Lock it down again through a
          // handle opened on the folder itself, so a link put in its place is
          // never followed.
          relock_state_folder(folder, descriptor);
        }
        LocalFree(descriptor);
      }
      return folder_is_protected(folder);
    }

    /**
     * @brief Open the state file without following a link planted in its place.
     */
    HANDLE open_state_file(const DWORD access, const DWORD disposition) {
      const HANDLE file = CreateFileW(state_file().c_str(), access, 0, nullptr, disposition,
                                      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
      if (file == INVALID_HANDLE_VALUE) {
        return file;
      }
      BY_HANDLE_FILE_INFORMATION information {};
      if (!GetFileInformationByHandle(file, &information) ||
          (information.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 ||
          information.nNumberOfLinks != 1) {
        BOOST_LOG(warning) << "Ignoring the pen feedback state file: it is not a plain file"sv;
        CloseHandle(file);
        return INVALID_HANDLE_VALUE;
      }
      return file;
    }

    /**
     * @brief Read the state file.
     *
     * @return No value when there is no file; empty() values when it is empty or unreadable.
     */
    std::optional<saved_t> load_state() {
      const HANDLE file = open_state_file(GENERIC_READ, OPEN_EXISTING);
      if (file == INVALID_HANDLE_VALUE) {
        const auto error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
          return std::nullopt;
        }
        return saved_t {};
      }
      std::string text;
      char buffer[512];
      DWORD read = 0;
      while (text.size() < 64 * 1024 && ReadFile(file, buffer, sizeof(buffer), &read, nullptr) && read > 0) {
        text.append(buffer, read);
      }
      CloseHandle(file);
      return parse_saved(text);
    }

    void save_state(const saved_t &saved) {
      const HANDLE file = open_state_file(GENERIC_WRITE, CREATE_ALWAYS);
      if (file == INVALID_HANDLE_VALUE) {
        BOOST_LOG(warning) << "Couldn't save the pen feedback settings to restore: "sv << GetLastError();
        return;
      }
      const auto text = format_saved(saved);
      DWORD written = 0;
      if (!WriteFile(file, text.data(), static_cast<DWORD>(text.size()), &written, nullptr) || written != text.size() ||
          !FlushFileBuffers(file)) {
        BOOST_LOG(warning) << "Couldn't save the pen feedback settings to restore: "sv << GetLastError();
      }
      CloseHandle(file);
    }

    void remove_state() {
      // DeleteFileW removes a link itself, never its target.
      DeleteFileW(state_file().c_str());
    }

    /**
     * @brief DOMAIN\\user signed in to a session, or empty when nobody is.
     */
    std::string session_account(const DWORD session_id) {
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

    /**
     * @brief The console session and its user, looked up once so both name the same session.
     */
    struct console_user_t {
      DWORD session_id {0xFFFFFFFF};  ///< Active console session.
      std::string account;  ///< DOMAIN\\user signed in to it; empty when nobody is.
    };

    console_user_t console_user() {
      console_user_t user;
      user.session_id = WTSGetActiveConsoleSessionId();
      if (user.session_id != 0xFFFFFFFF) {
        user.account = session_account(user.session_id);
      }
      return user;
    }

    std::string helper_command(const std::string &arguments) {
      std::wstring path(MAX_PATH, L'\0');
      const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
      path.resize(length);
      return '"' + utf_utils::to_utf8(path) + "\" "s + std::string {helper_argument} + ' ' + arguments;
    }

    /**
     * @brief Write the helper's own diagnostic lines to the host log.
     */
    void log_helper_notes(const std::string &output) {
      for (const auto &note : diagnostic_lines(output)) {
        BOOST_LOG(warning) << "Windows pen feedback helper: "sv << note;
      }
    }

    /**
     * @brief Put the originals back, if their owner is the one signed in. Holds work_mutex().
     */
    void restore_locked() {
      if (!state_folder_safe()) {
        return;
      }
      const auto from_file = load_state();
      const auto saved = pending_originals(from_file, remembered());
      if (!saved) {
        if (from_file) {
          remove_state();
        }
        return;
      }

      const auto user = console_user();
      if (user.account.empty()) {
        BOOST_LOG(info) << "Nobody is signed in at the console; Windows pen feedback for "sv
                        << saved->account << " will be restored when they are"sv;
        return;
      }
      if (!belongs_to(*saved, user.account)) {
        BOOST_LOG(info) << "Windows pen feedback settings of "sv << saved->account << " wait to be restored; "sv
                        << user.account << " is signed in, so nothing is changed"sv;
        return;
      }

      auto values = *saved;
      values.account.clear();
      std::string arguments = "restore";
      std::istringstream lines {format_saved(values)};
      for (std::string line; std::getline(lines, line);) {
        arguments += ' ' + line;
      }

      const auto run = platf::run_hidden_in_session(user.session_id, helper_command(arguments), helper_timeout);
      log_helper_notes(run.output);
      if (!run.finished || run.exit_code != 0) {
        BOOST_LOG(warning) << "Couldn't restore Windows pen feedback for "sv << user.account
                           << " ("sv << (run.started ? (run.finished ? "helper exit code "s + std::to_string(run.exit_code) : "helper timed out"s) : "helper didn't start"s)
                           << "); trying again after the next stream"sv;
        return;
      }
      remove_state();
      remembered().reset();
      BOOST_LOG(info) << "Restored Windows pen feedback for "sv << user.account;
    }

    /**
     * @brief Turn pen feedback off for the console user and record the originals. Holds work_mutex().
     */
    void suppress_locked() {
      if (!state_folder_safe()) {
        return;
      }
      const auto user = console_user();
      if (user.account.empty()) {
        BOOST_LOG(info) << "Nobody is signed in at the console; leaving Windows pen feedback alone"sv;
        return;
      }

      const auto pending = pending_originals(load_state(), remembered());
      if (pending && !belongs_to(*pending, user.account)) {
        BOOST_LOG(info) << "Windows pen feedback settings of "sv << pending->account << " still wait to be restored; "sv
                        << "leaving those of "sv << user.account << " alone"sv;
        return;
      }

      const auto run = platf::run_hidden_in_session(user.session_id, helper_command("suppress"), helper_timeout);
      if (!run.started) {
        BOOST_LOG(warning) << "Couldn't start the Windows pen feedback helper for "sv << user.account;
        return;
      }
      log_helper_notes(run.output);
      // The helper printed the originals before writing, so they are saved
      // even when it failed or had to be killed afterwards.
      const auto saved = keep_first_originals(pending, parse_saved(run.output), user.account);
      if (saved.empty()) {
        BOOST_LOG(warning) << "Couldn't turn Windows pen feedback off for "sv << user.account;
        return;
      }
      save_state(saved);
      remembered() = saved;

      if (!run.finished || run.exit_code != 0) {
        BOOST_LOG(warning) << "Turned only part of Windows pen feedback off for "sv << user.account << " ("sv
                           << (run.finished ? "helper exit code "s + std::to_string(run.exit_code) : "helper timed out"s)
                           << "; see the helper lines above for the setting that failed)"sv;
      } else {
        BOOST_LOG(info) << "Turned Windows pen feedback off for "sv << user.account << " while the stream runs"sv;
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
    state_folder_safe() = prepare_state_folder();
    if (!state_folder_safe()) {
      BOOST_LOG(warning) << "Pen feedback suppression is off: "sv << state_folder().string()
                         << " can be changed by accounts other than SYSTEM and Administrators"sv;
      return;
    }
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
