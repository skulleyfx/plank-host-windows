/**
 * @file src/platform/windows/misc.h
 * @brief Miscellaneous declarations for Windows.
 */
#pragma once

// standard includes
#include <chrono>
#include <filesystem>
#include <string>
#include <string_view>

// platform includes
#include <Windows.h>
#include <winnt.h>

namespace platf {
  /**
   * @brief Write status details to the log.
   *
   * @param prefix Text prefix used when formatting the message.
   * @param status Native status code returned by the platform API.
   */
  void print_status(const std::string_view &prefix, HRESULT status);
  /**
   * @brief Synchronize thread desktop.
   *
   * @return true when the thread desktop was synchronized successfully.
   */
  HDESK syncThreadDesktop();

  /**
   * @brief Read the current Windows high-resolution performance counter.
   *
   * @return Raw QPC tick value from `QueryPerformanceCounter`.
   */
  int64_t qpc_counter();

  /**
   * @brief Convert the difference between two QPC readings to nanoseconds.
   *
   * @param performance_counter1 Newer performance-counter reading.
   * @param performance_counter2 Older performance-counter reading.
   * @return Duration represented by the difference between two QPC values.
   */
  std::chrono::nanoseconds qpc_time_difference(int64_t performance_counter1, int64_t performance_counter2);

  /**
   * @brief Get file version information from a Windows executable or driver file.
   * @param file_path Path to the file to query.
   * @param version_str Output parameter for version string in format "major.minor.build.revision".
   * @return true if version info was successfully extracted, false otherwise.
   */
  bool getFileVersionInfo(const std::filesystem::path &file_path, std::string &version_str);

  /**
   * @brief Result of run_hidden_in_session().
   */
  struct hidden_run_t {
    bool started {};  ///< Whether the process was created.
    bool finished {};  ///< Whether it exited by itself within the timeout.
    DWORD exit_code {1};  ///< Exit code when finished.
    std::string output;  ///< What it wrote to stdout and stderr, kept even when it was killed.
  };

  /**
   * @brief Run a command without a window as the user of one session, and capture its output.
   *
   * A host running as SYSTEM starts the command with that session's user token
   * on winsta0\default; otherwise it runs as the host's own user. Output goes
   * through an anonymous pipe.
   *
   * @param session_id Session whose user runs the command; the caller resolves it once.
   * @param cmd Command line; the executable path should be quoted.
   * @param timeout How long to wait before the command is killed.
   * @return What happened, and whatever the command printed.
   */
  hidden_run_t run_hidden_in_session(DWORD session_id, const std::string &cmd, std::chrono::milliseconds timeout);
}  // namespace platf
