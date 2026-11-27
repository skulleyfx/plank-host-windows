/**
 * @file src/session/pen_feedback.h
 * @brief Turn Windows pen feedback off for the console user during a stream.
 *
 * The host runs as SYSTEM in session 0, but pen feedback is a per-user setting
 * held in the artist's own session. The host therefore starts its own
 * executable in the console user's session with helper_argument; that helper
 * prints every old value before it writes the new ones.
 *
 * The old values are written to %ProgramData%\PLANK\pen-feedback, a folder
 * only SYSTEM and Administrators can change, so the next host start puts them
 * back if the host died mid-session. Every failure only logs a warning; a
 * stream never waits for or fails because of this.
 */
#pragma once

#include <string_view>

#include "src/plank_shared_screen.h"

namespace plank::pen_feedback {
  /// First argument that turns the host executable into the per-user helper.
  constexpr std::string_view helper_argument = "--plank-pen-feedback";

  /**
   * @brief A stream finished starting; turns feedback off in the background if needed.
   *
   * @param role Controller or viewer; viewers never change the setting.
   * @param has_pen Whether the stream created a virtual pen device.
   */
  void stream_started(shared_screen::role_e role, bool has_pen);

  /**
   * @brief A stream ended; puts feedback back in the background after the last controller.
   *
   * @param role Controller or viewer.
   */
  void stream_ended(shared_screen::role_e role);

  /**
   * @brief Check the state folder, then put back settings left changed by an earlier host.
   *
   * Turns the feature off for this run when the state folder is writable by
   * anyone but SYSTEM and Administrators. Blocks for at most a few seconds;
   * call at host start.
   */
  void restore_saved_if_any();

  /**
   * @brief Put the settings back before the host exits.
   */
  void restore_before_exit();

  /**
   * @brief Entry point of the helper that runs in the console user's session.
   *
   * `suppress` prints the old values and then turns feedback off; `restore`
   * followed by key=value arguments puts them back.
   *
   * @param argc Arguments after helper_argument.
   * @param argv Arguments after helper_argument.
   * @return 0 on success, non-zero when a setting could not be changed.
   */
  int helper_main(int argc, char *argv[]);
}  // namespace plank::pen_feedback
