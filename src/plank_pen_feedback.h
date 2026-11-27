/**
 * @file src/plank_pen_feedback.h
 * @brief Pure logic for turning Windows pen feedback off during a PLANK stream.
 *
 * The workstation sees PLANK's virtual pen as a real digitizer, so Windows Ink
 * draws a ripple on every pen tap and the press-and-hold ring on the artist's
 * desktop. While a controlling stream with a pen is live the host clears the
 * tap bits of the console user's pen and gesture visualization settings and
 * puts the user's own values back when the last controlling stream ends.
 *
 * This file decides when to do that, which bits change, and how the saved
 * values are written down, both for the helper that runs in the user's session
 * and for the state file that survives a host crash. Nothing here touches
 * Windows, so it is unit-testable; the Windows wiring lives in
 * src/session/pen_feedback_win32.cpp.
 */
#pragma once

// standard includes
#include <cctype>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// local includes
#include "src/plank_shared_screen.h"

namespace plank::pen_feedback {
  /// PENVISUALIZATION_TAP | PENVISUALIZATION_DOUBLETAP | PENVISUALIZATION_CURSOR.
  /// The pen cursor goes too: Windows swaps the pointer for a small dot while
  /// a pen hovers, the host sends that shape on, and the artist saw a dot
  /// instead of the application's cursor. The client draws the pen's cursor.
  constexpr std::uint32_t pen_visualization_feedback_bits = 0x1 | 0x2 | 0x20;

  /// GESTUREVISUALIZATION_TAP | DOUBLETAP | PRESSANDTAP | PRESSANDHOLD | RIGHTTAP.
  constexpr std::uint32_t gesture_visualization_feedback_bits = 0x1 | 0x2 | 0x4 | 0x8 | 0x10;

  /// Version written at the top of the state file. Version 1 had no version line.
  constexpr std::uint32_t state_version = 2;

  /// Key of the state format version.
  constexpr std::string_view version_key = "version";
  /// Key of the console account the values belong to.
  constexpr std::string_view account_key = "account";
  /// Key of the saved SPI_GETPENVISUALIZATION value.
  constexpr std::string_view pen_visualization_key = "pen_visualization";
  /// Key of a diagnostic line the helper prints for the host to log.
  constexpr std::string_view diagnostic_key = "note";
  /// Key of the saved SPI_GETGESTUREVISUALIZATION value.
  constexpr std::string_view gesture_visualization_key = "gesture_visualization";

  /**
   * @brief Pen visualization with the tap ripples turned off.
   *
   * @param old The user's value.
   * @return The value to set while streaming.
   */
  constexpr std::uint32_t suppressed_pen_visualization(const std::uint32_t old) {
    return old & ~pen_visualization_feedback_bits;
  }

  /**
   * @brief Gesture visualization with tap and press-and-hold feedback turned off.
   *
   * @param old The user's value.
   * @return The value to set while streaming.
   */
  constexpr std::uint32_t suppressed_gesture_visualization(const std::uint32_t old) {
    return old & ~gesture_visualization_feedback_bits;
  }

  /**
   * @brief The user's own settings, recorded before PLANK changed them.
   *
   * The helper reads and reports every value before it writes any, so a value
   * is present here whenever PLANK may have changed it.
   */
  struct saved_t {
    std::string account;  ///< DOMAIN\\user signed in at the console; empty in helper output.
    std::optional<std::uint32_t> pen_visualization;  ///< Old SPI pen visualization flags.
    std::optional<std::uint32_t> gesture_visualization;  ///< Old SPI gesture visualization flags.

    /**
     * @brief Whether there is nothing to put back.
     *
     * @return True when no setting was recorded.
     */
    bool empty() const {
      return !pen_visualization && !gesture_visualization;
    }
  };

  namespace detail {
    /**
     * @brief Parse a whole decimal string as an unsigned 32-bit value.
     *
     * @param text Digits only; signs, spaces and trailing text are rejected.
     * @return The value, or no value when the text is not a number in range.
     */
    inline std::optional<std::uint32_t> parse_uint(const std::string_view text) {
      if (text.empty()) {
        return std::nullopt;
      }
      std::uint32_t value {};
      const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
      if (error != std::errc {} || end != text.data() + text.size()) {
        return std::nullopt;
      }
      return value;
    }

    /**
     * @brief Strip spaces, tabs and carriage returns from both ends.
     *
     * @param text Text to trim.
     * @return The trimmed view.
     */
    inline std::string_view trim(std::string_view text) {
      while (!text.empty() && (text.front() == ' ' || text.front() == '\t' || text.front() == '\r')) {
        text.remove_prefix(1);
      }
      while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\r')) {
        text.remove_suffix(1);
      }
      return text;
    }
  }  // namespace detail

  /**
   * @brief Write saved values as key=value lines, starting with the format version.
   *
   * @param saved Values to write.
   * @return One line per present value; an account with a line break is left out.
   */
  inline std::string format_saved(const saved_t &saved) {
    std::string text;
    text.append(version_key).append("=").append(std::to_string(state_version)).append("\n");
    if (!saved.account.empty() && saved.account.find_first_of("\r\n") == std::string::npos) {
      text.append(account_key).append("=").append(saved.account).append("\n");
    }
    if (saved.pen_visualization) {
      text.append(pen_visualization_key).append("=").append(std::to_string(*saved.pen_visualization)).append("\n");
    }
    if (saved.gesture_visualization) {
      text.append(gesture_visualization_key).append("=").append(std::to_string(*saved.gesture_visualization)).append("\n");
    }
    return text;
  }

  /**
   * @brief Read key=value lines written by format_saved().
   *
   * Unknown keys and malformed values are ignored, so a damaged line never
   * puts a made-up value into the user's settings. A file without a version
   * line is version 1, whose pen_visualization line means the same; its
   * hold_mode line is no longer acted on.
   *
   * @param text Lines to read.
   * @return Values found; empty() when nothing usable was found.
   */
  inline saved_t parse_saved(const std::string_view text) {
    saved_t saved;
    std::size_t start = 0;
    while (start <= text.size()) {
      auto end = text.find('\n', start);
      if (end == std::string_view::npos) {
        end = text.size();
      }
      const auto line = detail::trim(text.substr(start, end - start));
      start = end + 1;

      const auto equals = line.find('=');
      if (equals == std::string_view::npos) {
        continue;
      }
      const auto key = detail::trim(line.substr(0, equals));
      const auto value = detail::trim(line.substr(equals + 1));
      if (key == account_key) {
        saved.account = std::string {value};
      } else if (key == pen_visualization_key) {
        saved.pen_visualization = detail::parse_uint(value);
      } else if (key == gesture_visualization_key) {
        saved.gesture_visualization = detail::parse_uint(value);
      }
    }
    return saved;
  }

  /**
   * @brief Collect the diagnostic lines (note=...) a helper printed.
   *
   * @param text Helper output.
   * @return The text after "note=" of each such line, in order.
   */
  inline std::vector<std::string> diagnostic_lines(const std::string_view text) {
    std::vector<std::string> notes;
    std::size_t start = 0;
    while (start <= text.size()) {
      auto end = text.find('\n', start);
      if (end == std::string_view::npos) {
        end = text.size();
      }
      const auto line = detail::trim(text.substr(start, end - start));
      start = end + 1;
      const auto equals = line.find('=');
      if (equals != std::string_view::npos && detail::trim(line.substr(0, equals)) == diagnostic_key) {
        notes.emplace_back(detail::trim(line.substr(equals + 1)));
      }
    }
    return notes;
  }

  /**
   * @brief Whether saved values belong to the account signed in now.
   *
   * Windows account names are case-insensitive. Values without an account
   * come from this host run and are taken to be the console user's.
   *
   * @param saved Saved values.
   * @param account DOMAIN\\user signed in at the console.
   * @return True when the values may be applied to that account.
   */
  inline bool belongs_to(const saved_t &saved, const std::string_view account) {
    if (saved.account.empty()) {
      return true;
    }
    if (saved.account.size() != account.size()) {
      return false;
    }
    for (std::size_t index = 0; index < account.size(); ++index) {
      if (std::tolower(static_cast<unsigned char>(saved.account[index])) !=
          std::tolower(static_cast<unsigned char>(account[index]))) {
        return false;
      }
    }
    return true;
  }

  /**
   * @brief The user's original values still waiting to be put back, if any.
   *
   * The state file wins, because it survives a crash. An empty or unreadable
   * state file falls back to the copy kept in memory by this host run.
   *
   * @param from_file Values read from the state file; no value when there is no file.
   * @param in_memory Values this host run saved.
   * @return Values to restore, or no value when nothing waits to be restored.
   */
  inline std::optional<saved_t> pending_originals(const std::optional<saved_t> &from_file, const std::optional<saved_t> &in_memory) {
    if (from_file && !from_file->empty()) {
      return from_file;
    }
    if (in_memory && !in_memory->empty()) {
      return in_memory;
    }
    return std::nullopt;
  }

  /**
   * @brief Combine fresh helper output with originals still waiting to be restored.
   *
   * Values already pending were read before PLANK changed them; values the
   * helper reads now may be PLANK's own suppressed ones (left by a host that
   * died), so the pending ones are kept wherever they exist.
   *
   * @param pending Originals still waiting to be restored.
   * @param fresh Values the helper just reported.
   * @param account Console account the result belongs to.
   * @return Values to save.
   */
  inline saved_t keep_first_originals(const std::optional<saved_t> &pending, saved_t fresh, std::string account) {
    fresh.account = std::move(account);
    if (pending) {
      if (pending->pen_visualization) {
        fresh.pen_visualization = pending->pen_visualization;
      }
      if (pending->gesture_visualization) {
        fresh.gesture_visualization = pending->gesture_visualization;
      }
    }
    return fresh;
  }


  /**
   * @brief What the host should do after a stream starts or ends.
   */
  enum class action_e {
    none,  ///< Leave the settings as they are.
    suppress,  ///< Save the user's values and turn pen feedback off.
    restore,  ///< Put the saved values back.
  };

  /**
   * @brief Follows controlling streams and says when to suppress or restore.
   *
   * Feedback goes off when a controlling stream with a pen starts and comes
   * back when the last controlling stream ends. Shared screen viewers never
   * change it: they do not own the workstation's input.
   */
  class tracker_t {
  public:
    /**
     * @brief A stream finished starting.
     *
     * @param role Controller or viewer.
     * @param has_pen Whether the stream created a virtual pen device.
     * @param enabled Whether pen_feedback_suppression is on.
     * @return suppress the first time feedback should go off.
     */
    action_e stream_started(const shared_screen::role_e role, const bool has_pen, const bool enabled) {
      if (role != shared_screen::role_e::controller) {
        return action_e::none;
      }
      ++controllers_;
      if (!has_pen || !enabled || suppressing_) {
        return action_e::none;
      }
      suppressing_ = true;
      return action_e::suppress;
    }

    /**
     * @brief A stream ended.
     *
     * @param role Controller or viewer.
     * @return restore when the last controlling stream ended while feedback was off.
     */
    action_e stream_ended(const shared_screen::role_e role) {
      if (role != shared_screen::role_e::controller) {
        return action_e::none;
      }
      if (controllers_ > 0) {
        --controllers_;
      }
      if (controllers_ != 0 || !suppressing_) {
        return action_e::none;
      }
      suppressing_ = false;
      return action_e::restore;
    }

    /**
     * @brief Whether pen feedback should currently be off.
     *
     * @return True between a suppress and the matching restore.
     */
    bool suppressing() const {
      return suppressing_;
    }

    /**
     * @brief Controlling streams currently running.
     *
     * @return Number of controllers started and not yet ended.
     */
    unsigned controllers() const {
      return controllers_;
    }

  private:
    unsigned controllers_ {};  ///< Controlling streams started and not yet ended.
    bool suppressing_ {};  ///< Whether feedback has been turned off.
  };
}  // namespace plank::pen_feedback
