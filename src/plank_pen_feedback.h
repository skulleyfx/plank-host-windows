/**
 * @file src/plank_pen_feedback.h
 * @brief Pure logic for turning Windows pen feedback off during a PLANK stream.
 *
 * The workstation sees PLANK's virtual pen as a real digitizer, so Windows Ink
 * draws a ripple on every pen tap and the press-and-hold ring on the artist's
 * desktop. While a controlling stream with a pen is live the host turns that
 * feedback off for the console user and puts the user's own values back when
 * the last controlling stream ends.
 *
 * This file decides when to do that and how the saved values are written down,
 * both for the helper that runs in the user's session and for the state file
 * that survives a host crash. Nothing here touches Windows, so it is
 * unit-testable; the Windows wiring lives in src/session/pen_feedback_win32.cpp.
 */
#pragma once

// standard includes
#include <charconv>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// local includes
#include "src/plank_shared_screen.h"

namespace plank::pen_feedback {
  /// SPI_SETPENVISUALIZATION value that hides every pen gesture visual.
  constexpr std::uint32_t pen_visualization_off = 0;

  /// Wisp SysEventParameters HoldMode value that disables pen press-and-hold.
  constexpr std::uint32_t hold_mode_off = 3;

  /// Key of the console account the values belong to.
  constexpr std::string_view account_key = "account";
  /// Key of the saved SPI_GETPENVISUALIZATION value.
  constexpr std::string_view pen_visualization_key = "pen_visualization";
  /// Key of the saved HoldMode value.
  constexpr std::string_view hold_mode_key = "hold_mode";
  /// HoldMode value meaning the registry value did not exist before.
  constexpr std::string_view absent_value = "absent";

  /**
   * @brief The user's own settings, recorded before PLANK changed them.
   *
   * Only settings PLANK actually changed are present, so a restore touches
   * nothing else.
   */
  struct saved_t {
    std::string account;  ///< DOMAIN\\user signed in at the console; empty in helper output.
    std::optional<std::uint32_t> pen_visualization;  ///< Old SPI pen visualization flags.
    bool hold_mode_saved {};  ///< Whether HoldMode was changed and must be put back.
    std::optional<std::uint32_t> hold_mode;  ///< Old HoldMode; no value when it did not exist.

    /**
     * @brief Whether there is nothing to put back.
     *
     * @return True when no setting was changed.
     */
    bool empty() const {
      return !pen_visualization && !hold_mode_saved;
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
   * @brief Write saved values as key=value lines.
   *
   * @param saved Values to write.
   * @return One line per present value; an account with a line break is left out.
   */
  inline std::string format_saved(const saved_t &saved) {
    std::string text;
    if (!saved.account.empty() && saved.account.find_first_of("\r\n") == std::string::npos) {
      text.append(account_key).append("=").append(saved.account).append("\n");
    }
    if (saved.pen_visualization) {
      text.append(pen_visualization_key).append("=").append(std::to_string(*saved.pen_visualization)).append("\n");
    }
    if (saved.hold_mode_saved) {
      text.append(hold_mode_key).append("=");
      if (saved.hold_mode) {
        text.append(std::to_string(*saved.hold_mode));
      } else {
        text.append(absent_value);
      }
      text.append("\n");
    }
    return text;
  }

  /**
   * @brief Read key=value lines written by format_saved().
   *
   * Unknown keys and malformed values are ignored, so a damaged line never
   * puts a made-up value into the user's settings.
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
      } else if (key == hold_mode_key) {
        if (value == absent_value) {
          saved.hold_mode_saved = true;
          saved.hold_mode.reset();
        } else if (const auto number = detail::parse_uint(value)) {
          saved.hold_mode_saved = true;
          saved.hold_mode = number;
        }
      }
    }
    return saved;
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
