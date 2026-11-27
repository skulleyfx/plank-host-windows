/**
 * @file src/platform/windows/input.cpp
 * @brief Definitions for input handling on Windows.
 */
#ifndef DOXYGEN
  #define WINVER 0x0A00
#endif
#ifdef DOXYGEN
  /**
   * @def CALLBACK
   * @brief Windows callback calling convention marker.
   */
  #define CALLBACK
#endif

// platform includes
#include <Windows.h>

// standard includes
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <numbers>
#include <thread>
#include <vector>

// local includes
#include "misc.h"
#include "src/config.h"
#include "src/globals.h"
#include "src/logging.h"
#include "src/thread_pool.h"
#include "src/platform/common.h"
#include "src/platform/virtualhid_input.h"

namespace platf {
  using namespace std::literals;

  /**
   * @brief Global virtual input device handles shared by clients.
   */
  struct input_raw_t {
    virtualhid::input_context_t virtualhid;  ///< libvirtualhid input context.
  };

  input_t input() {
    return input_t {new input_raw_t {}};
  }



  virtualhid::input_context_t &virtualhid::get_input_context(input_t &input) {
    return input->virtualhid;
  }

  std::optional<util::point_t> get_mouse_loc(input_t & /*input*/) {
    POINT p;
    if (!GetCursorPos(&p)) {
      return std::nullopt;
    }

    return util::point_t {
      (double) p.x,
      (double) p.y
    };
  }

  namespace {
    /**
     * @brief Win32 synthetic pointer entry points, loaded at run time (Windows 10 1809 and later).
     */
    struct synthetic_pointer_api_t {
      decltype(CreateSyntheticPointerDevice) *create {};  ///< CreateSyntheticPointerDevice.
      decltype(InjectSyntheticPointerInput) *inject {};  ///< InjectSyntheticPointerInput.
      decltype(DestroySyntheticPointerDevice) *destroy {};  ///< DestroySyntheticPointerDevice.

      /**
       * @brief Whether every entry point exists on this Windows.
       */
      bool available() const {
        return create && inject && destroy;
      }
    };

    const synthetic_pointer_api_t &synthetic_pointer_api() {
      static const synthetic_pointer_api_t api = [] {
        synthetic_pointer_api_t loaded;
        const auto user32 = GetModuleHandleA("user32.dll");
        if (user32) {
          loaded.create = reinterpret_cast<decltype(CreateSyntheticPointerDevice) *>(GetProcAddress(user32, "CreateSyntheticPointerDevice"));
          loaded.inject = reinterpret_cast<decltype(InjectSyntheticPointerInput) *>(GetProcAddress(user32, "InjectSyntheticPointerInput"));
          loaded.destroy = reinterpret_cast<decltype(DestroySyntheticPointerDevice) *>(GetProcAddress(user32, "DestroySyntheticPointerDevice"));
        }
        return loaded;
      }();
      return api;
    }

    // Active pointer interactions sent via InjectSyntheticPointerInput() are cancelled by
    // Windows if not repeated within about a second, so the current state is refreshed.
    constexpr auto pen_repeat_interval = 50ms;  ///< How often the pen state is re-injected.

    // moonlight-common-c LI_PEN_BUTTON_* (Limelight.h).
    constexpr std::uint8_t plank_pen_button_primary = 0x01;  ///< Lower side button.
    constexpr std::uint8_t plank_pen_button_secondary = 0x02;  ///< Upper side button.

    /**
     * @brief Make this thread per-monitor DPI aware (once).
     *
     * The synthetic pen takes physical pixels. The process asks for
     * per-monitor awareness when the display code starts, but a thread can
     * carry its own context; pin the pen thread so a scaled monitor never
     * shrinks or shifts where the pen lands.
     *
     * @return The awareness the thread had before (DPI_AWARENESS value, -1 unknown).
     */
    int ensure_pen_thread_dpi_aware() {
      static thread_local int before = -2;
      if (before != -2) {
        return before;
      }
      before = -1;
      const auto user32 = GetModuleHandleA("user32.dll");
      if (!user32) {
        return before;
      }
      using get_ctx_t = DPI_AWARENESS_CONTEXT(WINAPI *)();
      using get_awareness_t = DPI_AWARENESS(WINAPI *)(DPI_AWARENESS_CONTEXT);
      using set_ctx_t = DPI_AWARENESS_CONTEXT(WINAPI *)(DPI_AWARENESS_CONTEXT);
      const auto get_ctx = reinterpret_cast<get_ctx_t>(GetProcAddress(user32, "GetThreadDpiAwarenessContext"));
      const auto get_awareness = reinterpret_cast<get_awareness_t>(GetProcAddress(user32, "GetAwarenessFromDpiAwarenessContext"));
      const auto set_ctx = reinterpret_cast<set_ctx_t>(GetProcAddress(user32, "SetThreadDpiAwarenessContext"));
      if (get_ctx && get_awareness) {
        before = static_cast<int>(get_awareness(get_ctx()));
      }
      if (set_ctx) {
        set_ctx(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
      }
      return before;
    }

    // The client only sends pen packets when something changes, so a pen held
    // still on the tablet goes quiet. While the tip is down that is a held
    // stroke or drag (Nuke, Flame) and must keep going; the client's "up" is
    // delivered reliably and a disconnect releases the pen (input::reset), so
    // this is only a last-resort backstop.
    constexpr auto pen_contact_idle_release = 10min;  ///< Silence after which a pressed pen is released.

    // A hovering pen that goes quiet is usually lying on the tablet while the
    // artist uses the mouse. Re-injecting its position would drag the cursor
    // back to the pen every 50 ms, so a quiet hover ends after a short while;
    // the next movement brings the pen back in range.
    constexpr auto pen_hover_idle_release = 500ms;  ///< Silence after which a hovering pen leaves range.

    // Windows does not always move its pointer with a hovering synthetic pen
    // (seen on artist workstations mid-screen, not only over the taskbar):
    // the pointer stays put while the pen moves on. The cursor shape the
    // client draws at the pen is then the one under the stale pointer (a hand
    // over a link), and a side-button right-click lands there too.
    constexpr LONG pen_pointer_follow_tolerance = 2;  ///< Pixels the pointer may differ from a hovering pen before it is moved there.
    std::atomic<unsigned> pen_pointer_follow_count {0};  ///< Times the pointer was moved to a hovering pen (for the pen diag line).

    /**
     * @brief Whether the pointer is too far from where the hovering pen was injected.
     *
     * @param cursor Where Windows' pointer is (physical pixels).
     * @param pen Where the pen was injected (physical pixels).
     * @return True if either axis differs by more than pen_pointer_follow_tolerance.
     */
    bool pointer_lags_pen(const POINT &cursor, const POINT &pen) {
      return std::abs(cursor.x - pen.x) > pen_pointer_follow_tolerance ||
             std::abs(cursor.y - pen.y) > pen_pointer_follow_tolerance;
    }

    /**
     * @brief Whether Windows left its pointer behind the previous hover injection.
     *
     * Injection is handled asynchronously, so the pointer is checked against
     * the PREVIOUS hover position (before the new one is injected), not the
     * one just sent: a healthy pointer has caught up with that by now, a stuck
     * one has not. Read on the per-monitor DPI aware pen thread, so both are
     * physical pixels.
     *
     * @param last_hover_pixel Where the pen was last injected while hovering.
     * @return True if the pointer is more than the tolerance away from it.
     */
    bool pointer_left_behind(const POINT &last_hover_pixel) {
      POINT cursor {};
      return GetCursorPos(&cursor) && pointer_lags_pen(cursor, last_hover_pixel);
    }

    /**
     * @brief Move Windows' pointer to a hovering pen it did not follow.
     *
     * Only for hover (never with the tip down, where a pointer jump would
     * disturb a stroke), and only on a client pen event, never from the
     * repeat task, so a pen left lying on the tablet cannot pull the mouse.
     *
     * @param pen_pixel Where the pen was injected.
     */
    void follow_pen_with_pointer(const POINT &pen_pixel) {
      if (SetCursorPos(pen_pixel.x, pen_pixel.y)) {
        pen_pointer_follow_count.fetch_add(1, std::memory_order_relaxed);
      } else {
        static std::atomic<int> failures {0};
        if (failures.fetch_add(1, std::memory_order_relaxed) < 3) {
          BOOST_LOG(warning) << "PLANK pen: could not move the pointer to the hovering pen: "sv << GetLastError();
        }
      }
    }

    // These are edge-triggered pointer state flags that are cleared after each injection.
    constexpr auto edge_triggered_pointer_flags = POINTER_FLAG_DOWN | POINTER_FLAG_UP | POINTER_FLAG_CANCELED | POINTER_FLAG_UPDATE;

    /**
     * @brief One client's Windows synthetic pen.
     *
     * Shared with the repeat task, which can outlive the client's input context
     * for one run, so it is held by shared_ptr. Everything is guarded by mutex.
     */
    struct synthetic_pen_t {
      std::mutex mutex;  ///< Guards every member below.
      HSYNTHETICPOINTERDEVICE device {};  ///< Synthetic pen device; null until the first pen event.
      POINTER_TYPE_INFO info {};  ///< Current pen state.
      thread_pool_util::ThreadPool::task_id_t repeat_task {};  ///< Pending repeat task.
      std::uint64_t generation {};  ///< Bumped on every event so a stale repeat task stops.
      std::chrono::steady_clock::time_point last_event {};  ///< When the client last sent a pen event.
    };

    /**
     * @brief Whether the pen is in range or in contact.
     */
    bool pen_active(const synthetic_pen_t &pen) {
      return (pen.info.penInfo.pointerInfo.pointerFlags & (POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT)) != 0;
    }

    /**
     * @brief Inject the current pen state, following the input desktop if it changed.
     *
     * The service runs as SYSTEM, so after a switch to or from the UAC or lock
     * screen the thread must join the new input desktop (syncThreadDesktop)
     * before Windows accepts the input. If that is not enough, the device is
     * recreated once. Holds pen.mutex.
     *
     * @return true if Windows accepted the input.
     */
    bool inject_pen_locked(synthetic_pen_t &pen) {
      const auto &api = synthetic_pointer_api();
      if (api.inject(pen.device, &pen.info, 1)) {
        return true;
      }
      const auto first_error = GetLastError();

      syncThreadDesktop();
      if (api.inject(pen.device, &pen.info, 1)) {
        return true;
      }

      // The device belongs to the desktop it was created on in some cases; make a new one.
      api.destroy(pen.device);
      pen.device = api.create(PT_PEN, 1, POINTER_FEEDBACK_NONE);
      if (pen.device && api.inject(pen.device, &pen.info, 1)) {
        BOOST_LOG(info) << "Recreated the virtual pen input device after the input desktop changed"sv;
        return true;
      }
      SetLastError(first_error);
      return false;
    }

    /**
     * @brief Stop refreshing the pen. Holds pen.mutex.
     */
    void stop_pen_repeat_locked(synthetic_pen_t &pen) {
      ++pen.generation;
      if (pen.repeat_task) {
        task_pool.cancel(pen.repeat_task);
        pen.repeat_task = nullptr;
      }
    }

    /**
     * @brief Lift and cancel whatever the pen is doing, optionally destroying its device. Holds pen.mutex.
     *
     * Used for cancel, session end and when the pen goes quiet. Windows is told
     * the tip came up (if it was down) and the interaction was cancelled, so
     * neither the tip nor the barrel button can stay held.
     */
    void release_pen_locked(synthetic_pen_t &pen, const bool destroy_device) {
      stop_pen_repeat_locked(pen);
      if (!pen.device) {
        return;
      }

      auto &pointer = pen.info.penInfo.pointerInfo;
      if (pen_active(pen)) {
        pointer.pointerFlags &= ~POINTER_FLAG_NEW;
        pointer.pointerFlags |= (pointer.pointerFlags & POINTER_FLAG_INCONTACT) ? POINTER_FLAG_UP : POINTER_FLAG_UPDATE;
        pointer.pointerFlags &= ~(POINTER_FLAG_INCONTACT | POINTER_FLAG_INRANGE | POINTER_FLAG_DOWN);
        pointer.pointerFlags |= POINTER_FLAG_CANCELED;
        pen.info.penInfo.penFlags = PEN_FLAG_NONE;
        pen.info.penInfo.penMask = PEN_MASK_NONE;
        pen.info.penInfo.pressure = 0;
        if (!inject_pen_locked(pen)) {
          BOOST_LOG(warning) << "Failed to cancel virtual pen input: "sv << GetLastError();
        }
      }
      pen.info = {};

      if (destroy_device) {
        synthetic_pointer_api().destroy(pen.device);
        pen.device = nullptr;
      }
    }

    /**
     * @brief Refresh the pen state so Windows doesn't time the interaction out.
     *
     * @param pen The client's pen.
     * @param generation The generation this task was queued for; a later event supersedes it.
     */
    void repeat_pen(std::shared_ptr<synthetic_pen_t> pen, const std::uint64_t generation) {
      std::lock_guard lock {pen->mutex};
      if (pen->generation != generation || !pen->device || !pen_active(*pen)) {
        return;
      }

      // A held barrel button counts as pressed too: lifting it would end a drag.
      const bool pressed = (pen->info.penInfo.pointerInfo.pointerFlags & POINTER_FLAG_INCONTACT) != 0 ||
                           (pen->info.penInfo.penFlags & PEN_FLAG_BARREL) != 0;
      const auto quiet = std::chrono::steady_clock::now() - pen->last_event;
      if (pressed && quiet > pen_contact_idle_release) {
        BOOST_LOG(warning) << "Virtual pen has been pressed with no input for 10 minutes; lifting it"sv;
        release_pen_locked(*pen, false);
        return;
      }
      if (!pressed && quiet > pen_hover_idle_release) {
        // Not worth a log line: this happens every time the pen stops hovering.
        release_pen_locked(*pen, false);
        return;
      }

      if (!inject_pen_locked(*pen)) {
        BOOST_LOG(warning) << "Failed to refresh virtual pen input: "sv << GetLastError();
      }
      pen->repeat_task = task_pool.pushDelayed(repeat_pen, pen_repeat_interval, pen, generation).task_id;
    }

    /**
     * @brief Fill in the pointer flags and desktop position for a pen event.
     *
     * The position is in absolute virtual-desktop pixels: the streamed
     * monitor's offset (which the display code keeps relative to the top left
     * of the virtual desktop, as the absolute mouse expects) plus the
     * normalized position scaled to the monitor, shifted by the virtual desktop
     * origin because Windows wants screen coordinates, which can be negative.
     */
    void populate_pen_pointer_info(POINTER_INFO &pointer, const touch_port_t &touch_port, const std::uint8_t event_type, const float x, const float y) {
      const auto place = [&]() {
        const auto max_x = std::max(touch_port.width - 1, 0);
        const auto max_y = std::max(touch_port.height - 1, 0);
        pointer.ptPixelLocation.x = GetSystemMetrics(SM_XVIRTUALSCREEN) + touch_port.offset_x +
                                    std::clamp<LONG>(std::lround(std::clamp(x, 0.0F, 1.0F) * static_cast<float>(touch_port.width)), 0, max_x);
        pointer.ptPixelLocation.y = GetSystemMetrics(SM_YVIRTUALSCREEN) + touch_port.offset_y +
                                    std::clamp<LONG>(std::lround(std::clamp(y, 0.0F, 1.0F) * static_cast<float>(touch_port.height)), 0, max_y);
      };

      switch (event_type) {
        case LI_TOUCH_EVENT_HOVER:
          pointer.pointerFlags &= ~POINTER_FLAG_INCONTACT;
          pointer.pointerFlags |= POINTER_FLAG_INRANGE | POINTER_FLAG_UPDATE;
          place();
          break;
        case LI_TOUCH_EVENT_DOWN:
          pointer.pointerFlags |= POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_DOWN;
          place();
          break;
        case LI_TOUCH_EVENT_UP:
          // We expect another hover if the pen stays in range
          pointer.pointerFlags &= ~(POINTER_FLAG_INCONTACT | POINTER_FLAG_INRANGE);
          pointer.pointerFlags |= POINTER_FLAG_UP;
          break;
        case LI_TOUCH_EVENT_MOVE:
          pointer.pointerFlags |= POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_UPDATE;
          place();
          break;
        case LI_TOUCH_EVENT_HOVER_LEAVE:
          pointer.pointerFlags &= ~(POINTER_FLAG_INCONTACT | POINTER_FLAG_INRANGE);
          pointer.pointerFlags |= POINTER_FLAG_UPDATE;
          break;
#ifdef LI_TOUCH_EVENT_BUTTON_ONLY
        case LI_TOUCH_EVENT_BUTTON_ONLY:
          // Buttons can only change while the pen is in range
          if (pointer.pointerFlags != POINTER_FLAG_NONE) {
            pointer.pointerFlags |= POINTER_FLAG_UPDATE;
          }
          break;
#endif
        default:
          BOOST_LOG(warning) << "Unknown pen event: "sv << static_cast<std::uint32_t>(event_type);
          break;
      }
    }
  }  // namespace

  /**
   * @brief Per-client input state. Pen goes through the Win32 synthetic pointer API.
   *
   * The libvirtualhid pen tablet is not used on Windows: Windows maps a HID
   * digitizer to a display of its own choosing and ignores the streamed
   * monitor's position, while synthetic pointer input is placed in absolute
   * desktop pixels, the same space as the absolute mouse.
   */
  struct client_input_raw_t: public client_input_t {
    /**
     * @brief Create per-client raw input state.
     *
     * @param input Platform input backend that receives the event.
     */
    explicit client_input_raw_t(input_t &input):
        virtualhid {input->virtualhid},
        mouse {input->virtualhid},
        pen {std::make_shared<synthetic_pen_t>()} {}

    ~client_input_raw_t() override {
      {
        // The shared mouse may already be gone at shutdown; a disconnect
        // released the buttons earlier (input::reset sends CANCEL_ALL).
        std::lock_guard lock {pen->mutex};
        pen_mouse_buttons = 0;
      }
      set_pen_enabled(false);
    }

    /**
     * @brief Allow or remove the synthetic pen; removing lifts and cancels it first.
     */
    void set_pen_enabled(const bool enabled) {
      std::lock_guard lock {pen->mutex};
      pen_enabled = enabled;
      if (!enabled) {
        release_pen_buttons_locked();
        release_pen_locked(*pen, true);
      }
    }

    /**
     * @brief Send the pen's side buttons as mouse buttons. Holds pen->mutex.
     *
     * Windows' synthetic pen has a single barrel button, and Windows only acts
     * on it with the tip down, so a hovering side-button press did nothing.
     * The Wacom driver (and so DCV) turns the side buttons into mouse clicks
     * at the pointer: the lower one right-click, the upper one middle-click.
     * The pen was injected first, so the pointer is already where the pen is.
     */
    void sync_pen_buttons_locked(const std::uint8_t wanted) {
      static constexpr std::pair<std::uint8_t, int> map[] = {
        {plank_pen_button_primary, BUTTON_RIGHT},
        {plank_pen_button_secondary, BUTTON_MIDDLE},
      };
      for (const auto &[bit, button] : map) {
        const bool want = (wanted & bit) != 0;
        const bool have = (pen_mouse_buttons & bit) != 0;
        if (want != have) {
          virtualhid::button_mouse(mouse, button, !want);
          pen_mouse_buttons ^= bit;
        }
      }
    }

    void release_pen_buttons_locked() {
      sync_pen_buttons_locked(0);
    }

    virtualhid::client_context_t virtualhid;  ///< libvirtualhid client context (no pen tablet on Windows).
    virtualhid::input_context_t &mouse;  ///< Shared virtual mouse, for the pen's side buttons.
    std::uint8_t pen_mouse_buttons {};  ///< Side buttons currently held as mouse buttons. Guarded by pen->mutex.
    std::shared_ptr<synthetic_pen_t> pen;  ///< Windows synthetic pen state, shared with its repeat task.
    bool pen_enabled {true};  ///< Whether the synthetic pen accepts events. Guarded by pen->mutex.
  };

  /**
   * @brief Allocates a context to store per-client input data.
   * @param input The global input context.
   * @return A unique pointer to a per-client input data context.
   */
  std::unique_ptr<client_input_t> allocate_client_input_context(input_t &input) {
    return std::make_unique<client_input_raw_t>(input);
  }

  virtualhid::client_context_t &virtualhid::get_client_context(client_input_t *input) {
    return static_cast<client_input_raw_t *>(input)->virtualhid;
  }

  void set_normalized_pen_enabled(client_input_t *input, const bool enabled) {
    if (input) {
      static_cast<client_input_raw_t *>(input)->set_pen_enabled(enabled);
    }
  }

  bool normalized_pen_enabled(client_input_t *input) {
    if (!input || !synthetic_pointer_api().available()) {
      return false;
    }
    auto &pen = *static_cast<client_input_raw_t *>(input)->pen;
    // pen_enabled is guarded by the same mutex as the pen state.
    std::lock_guard lock {pen.mutex};
    return static_cast<client_input_raw_t *>(input)->pen_enabled;
  }

  void pen_update(client_input_t *input, const touch_port_t &touch_port, const pen_input_t &pen_event) {
    const auto &api = synthetic_pointer_api();
    if (!input) {
      static std::atomic<int> no_input_count {0};
      if (no_input_count.fetch_add(1, std::memory_order_relaxed) < 3) {
        BOOST_LOG(info) << "PLANK pen diag: dropped: no per-client input context"sv;
      }
      return;
    }
    if (!api.available()) {
      if (pen_event.eventType != LI_TOUCH_EVENT_CANCEL_ALL) {
        BOOST_LOG(warning) << "Pen input requires Windows 10 1809 or later"sv;
      }
      return;
    }

    auto *raw = static_cast<client_input_raw_t *>(input);
    const auto pen = raw->pen;  // keep alive for the repeat task below
    std::lock_guard lock {pen->mutex};
    if (!raw->pen_enabled) {
      static std::atomic<int> disabled_count {0};
      if (disabled_count.fetch_add(1, std::memory_order_relaxed) < 3) {
        BOOST_LOG(info) << "PLANK pen diag: dropped: the synthetic pen is disabled for this client"sv;
      }
      return;
    }

    // A cancel for a pen that never existed has nothing to cancel.
    if (pen_event.eventType == LI_TOUCH_EVENT_CANCEL_ALL) {
      raw->release_pen_buttons_locked();
      release_pen_locked(*pen, false);
      return;
    }

    const int dpi_awareness_before = ensure_pen_thread_dpi_aware();

    if (!pen->device) {
      BOOST_LOG(info) << "Creating virtual pen input device"sv;
      pen->device = api.create(PT_PEN, 1, POINTER_FEEDBACK_NONE);
      if (!pen->device) {
        // A SYSTEM service may need to join the input desktop before Windows allows this.
        syncThreadDesktop();
        pen->device = api.create(PT_PEN, 1, POINTER_FEEDBACK_NONE);
      }
      if (!pen->device) {
        BOOST_LOG(warning) << "Failed to create virtual pen device: "sv << GetLastError();
        return;
      }
    }

    stop_pen_repeat_locked(*pen);
    pen->last_event = std::chrono::steady_clock::now();

    auto &state = pen->info;
    state.type = PT_PEN;
    auto &pen_info = state.penInfo;
    auto &pointer = pen_info.pointerInfo;
    pointer.pointerType = PT_PEN;
    pointer.pointerId = 0;

    // Keep the stream of events well formed even if the client dropped one:
    // a move or down for a tip that isn't down, or a second down, would be rejected.
    auto event_type = pen_event.eventType;
    const bool was_in_contact = (pointer.pointerFlags & POINTER_FLAG_INCONTACT) != 0;
    if (event_type == LI_TOUCH_EVENT_MOVE && !was_in_contact) {
      event_type = LI_TOUCH_EVENT_DOWN;
    } else if (event_type == LI_TOUCH_EVENT_DOWN && was_in_contact) {
      event_type = LI_TOUCH_EVENT_MOVE;
    } else if (event_type == LI_TOUCH_EVENT_UP && !was_in_contact) {
      // Nothing to lift. Stay in range if we were.
      event_type = pointer.pointerFlags & POINTER_FLAG_INRANGE ? LI_TOUCH_EVENT_HOVER : LI_TOUCH_EVENT_HOVER_LEAVE;
    }
#ifdef LI_TOUCH_EVENT_BUTTON_ONLY
    else if (event_type == LI_TOUCH_EVENT_BUTTON_ONLY && pointer.pointerFlags == POINTER_FLAG_NONE) {
      // Windows only takes buttons from a pen in range. A still, hovering pen
      // has been taken out of range (pen_hover_idle_release), but the client
      // only sends buttons while the pen is in proximity and includes its
      // position, so bring it back in range there with the button.
      event_type = LI_TOUCH_EVENT_HOVER;
    }
#endif

    if (event_type == LI_TOUCH_EVENT_HOVER_LEAVE && pointer.pointerFlags == POINTER_FLAG_NONE) {
      // Already out of range (for example after a quiet hover); Windows would reject the update.
      raw->release_pen_buttons_locked();
      return;
    }

    if (event_type == LI_TOUCH_EVENT_CANCEL) {
      // Lift (if down) and cancel, but keep the device for the next stroke.
      raw->release_pen_buttons_locked();
      release_pen_locked(*pen, false);
      return;
    }

    // Did Windows follow the previous hover? Checked before this event is
    // injected (see pointer_left_behind); only meaningful if the pen was
    // already hovering in range.
    const bool was_hovering = (pointer.pointerFlags & POINTER_FLAG_INRANGE) && !was_in_contact;
    const bool pointer_stuck = was_hovering && pointer_left_behind(pointer.ptPixelLocation);

    populate_pen_pointer_info(pointer, touch_port, event_type, pen_event.x, pen_event.y);

    // Hovering, the two side buttons become mouse clicks (after the
    // injection below), as the Wacom driver does. With the tip down they stay
    // Windows' barrel button (barrel-drag, Ink apps), unless a side button
    // already holds a mouse button from the hover. A third button is always
    // the barrel.
    const std::uint8_t side_buttons = pen_event.penButtons & (plank_pen_button_primary | plank_pen_button_secondary);
    const bool in_contact = (pointer.pointerFlags & POINTER_FLAG_INCONTACT) != 0;
    const std::uint8_t barrel_buttons = in_contact ?
                                          (raw->pen_mouse_buttons ? std::uint8_t(pen_event.penButtons & ~side_buttons) : pen_event.penButtons) :
                                          std::uint8_t(pen_event.penButtons & ~side_buttons);
    if (barrel_buttons && (pointer.pointerFlags & POINTER_FLAG_INRANGE)) {
      pen_info.penFlags |= PEN_FLAG_BARREL;
    } else {
      pen_info.penFlags &= ~PEN_FLAG_BARREL;
    }

    switch (pen_event.toolType) {
      default:
      case LI_TOOL_TYPE_PEN:
        pen_info.penFlags &= ~(PEN_FLAG_ERASER | PEN_FLAG_INVERTED);
        break;
      case LI_TOOL_TYPE_ERASER:
        // As a real digitizer reports it: inverted whenever the eraser end
        // is in range, eraser only while it touches. ERASER alone was never
        // seen as an eraser by Windows apps.
        pen_info.penFlags |= PEN_FLAG_INVERTED;
        if (in_contact) {
          pen_info.penFlags |= PEN_FLAG_ERASER;
        } else {
          pen_info.penFlags &= ~PEN_FLAG_ERASER;
        }
        break;
      case LI_TOOL_TYPE_UNKNOWN:
        // Leave tool flags alone
        break;
    }

    pen_info.penMask = PEN_MASK_NONE;

    // Windows doesn't support hover distance, so only pass pressure when the pen is in contact
    if ((pointer.pointerFlags & POINTER_FLAG_INCONTACT) && pen_event.pressureOrDistance != 0.0F) {
      pen_info.penMask |= PEN_MASK_PRESSURE;

      // Convert the 0.0f..1.0f float to the 0..1024 range that Windows uses
      pen_info.pressure = static_cast<UINT32>(std::clamp(pen_event.pressureOrDistance, 0.0F, 1.0F) * 1024.0F);
    } else {
      pen_info.pressure = 0;
    }

    if (pen_event.rotation != LI_ROT_UNKNOWN) {
      pen_info.penMask |= PEN_MASK_ROTATION;
      pen_info.rotation = pen_event.rotation % 360;
    } else {
      pen_info.rotation = 0;
    }

    // We require rotation and tilt to perform the conversion to X and Y tilt angles
    if (pen_event.tilt != LI_TILT_UNKNOWN && pen_event.rotation != LI_ROT_UNKNOWN) {
      const auto rotation_rads = static_cast<float>(pen_event.rotation % 360) * (std::numbers::pi_v<float> / 180.0F);
      const auto tilt_rads = static_cast<float>(pen_event.tilt) * (std::numbers::pi_v<float> / 180.0F);
      const auto r = std::sin(tilt_rads);
      const auto z = std::cos(tilt_rads);

      // Convert polar coordinates into X and Y tilt angles
      pen_info.penMask |= PEN_MASK_TILT_X | PEN_MASK_TILT_Y;
      pen_info.tiltX = static_cast<INT32>(std::atan2(std::sin(-rotation_rads) * r, z) * 180.0F / std::numbers::pi_v<float>);
      pen_info.tiltY = static_cast<INT32>(std::atan2(std::cos(-rotation_rads) * r, z) * 180.0F / std::numbers::pi_v<float>);
    } else {
      pen_info.tiltX = 0;
      pen_info.tiltY = 0;
    }

    if (!inject_pen_locked(*pen)) {
      BOOST_LOG(warning) << "Failed to inject virtual pen input: "sv << GetLastError();
      if (event_type == LI_TOUCH_EVENT_HOVER_LEAVE) {
        raw->release_pen_buttons_locked();
      }
      pointer.pointerFlags &= ~edge_triggered_pointer_flags;
      if (event_type == LI_TOUCH_EVENT_DOWN) {
        // Windows never saw the tip go down, so the next move must press it
        // again (it becomes a down) rather than update a stroke that never began.
        pointer.pointerFlags &= ~POINTER_FLAG_INCONTACT;
      }
      return;
    }

    // Hovering: if Windows left its pointer behind, put it under the pen, so
    // the cursor shape is the one at the pen and a side-button click (below)
    // lands where the pen is.
    if (pointer_stuck && !in_contact && event_type != LI_TOUCH_EVENT_HOVER_LEAVE) {
      follow_pen_with_pointer(pointer.ptPixelLocation);
    }

    // A tip lift (UP) leaves the pen near the tablet: keep held buttons. Only
    // leaving range (or cancel, handled above) releases them; with the tip
    // down nothing changes, the barrel carries the buttons instead.
    if (event_type == LI_TOUCH_EVENT_HOVER_LEAVE) {
      raw->release_pen_buttons_locked();
    } else if (!in_contact && event_type != LI_TOUCH_EVENT_UP) {
      raw->sync_pen_buttons_locked(side_buttons);
    }

    // PLANK pen diag: where the pen was told to go and where the pointer is,
    // once a second while the pen is used, to tell a client mapping fault
    // (input never reaches the edge) from a host one (pixels wrong).
    {
      static std::chrono::steady_clock::time_point last_diag {};
      const auto now = std::chrono::steady_clock::now();
      if (now - last_diag >= 1s) {
        last_diag = now;
        POINT cursor {};
        GetCursorPos(&cursor);
        BOOST_LOG(info) << "PLANK pen diag: in "sv << pen_event.x << ',' << pen_event.y
                        << " -> pixel "sv << pointer.ptPixelLocation.x << ',' << pointer.ptPixelLocation.y
                        << " (port "sv << touch_port.width << 'x' << touch_port.height << " at "sv << touch_port.offset_x << ',' << touch_port.offset_y
                        << ", desktop "sv << GetSystemMetrics(SM_XVIRTUALSCREEN) << ',' << GetSystemMetrics(SM_YVIRTUALSCREEN)
                        << ' ' << GetSystemMetrics(SM_CXVIRTUALSCREEN) << 'x' << GetSystemMetrics(SM_CYVIRTUALSCREEN)
                        << ", thread dpi awareness was "sv << dpi_awareness_before
                        << ") pointer now "sv << cursor.x << ',' << cursor.y
                        << " buttons 0x"sv << std::hex << static_cast<unsigned>(pen_event.penButtons) << std::dec
                        << " event "sv << static_cast<unsigned>(event_type)
                        << " pointer moved to pen "sv << pen_pointer_follow_count.load(std::memory_order_relaxed) << " times"sv;
      }
    }

    // Clear pointer flags that should only remain set for one frame
    pointer.pointerFlags &= ~edge_triggered_pointer_flags;

    // If the pen is still in range or in contact, refresh it periodically
    if (pointer.pointerFlags != POINTER_FLAG_NONE) {
      pen->repeat_task = task_pool.pushDelayed(repeat_pen, pen_repeat_interval, pen, pen->generation).task_id;
    }
  }


  void freeInput(input_raw_t *input) {
    std::default_delete<input_raw_t> {}(input);
  }


  /**
   * @brief Returns the supported platform capabilities to advertise to the client.
   * @return Capability flags.
   */
  platform_caps::caps_t get_capabilities() {
    platform_caps::caps_t caps = 0;

    // PLANK's product scope excludes gamepad/controller input, so this host
    // must not advertise controller capability to clients (AGENTS.md).

    // Pen goes through the Win32 synthetic pointer API (Windows 10 1809+), not
    // through a libvirtualhid tablet; see client_input_raw_t.
    if (synthetic_pointer_api().available()) {
      caps |= platform_caps::pen_touch;
    } else {
      BOOST_LOG(warning) << "Windows synthetic pointer input is unavailable; not advertising pen support"sv;
    }

    // Pointer shape and position are sampled with GetCursorInfo; see
    // win_cursor_capture() below.
    caps |= platform_caps::local_cursor;

    return caps;
  }

#ifndef CURSOR_SUPPRESSED
  #define CURSOR_SUPPRESSED 0x00000002
#endif

  namespace {
    /**
     * @brief GetCursorInfo on the active input desktop.
     *
     * The login and lock screens run on the Winlogon secure desktop, so the
     * calling thread follows the input desktop before sampling; a thread left
     * on the default desktop is denied access there.
     */
    bool cursor_info_on_input_desktop(CURSORINFO &info) {
      info.cbSize = sizeof(info);
      if (!GetCursorInfo(&info)) {
        syncThreadDesktop();
        if (!GetCursorInfo(&info)) {
          return false;
        }
      }
      // While pen or touch input is in use Windows stops drawing the pointer
      // and reports it suppressed. The client hides its own pointer while the
      // pen is active and draws this one, so keep reporting it as shown.
      if ((info.flags & CURSOR_SUPPRESSED) != 0) {
        // A null cursor is an app hiding the pointer on purpose; keep that hidden.
        info.flags |= CURSOR_SHOWING;
      }
      return true;
    }
  }  // namespace

  bool win_cursor_query(win_cursor_position_t &position) {
    CURSORINFO info {};
    // Leaving the secure desktop does not make GetCursorInfo fail, so also
    // resynchronise periodically rather than only on error.
    static thread_local auto next_sync = std::chrono::steady_clock::time_point {};
    if (std::chrono::steady_clock::now() >= next_sync) {
      next_sync = std::chrono::steady_clock::now() + 500ms;
      syncThreadDesktop();
    }
    if (!cursor_info_on_input_desktop(info)) {
      return false;
    }
    const int origin_x = GetSystemMetrics(SM_XVIRTUALSCREEN);
    const int origin_y = GetSystemMetrics(SM_YVIRTUALSCREEN);
    position.desktop_width = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    position.desktop_height = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    position.x = info.ptScreenPos.x - origin_x;
    position.y = info.ptScreenPos.y - origin_y;
    const bool showing = (info.flags & CURSOR_SHOWING) != 0 && info.hCursor != nullptr;
    position.shape = showing ? reinterpret_cast<std::uintptr_t>(info.hCursor) : 0;
    return position.desktop_width > 0 && position.desktop_height > 0;
  }

  namespace {
    /**
     * @brief Render a cursor onto a solid background into a 32-bpp top-down DIB.
     */
    bool render_cursor(HCURSOR cursor, int width, int height, COLORREF background,
                       std::vector<std::uint8_t> &out) {
      HDC screen = GetDC(nullptr);
      if (!screen) {
        return false;
      }
      HDC dc = CreateCompatibleDC(screen);
      ReleaseDC(nullptr, screen);
      if (!dc) {
        return false;
      }
      BITMAPINFO bmi {};
      bmi.bmiHeader.biSize = sizeof(bmi.bmiHeader);
      bmi.bmiHeader.biWidth = width;
      bmi.bmiHeader.biHeight = -height;  // top-down
      bmi.bmiHeader.biPlanes = 1;
      bmi.bmiHeader.biBitCount = 32;
      bmi.bmiHeader.biCompression = BI_RGB;
      void *bits = nullptr;
      HBITMAP bitmap = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
      if (!bitmap || !bits) {
        DeleteDC(dc);
        return false;
      }
      const auto previous = SelectObject(dc, bitmap);
      RECT rect {0, 0, width, height};
      HBRUSH brush = CreateSolidBrush(background);
      FillRect(dc, &rect, brush);
      DeleteObject(brush);
      const bool drawn = DrawIconEx(dc, 0, 0, cursor, width, height, 0, nullptr, DI_NORMAL) != 0;
      out.assign(static_cast<std::uint8_t *>(bits),
                 static_cast<std::uint8_t *>(bits) + static_cast<std::size_t>(width) * height * 4U);
      SelectObject(dc, previous);
      DeleteObject(bitmap);
      DeleteDC(dc);
      return drawn;
    }
  }  // namespace

  bool win_cursor_capture(win_cursor_image_t &image) {
    CURSORINFO info {};
    if (!cursor_info_on_input_desktop(info)) {
      return false;
    }
    const auto shape = reinterpret_cast<std::uintptr_t>(info.hCursor);
    const bool showing = (info.flags & CURSOR_SHOWING) != 0 && info.hCursor != nullptr;
    if (!showing) {
      // A transparent 1x1 image carries "hidden" on the wire.
      image.pixels.assign(4, 0);
      image.width = image.height = 1;
      image.hotspot_x = image.hotspot_y = 0;
      image.visible = false;
      image.serial = 0;
      return true;
    }

    ICONINFO icon {};
    if (!GetIconInfo(info.hCursor, &icon)) {
      return false;
    }
    BITMAP bitmap {};
    int width = 0;
    int height = 0;
    if (icon.hbmColor && GetObject(icon.hbmColor, sizeof(bitmap), &bitmap)) {
      width = bitmap.bmWidth;
      height = bitmap.bmHeight;
    } else if (icon.hbmMask && GetObject(icon.hbmMask, sizeof(bitmap), &bitmap)) {
      // Monochrome cursors stack the AND and XOR masks vertically.
      width = bitmap.bmWidth;
      height = bitmap.bmHeight / 2;
    }
    if (icon.hbmColor) {
      DeleteObject(icon.hbmColor);
    }
    if (icon.hbmMask) {
      DeleteObject(icon.hbmMask);
    }
    if (width <= 0 || height <= 0) {
      return false;
    }

    // Drawing on black gives premultiplied colour; the black/white difference
    // gives coverage. This handles alpha, masked and monochrome cursors alike.
    std::vector<std::uint8_t> on_black;
    std::vector<std::uint8_t> on_white;
    if (!render_cursor(info.hCursor, width, height, RGB(0, 0, 0), on_black) ||
        !render_cursor(info.hCursor, width, height, RGB(255, 255, 255), on_white)) {
      return false;
    }
    image.pixels.resize(on_black.size());
    for (std::size_t i = 0; i < on_black.size(); i += 4) {
      int coverage = 0;
      for (int c = 0; c < 3; ++c) {
        coverage = std::max(coverage, 255 - (on_white[i + c] - on_black[i + c]));
      }
      const auto alpha = static_cast<std::uint8_t>(std::clamp(coverage, 0, 255));
      for (int c = 0; c < 3; ++c) {
        image.pixels[i + c] = std::min(on_black[i + c], alpha);
      }
      image.pixels[i + 3] = alpha;
    }
    image.width = width;
    image.height = height;
    image.hotspot_x = std::clamp(static_cast<int>(icon.xHotspot), 0, width - 1);
    image.hotspot_y = std::clamp(static_cast<int>(icon.yHotspot), 0, height - 1);
    image.visible = true;
    image.serial = shape;
    return true;
  }
}  // namespace platf
