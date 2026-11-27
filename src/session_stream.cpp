/**
 * @file src/session_stream.cpp
 * @brief Native QUIC session negotiation and active-stream ownership.
 */

extern "C" {
#include <moonlight-common-c/src/Limelight.h>
#include <plank_transport.h>
#include <plank_transport_setup.h>
}

// standard includes
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <memory>
#include <optional>
#include <set>
#include <stop_token>
#include <thread>
#include <utility>
#include <vector>

// lib includes
#include <nlohmann/json.hpp>

// local includes
#include "audio.h"
#include "config.h"
#include "globals.h"
#include "input.h"
#include "logging.h"
#include "session_stream.h"
#include "plank_bitrate.h"
#include "plank_topology.h"
#include "stream.h"
#include "sync.h"
#include "thread_safe.h"
#include "video.h"

using namespace std::literals;

namespace session_stream {
  class session_server_t {
  public:
    void session_raise(std::shared_ptr<launch_session_t> launch_session) {
      {
        auto lock = launch_owner_.lock();
        if (*launch_owner_) {
          BOOST_LOG(error) << "Attempted to queue a second PLANK launch owner"sv;
          return;
        }
        *launch_owner_ = launch_session;
      }
      launch_event.raise(std::move(launch_session));
    }

    void session_complete(const std::uint32_t launch_session_id) {
      auto lock = launch_owner_.lock();
      if (*launch_owner_ && (*launch_owner_)->id == launch_session_id) {
        launch_owner_->reset();
      }
    }

    bool launch_owned() {
      auto lock = launch_owner_.lock();
      return *launch_owner_ != nullptr;
    }

    std::shared_ptr<launch_session_t> revoke_launch() {
      auto lock = launch_owner_.lock();
      auto launch_session = std::move(*launch_owner_);
      launch_owner_->reset();
      launch_event.pop(0s);
      return launch_session;
    }

    int session_count() {
      auto lock = session_slots_.lock();
      return static_cast<int>(session_slots_->size());
    }

    void clear(const bool all = true, const std::uint32_t termination_reason = 0) {
      auto lock = session_slots_.lock();
      for (auto iterator = session_slots_->begin();
           iterator != session_slots_->end();) {
        auto &slot = *(*iterator);
        if (all || stream::session::state(slot) == stream::session::state_e::STOPPING) {
          if (termination_reason != 0 &&
              stream::session::state(slot) != stream::session::state_e::STOPPING) {
            stream::session::stop(slot, termination_reason);
          } else {
            stream::session::stop(slot);
          }
          stream::session::join(slot);
          iterator = session_slots_->erase(iterator);
        } else {
          ++iterator;
        }
      }
    }

    void notify_desktop_handoff() {
      auto lock = session_slots_.lock();
      for (auto iterator = session_slots_->begin(); iterator != session_slots_->end(); ++iterator) {
        stream::session::notify_desktop_handoff(*(*iterator));
      }
    }

    void remove(const std::shared_ptr<stream::session_t> &session) {
      auto lock = session_slots_.lock();
      session_slots_->erase(session);
    }

    void insert(const std::shared_ptr<stream::session_t> &session) {
      auto lock = session_slots_.lock();
      session_slots_->emplace(session);
      BOOST_LOG(info) << "New streaming session started [active sessions: "sv
                      << session_slots_->size() << ']';
    }

    /**
     * @brief Record the running controller and what viewers must match.
     */
    void set_controller(const std::shared_ptr<stream::session_t> &session, shared_stream_t shape) {
      auto lock = controller_.lock();
      controller_->session = session;
      controller_->stream = std::move(shape);
    }

    /**
     * @brief The running controller, when it is still RUNNING.
     */
    std::shared_ptr<stream::session_t> controller(shared_stream_t *shape = nullptr) {
      auto lock = controller_.lock();
      auto session = controller_->session.lock();
      if (!session || stream::session::state(*session) != stream::session::state_e::RUNNING) {
        return nullptr;
      }
      if (shape) {
        *shape = controller_->stream;
      }
      return session;
    }

    safe::event_t<std::shared_ptr<launch_session_t>> launch_event;

    /**
     * @brief Start one admitted viewer's native setup on its own thread.
     *
     * Each viewer may wait up to 30 s for the owner's answer, so viewers are
     * negotiated concurrently, never queued behind one another or behind a
     * controller launch. Bounded by the viewer limit.
     *
     * @param launch_session Admitted viewer launch.
     * @param negotiate Setup function to run.
     * @return False when too many viewers are already joining.
     */
    bool start_viewer_setup(std::shared_ptr<launch_session_t> launch_session,
                            void (*negotiate)(const std::shared_ptr<launch_session_t> &)) {
      auto lock = viewer_setups_.lock();
      if (closing_) {
        return false;  // shutting down: join_viewer_setups() has run or is running
      }
      std::erase_if(*viewer_setups_, [](const std::unique_ptr<viewer_setup_t> &setup) {
        return setup->done.load();
      });
      if (viewer_setups_->size() >=
          static_cast<std::size_t>(config::plank_auth.shared_screen_max_viewers)) {
        return false;
      }
      auto setup = std::make_unique<viewer_setup_t>();
      auto *done = &setup->done;
      setup->thread = std::jthread {[negotiate, done, launch_session = std::move(launch_session)]() {
        platf::set_thread_name("native-viewer-setup");
        negotiate(launch_session);
        done->store(true);
      }};
      viewer_setups_->push_back(std::move(setup));
      return true;
    }

    /**
     * @brief Whether another viewer setup could start right now (advisory; start_viewer_setup decides).
     */
    bool viewer_setup_has_room() {
      auto lock = viewer_setups_.lock();
      if (closing_) {
        return false;
      }
      std::size_t active = 0;
      for (const auto &setup : *viewer_setups_) {
        if (!setup->done.load()) {
          ++active;
        }
      }
      return active < static_cast<std::size_t>(config::plank_auth.shared_screen_max_viewers);
    }

    /**
     * @brief Wait for every viewer setup thread; used at shutdown.
     */
    void join_viewer_setups() {
      std::vector<std::unique_ptr<viewer_setup_t>> setups;
      {
        auto lock = viewer_setups_.lock();
        closing_ = true;
        setups.swap(*viewer_setups_);
      }
      setups.clear();  // jthread joins
    }

  private:
    /**
     * @brief The running controller and the stream viewers must match.
     */
    struct controller_t {
      std::weak_ptr<stream::session_t> session;  ///< Controller session; expires when it is joined.
      shared_stream_t stream;  ///< Stream shape published to viewers.
    };
    sync_util::sync_t<controller_t> controller_;  ///< Latest controller, for shared screen viewers.

    /**
     * @brief One viewer's setup thread.
     */
    struct viewer_setup_t {
      std::atomic_bool done {false};  ///< Set when negotiation finished.
      std::jthread thread;  ///< Negotiation thread; joined on destruction.
    };
    sync_util::sync_t<std::vector<std::unique_ptr<viewer_setup_t>>> viewer_setups_;  ///< Viewers being negotiated.
    bool closing_ {false};  ///< Set once shutdown began; guarded by viewer_setups_.
    sync_util::sync_t<std::set<std::shared_ptr<stream::session_t>>> session_slots_;
    // Retain ownership from HTTP acceptance through native setup. The setup
    // worker removes the request from launch_event while it waits for QUIC,
    // so the queue alone cannot represent an active session claim.
    sync_util::sync_t<std::shared_ptr<launch_session_t>> launch_owner_;
  };

  session_server_t server {};

  void launch_session_raise(std::shared_ptr<launch_session_t> launch_session) {
    server.session_raise(std::move(launch_session));
  }

  int session_count() {
    server.clear(false);
    return server.session_count();
  }

  bool launch_session_pending() {
    return server.launch_owned();
  }

  void terminate_sessions(const std::uint32_t termination_reason) {
    // Revoke an accepted launch that has not yet created its media session.
    // Releasing its one-use endpoint prevents the displaced peer from racing
    // the replacement launch after the Desktop reservation changes owner.
    auto launch_session = server.revoke_launch();
    if (launch_session && launch_session->plank_transport_endpoint) {
      auto *endpoint = static_cast<PlankTransportNativeEndpoint *>(
        launch_session->plank_transport_endpoint.get()
      );
      plank_transport_native_endpoint_stop(endpoint);
    }
    server.clear(true, termination_reason);
    input::terminate_retained_input();
  }

  void notify_desktop_handoff() {
    server.notify_desktop_handoff();
  }

  std::optional<shared_stream_t> shared_stream() {
    shared_stream_t shape;
    const auto controller = server.controller(&shape);
    if (!controller) {
      return std::nullopt;
    }
    shape.owner_can_approve = stream::session::accepts_shared_messages(*controller);
    return shape;
  }

  void process_native_launch(const std::shared_ptr<launch_session_t> &launch_session);

  bool viewer_launch_has_room() {
    return server.viewer_setup_has_room();
  }

  bool viewer_launch_raise(std::shared_ptr<launch_session_t> launch_session) {
    return server.start_viewer_setup(std::move(launch_session), &process_native_launch);
  }

  struct native_start_result_t {
    int status {PLANK_TRANSPORT_SETUP_STATUS_INTERNAL_ERROR};
    std::string message;
    nlohmann::json response;
    std::shared_ptr<stream::session_t> session;  ///< Started stream, when status is OK.
  };

  std::optional<std::uint32_t> negotiated_video_format_for_mode(
    const std::string_view encoding_mode
  ) {
    if (encoding_mode == "h264-8-422-software"sv) {
      return VIDEO_FORMAT_H264_HIGH8_422;
    }
    if (encoding_mode == "h264-8-444-software"sv ||
        encoding_mode == "h264-8-444-nvenc"sv) {
      return VIDEO_FORMAT_H264_HIGH8_444;
    }
    if (encoding_mode == "h264-10-422-software"sv) {
      return VIDEO_FORMAT_H264_HIGH10_422;
    }
    if (encoding_mode == "h264-10-444-software"sv) {
      return VIDEO_FORMAT_H264_HIGH10_444;
    }
    if (encoding_mode == "hevc-8-420-nvenc"sv) {
      return VIDEO_FORMAT_H265;
    }
    if (encoding_mode == "hevc-8-444-nvenc"sv) {
      return VIDEO_FORMAT_H265_REXT8_444;
    }
    if (encoding_mode == "hevc-10-444-nvenc"sv) {
      return VIDEO_FORMAT_H265_REXT10_444;
    }
    return std::nullopt;
  }

  native_start_result_t start_native_session(
    const std::shared_ptr<launch_session_t> &launch_session,
    const nlohmann::json &request
  ) {
    native_start_result_t result;
    if (!launch_session || !request.is_object()) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_INVALID_REQUEST;
      result.message = "Malformed native session request";
      return result;
    }

    stream::config_t config {};
    config.monitor.span_desktop = launch_session->span_desktop;
    config.monitor.output_name = launch_session->span_desktop ?
      std::string {} : launch_session->output_name;
    config.monitor.encoder_backend = launch_session->encoder_backend;
    const auto capture_source = video::capture_source_from_name(
      launch_session->capture_source
    );
    if (!capture_source) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_UNSUPPORTED;
      result.message = "Unsupported capture source";
      return result;
    }
    config.monitor.capture_source = *capture_source;

    int encoder_target_kbps {};
    std::uint32_t requested_video_format {};
    bool high_quality_audio {};
    try {
      const auto &video_request = request.at("video");
      const auto &audio_request = request.at("audio");
      config.monitor.width = video_request.at("width").get<int>();
      config.monitor.height = video_request.at("height").get<int>();
      config.monitor.framerate = video_request.at("fps").get<int>();
      config.monitor.framerateX100 = video_request.value("fps_x100", 0);
      config.monitor.slicesPerFrame = video_request.value("slices_per_frame", 1);
      config.monitor.numRefFrames = video_request.value("reference_frames", 0);
      config.monitor.encoderCscMode = video_request.at("encoder_csc_mode").get<int>();
      config.monitor.videoFormat = video_request.at("codec").get<int>();
      config.monitor.dynamicRange = video_request.at("ten_bit").get<bool>() ? 1 : 0;
      config.monitor.chromaSamplingType = video_request.at("chroma").get<int>();
      config.monitor.enableIntraRefresh = video_request.value("intra_refresh", 0);
      encoder_target_kbps = video_request.at("encoder_target_kbps").get<int>();
      requested_video_format = video_request.at("negotiated_format").get<std::uint32_t>();

      config.audio.channels = audio_request.at("channels").get<int>();
      config.audio.mask = audio_request.at("channel_mask").get<int>();
      config.audio.packetDuration = audio_request.value("packet_duration_ms", 5);
      high_quality_audio = audio_request.value("high_quality", false);
    } catch (const nlohmann::json::exception &) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_INVALID_REQUEST;
      result.message = "Missing or invalid native session field";
      return result;
    }

    if (config.monitor.width != launch_session->width ||
        config.monitor.height != launch_session->height ||
        config.monitor.framerate != launch_session->fps ||
        config.monitor.width <= 0 || config.monitor.height <= 0 ||
        config.monitor.framerate <= 0 || config.monitor.framerate > 240 ||
        config.monitor.framerateX100 < 0 ||
        config.monitor.slicesPerFrame <= 0 ||
        config.monitor.numRefFrames < 0 ||
        config.monitor.chromaSamplingType < 0 ||
        config.monitor.chromaSamplingType > 2 ||
        config.audio.packetDuration <= 0 || config.audio.packetDuration > 120 ||
        (config.audio.channels != 2 && config.audio.channels != 6 &&
         config.audio.channels != 8)) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_INVALID_REQUEST;
      result.message = "Native session values are outside qualified bounds";
      return result;
    }
    if (config.monitor.framerateX100 > 0) {
      const double strict_fps = config.monitor.framerateX100 / 100.0;
      const double ratio = strict_fps / config.monitor.framerate;
      if (ratio < 0.99 || ratio > 1.01) {
        config.monitor.framerateX100 = 0;
      }
    }

    const auto negotiated_video_format = negotiated_video_format_for_mode(
      launch_session->encoding_mode
    );
    if (!negotiated_video_format ||
        requested_video_format != *negotiated_video_format) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_UNSUPPORTED;
      result.message = "Native decoder format differs from accepted encoding mode";
      return result;
    }

    const auto exact_target = plank::bitrate::validate_target(
      encoder_target_kbps
    );
    if (!exact_target) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_INVALID_REQUEST;
      result.message = "Encoder target is outside the qualified range";
      return result;
    }
    config.monitor.bitrate = *exact_target;
    const auto peak_target = *exact_target * config::video.sw.vbv_maxrate_percentage / 100;
    const auto pacing = plank::bitrate::transport_pacing(*exact_target, peak_target);

    auto *plank_transport_endpoint = launch_session->plank_transport_endpoint ?
      static_cast<PlankTransportNativeEndpoint *>(launch_session->plank_transport_endpoint.get()) :
      nullptr;
    if (!plank_transport_endpoint ||
        plank_transport_native_set_video_bitrate(
          plank_transport_endpoint, pacing.rate_kbps, pacing.peak_kbps
        ) != PLANK_TRANSPORT_OK) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_INTERNAL_ERROR;
      result.message = "Unable to apply the negotiated video transport rate";
      return result;
    }

    const bool identity_gbr_requested =
      (config.monitor.encoderCscMode >> 1) == COLORSPACE_IDENTITY_GBR;
    const bool exact_identity_444 =
      config.monitor.chromaSamplingType == 1 && identity_gbr_requested &&
      (config.monitor.encoderCscMode & 0x1) != 0 &&
      (config.monitor.videoFormat == 0 || config.monitor.videoFormat == 1);
    const bool encoding_mode_matches =
      (launch_session->encoding_mode == "h264-8-422-software" &&
       config.monitor.videoFormat == 0 && config.monitor.dynamicRange == 0 &&
       config.monitor.chromaSamplingType == 2 && !identity_gbr_requested) ||
      (launch_session->encoding_mode == "h264-8-444-software" &&
       config.monitor.videoFormat == 0 && config.monitor.dynamicRange == 0 &&
       exact_identity_444) ||
      (launch_session->encoding_mode == "h264-10-422-software" &&
       config.monitor.videoFormat == 0 && config.monitor.dynamicRange == 1 &&
       config.monitor.chromaSamplingType == 2 && !identity_gbr_requested) ||
      (launch_session->encoding_mode == "h264-10-444-software" &&
       config.monitor.videoFormat == 0 && config.monitor.dynamicRange == 1 &&
       exact_identity_444) ||
      (launch_session->encoding_mode == "h264-8-444-nvenc" &&
       config.monitor.videoFormat == 0 && config.monitor.dynamicRange == 0 &&
       exact_identity_444) ||
      (launch_session->encoding_mode == "hevc-8-420-nvenc" &&
       config.monitor.videoFormat == 1 && config.monitor.dynamicRange == 0 &&
       config.monitor.chromaSamplingType == 0 && !identity_gbr_requested) ||
      (launch_session->encoding_mode == "hevc-8-444-nvenc" &&
       config.monitor.videoFormat == 1 && config.monitor.dynamicRange == 0 &&
       exact_identity_444) ||
      (launch_session->encoding_mode == "hevc-10-444-nvenc" &&
       config.monitor.videoFormat == 1 && config.monitor.dynamicRange == 1 &&
       exact_identity_444);
    if (!encoding_mode_matches) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_UNSUPPORTED;
      result.message = "Native stream format differs from accepted encoding mode";
      return result;
    }

    if (launch_session->encoder_backend == "nvenc-direct") {
      const bool nvfbc_identity_444 =
        video::is_8bit_desktop_capture(config.monitor.capture_source) &&
        exact_identity_444 &&
        ((config.monitor.dynamicRange == 0 &&
          (config.monitor.videoFormat == 0 || config.monitor.videoFormat == 1)) ||
         (config.monitor.dynamicRange == 1 && config.monitor.videoFormat == 1 &&
          (launch_session->plank_feature_flags &
           plank::topology::feature_nvfbc_hevc10_nvenc) != 0));
      // HEVC 8-bit 4:2:0 for bandwidth-limited links: the encoder converts the
      // captured desktop to 4:2:0 in the ordinary way, so this is not an
      // identity-GBR path and does not need exact_identity_444.
      const bool nvfbc_hevc_420 =
        video::is_8bit_desktop_capture(config.monitor.capture_source) &&
        config.monitor.videoFormat == 1 && config.monitor.dynamicRange == 0 &&
        config.monitor.chromaSamplingType == 0 && !identity_gbr_requested;
      const bool nvfbc_mode = nvfbc_identity_444 || nvfbc_hevc_420;
      const bool native10_mode =
        config.monitor.capture_source == video::capture_source_e::x11_native10 &&
        config.monitor.videoFormat == 1 && config.monitor.dynamicRange == 1 &&
        exact_identity_444;
      if (!nvfbc_mode && !native10_mode) {
        result.status = PLANK_TRANSPORT_SETUP_STATUS_UNSUPPORTED;
        result.message = "Unsupported native NVENC capture/profile combination";
        return result;
      }
    } else if (launch_session->encoder_backend == "software-cuda") {
      if (config.monitor.videoFormat != 0 ||
          (config.monitor.capture_source == video::capture_source_e::x11_native10 &&
           (config.monitor.dynamicRange != 1 || !exact_identity_444))) {
        result.status = PLANK_TRANSPORT_SETUP_STATUS_UNSUPPORTED;
        result.message = "Unsupported native software capture/profile combination";
        return result;
      }
    } else {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_UNSUPPORTED;
      result.message = "Unsupported encoder backend";
      return result;
    }

    if ((platf::get_capabilities() & platf::platform_caps::local_cursor) == 0) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_INTERNAL_ERROR;
      result.message = "PLANK local cursor transport is unavailable";
      return result;
    }

    config.audio.flags[audio::config_t::HOST_AUDIO] = launch_session->host_audio;
    config.audio.flags[audio::config_t::HIGH_QUALITY] = high_quality_audio;
    config.audio.flags[audio::config_t::CONTINUOUS_AUDIO] =
      launch_session->continuous_audio;
    const auto audio_index = audio::map_stream(
      config.audio.channels, high_quality_audio
    );
    if (audio_index < 0 || audio_index >= audio::MAX_STREAM_CONFIG) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_UNSUPPORTED;
      result.message = "Unsupported audio layout";
      return result;
    }
    const auto &opus = audio::stream_configs[audio_index];

    auto stream_session = stream::session::alloc(config, *launch_session);
    server.insert(stream_session);
    if (stream::session::start(*stream_session, {})) {
      server.remove(stream_session);
      result.status = PLANK_TRANSPORT_SETUP_STATUS_INTERNAL_ERROR;
      result.message = "Failed to start native streaming session";
      return result;
    }

    result.status = PLANK_TRANSPORT_SETUP_STATUS_OK;
    result.session = stream_session;
    server.set_controller(stream_session, shared_stream_t {
      config.monitor.width,
      config.monitor.height,
      config.monitor.framerate,
      config.monitor.bitrate,
      config.audio.channels,
      launch_session->encoding_mode,
      launch_session->capture_source,
      launch_session->encoder_backend,
    });
    const auto host_feature_flags =
      static_cast<std::uint32_t>(platf::get_capabilities() |
                                 platf::platform_caps::dynamic_video_bitrate |
                                 platf::platform_caps::encoder_target_ack);
    result.response = {
      {"video_format", *negotiated_video_format},
      {"host_feature_flags", host_feature_flags},
      {"reference_frame_invalidation",
       video::last_encoder_probe_supported_ref_frames_invalidation ? 1 : 0},
      {"audio", {
        {"sample_rate", opus.sampleRate},
        {"channels", opus.channelCount},
        {"streams", opus.streams},
        {"coupled_streams", opus.coupledStreams},
        {"packet_duration_ms", config.audio.packetDuration},
        {"mapping", nlohmann::json::array()},
      }},
    };
    for (int index = 0; index < opus.channelCount; ++index) {
      result.response["audio"]["mapping"].push_back(opus.mapping[index]);
    }
    BOOST_LOG(info) << "Native QUIC session negotiated: "sv
                    << config.monitor.width << 'x' << config.monitor.height
                    << '@' << config.monitor.framerate << " target="sv
                    << config.monitor.bitrate << " Kbps"sv;
    return result;
  }

  /// Slots claimed by viewer setups that have passed the limit check but are not attached yet.
  std::atomic_uint pending_viewer_slots {0};

  /**
   * @brief One viewer slot, reserved atomically against the attached viewers and the other setups.
   *
   * The plain viewer_count() check is not atomic with start_viewer(), so parallel setups could each
   * pass it and overshoot the limit. Released on destruction: by then the viewer is either attached
   * and counted, or the setup failed.
   */
  class viewer_slot_t {
  public:
    viewer_slot_t() = default;
    viewer_slot_t(const viewer_slot_t &) = delete;
    viewer_slot_t &operator=(const viewer_slot_t &) = delete;
    ~viewer_slot_t() {
      if (held_) {
        --pending_viewer_slots;
      }
    }

    bool reserve() {
      const auto max = static_cast<unsigned>(config::plank_auth.shared_screen_max_viewers);
      const unsigned before = pending_viewer_slots.fetch_add(1);
      if (stream::session::viewer_count() + before >= max) {
        --pending_viewer_slots;
        return false;
      }
      held_ = true;
      return true;
    }

  private:
    bool held_ {false};
  };

  /**
   * @brief Attach an admitted viewer to the running controller's stream.
   *
   * The viewer's native setup request must describe exactly the stream the
   * controller is already encoding; nothing about the encoder, capture or
   * displays changes when a viewer joins.
   *
   * @param launch_session Viewer launch.
   * @param request Native setup request.
   * @return Setup status, response and the started viewer.
   */
  native_start_result_t start_native_viewer_session(
    const std::shared_ptr<launch_session_t> &launch_session,
    const nlohmann::json &request
  ) {
    native_start_result_t result;
    if (!launch_session || !request.is_object()) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_INVALID_REQUEST;
      result.message = "Malformed native session request";
      return result;
    }

    shared_stream_t shared;
    const auto controller = server.controller(&shared);
    if (!controller) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_UNSUPPORTED;
      result.message = "There is no PLANK session to watch";
      return result;
    }
    const auto &controller_config = stream::session::stream_config(*controller);

    plank::shared_screen::stream_shape_t requested;
    std::uint32_t requested_video_format {};
    try {
      const auto &video_request = request.at("video");
      const auto &audio_request = request.at("audio");
      requested.width = video_request.at("width").get<int>();
      requested.height = video_request.at("height").get<int>();
      requested.fps = video_request.at("fps").get<int>();
      requested.encoder_csc_mode = video_request.at("encoder_csc_mode").get<int>();
      requested.video_format = video_request.at("codec").get<int>();
      requested.dynamic_range = video_request.at("ten_bit").get<bool>() ? 1 : 0;
      requested.chroma = video_request.at("chroma").get<int>();
      requested_video_format = video_request.at("negotiated_format").get<std::uint32_t>();
      requested.audio_channels = audio_request.at("channels").get<int>();
      requested.audio_packet_duration = audio_request.value("packet_duration_ms", 5);
      requested.high_quality_audio = audio_request.value("high_quality", false);
    } catch (const nlohmann::json::exception &) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_INVALID_REQUEST;
      result.message = "Missing or invalid native session field";
      return result;
    }

    const plank::shared_screen::stream_shape_t running {
      controller_config.monitor.width,
      controller_config.monitor.height,
      controller_config.monitor.framerate,
      controller_config.monitor.videoFormat,
      controller_config.monitor.dynamicRange,
      controller_config.monitor.chromaSamplingType,
      controller_config.monitor.encoderCscMode,
      controller_config.audio.channels,
      controller_config.audio.packetDuration,
      static_cast<bool>(controller_config.audio.flags[audio::config_t::HIGH_QUALITY]),
    };
    // Colour-conversion mode, Opus packet duration and the high-quality audio
    // choice come from the viewer's own decoder, bitrate and network, not
    // from its bookmark. The viewer decodes what the controller encodes and
    // follows the audio layout in this reply, so they are not refused.
    requested.encoder_csc_mode = running.encoder_csc_mode;
    requested.audio_packet_duration = running.audio_packet_duration;
    requested.high_quality_audio = running.high_quality_audio;
    const auto mismatch = plank::shared_screen::shape_mismatch(running, requested);
    const auto negotiated_video_format = negotiated_video_format_for_mode(shared.encoding_mode);
    if (!mismatch.empty() || !negotiated_video_format ||
        requested_video_format != *negotiated_video_format ||
        launch_session->encoding_mode != shared.encoding_mode) {
      BOOST_LOG(warning) << "Refusing shared screen viewer "sv << launch_session->authenticated_account
                         << ": "sv << (mismatch.empty() ? "encoding mode"sv : mismatch)
                         << " differs from the active stream"sv;
      result.status = PLANK_TRANSPORT_SETUP_STATUS_UNSUPPORTED;
      result.message = "Shared screen settings differ from the active stream";
      return result;
    }
    if (stream::session::viewer_count() >=
        static_cast<unsigned>(config::plank_auth.shared_screen_max_viewers)) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_UNSUPPORTED;
      result.message = "The shared screen viewer limit has been reached";
      return result;
    }

    // Another account's viewer waits here, with its QUIC connection open,
    // until the owner answers on the controller's client. The HTTP launch
    // already returned: the HTTPS server must not block for the answer.
    if (launch_session->owner_approval_required) {
      if (!stream::session::accepts_shared_messages(*controller)) {
        result.status = PLANK_TRANSPORT_SETUP_STATUS_AUTHORIZATION_FAILED;
        result.message = "The owner's client cannot approve viewers";
        return result;
      }
      switch (stream::session::ask_owner_to_admit(controller, launch_session->authenticated_account)) {
        case stream::session::owner_answer_e::allowed:
          break;
        case stream::session::owner_answer_e::declined:
          result.status = PLANK_TRANSPORT_SETUP_STATUS_AUTHORIZATION_FAILED;
          result.message = "The owner declined";
          return result;
        case stream::session::owner_answer_e::timed_out:
          result.status = PLANK_TRANSPORT_SETUP_STATUS_AUTHORIZATION_FAILED;
          result.message = "The owner did not answer";
          return result;
        case stream::session::owner_answer_e::gone:
          result.status = PLANK_TRANSPORT_SETUP_STATUS_UNSUPPORTED;
          result.message = "There is no PLANK session to watch";
          return result;
      }
      if (stream::session::state(*controller) != stream::session::state_e::RUNNING) {
        result.status = PLANK_TRANSPORT_SETUP_STATUS_UNSUPPORTED;
        result.message = "There is no PLANK session to watch";
        return result;
      }
    }

    // Others may have joined while the owner was deciding, and viewers set up in parallel: take a
    // slot atomically, held until the viewer is attached (and so counted) or this setup fails.
    viewer_slot_t slot;
    if (!slot.reserve()) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_UNSUPPORTED;
      result.message = "The shared screen viewer limit has been reached";
      return result;
    }

    // Pace the viewer at the controller's ceiling; the encoder is shared.
    const auto ceiling = controller_config.monitor.bitrate;
    const auto peak = ceiling * config::video.sw.vbv_maxrate_percentage / 100;
    const auto pacing = plank::bitrate::transport_pacing(ceiling, peak);
    auto *endpoint = launch_session->plank_transport_endpoint ?
      static_cast<PlankTransportNativeEndpoint *>(launch_session->plank_transport_endpoint.get()) :
      nullptr;
    if (!endpoint ||
        plank_transport_native_set_video_bitrate(
          endpoint, pacing.rate_kbps, pacing.peak_kbps
        ) != PLANK_TRANSPORT_OK) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_INTERNAL_ERROR;
      result.message = "Unable to apply the shared video transport rate";
      return result;
    }

    const auto audio_index = audio::map_stream(
      controller_config.audio.channels,
      controller_config.audio.flags[audio::config_t::HIGH_QUALITY]
    );
    if (audio_index < 0 || audio_index >= audio::MAX_STREAM_CONFIG) {
      result.status = PLANK_TRANSPORT_SETUP_STATUS_UNSUPPORTED;
      result.message = "Unsupported audio layout";
      return result;
    }
    const auto &opus = audio::stream_configs[audio_index];

    auto viewer = stream::session::alloc_viewer(controller, *launch_session);
    server.insert(viewer);
    if (stream::session::start_viewer(*viewer)) {
      server.remove(viewer);
      result.status = PLANK_TRANSPORT_SETUP_STATUS_INTERNAL_ERROR;
      result.message = "Failed to attach the shared screen viewer";
      return result;
    }

    result.status = PLANK_TRANSPORT_SETUP_STATUS_OK;
    result.session = viewer;
    const auto host_feature_flags =
      static_cast<std::uint32_t>(platf::get_capabilities() |
                                 platf::platform_caps::dynamic_video_bitrate |
                                 platf::platform_caps::encoder_target_ack);
    result.response = {
      {"video_format", *negotiated_video_format},
      {"host_feature_flags", host_feature_flags},
      // The reference chain belongs to the controller; a viewer recovers
      // from loss with a keyframe.
      {"reference_frame_invalidation", 0},
      {"audio", {
        {"sample_rate", opus.sampleRate},
        {"channels", opus.channelCount},
        {"streams", opus.streams},
        {"coupled_streams", opus.coupledStreams},
        {"packet_duration_ms", controller_config.audio.packetDuration},
        {"mapping", nlohmann::json::array()},
      }},
    };
    for (int index = 0; index < opus.channelCount; ++index) {
      result.response["audio"]["mapping"].push_back(opus.mapping[index]);
    }
    return result;
  }

  void process_native_launch(const std::shared_ptr<launch_session_t> &launch_session) {
    const bool viewer = launch_session &&
                        launch_session->role == plank::shared_screen::role_e::viewer;
    auto complete_launch = util::fail_guard([&]() {
      // A viewer never took the controller's launch ownership.
      if (launch_session && !viewer) {
        server.session_complete(launch_session->id);
      }
    });
    auto *endpoint = launch_session && launch_session->plank_transport_endpoint ?
      static_cast<PlankTransportNativeEndpoint *>(launch_session->plank_transport_endpoint.get()) :
      nullptr;
    if (!endpoint) {
      BOOST_LOG(error) << "Pending native launch has no PlankTransport endpoint"sv;
      return;
    }

    const auto timeout_ms = static_cast<std::uint32_t>(std::clamp<std::int64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
        config::stream.ping_timeout
      ).count(), 100, 120000
    ));
    if (plank_transport_native_endpoint_wait_ready(endpoint, timeout_ms) !=
        PLANK_TRANSPORT_OK) {
      std::array<char, 512> last_error {};
      plank_transport_native_endpoint_last_error(
        endpoint, last_error.data(), last_error.size()
      );
      BOOST_LOG(error) << "Native QUIC connection did not become ready: "sv
                       << last_error.data();
      return;
    }

    std::vector<std::uint8_t> packet(PLANK_TRANSPORT_SETUP_MAX_PACKET_SIZE);
    std::size_t packet_size {};
    const auto receive_result = plank_transport_native_data_receive(
      endpoint, packet.data(), packet.size(), &packet_size, timeout_ms
    );
    PlankTransportSetupPacket request_packet {};
    if (receive_result != PLANK_TRANSPORT_OK ||
        plank_transport_setup_decode(packet.data(), packet_size, &request_packet) != 0 ||
        request_packet.type != PLANK_TRANSPORT_SETUP_LAUNCH_REQUEST ||
        (request_packet.flags & PLANK_TRANSPORT_SETUP_FLAG_RESPONSE) != 0) {
      BOOST_LOG(error) << "Native session negotiation did not receive a valid launch request"sv;
      return;
    }

    const auto request_json = nlohmann::json::parse(
      request_packet.payload,
      request_packet.payload + request_packet.payload_size,
      nullptr,
      false
    );
    auto start_result = viewer ?
      start_native_viewer_session(launch_session, request_json) :
      start_native_session(launch_session, request_json);
    nlohmann::json response_json = start_result.response;
    if (!start_result.message.empty()) {
      response_json["message"] = start_result.message;
    }
    const auto response_payload = response_json.dump();
    packet.resize(PLANK_TRANSPORT_SETUP_HEADER_SIZE + response_payload.size());
    std::size_t response_size {};
    const auto response_type = start_result.status == PLANK_TRANSPORT_SETUP_STATUS_OK ?
      PLANK_TRANSPORT_SETUP_LAUNCH_RESPONSE : PLANK_TRANSPORT_SETUP_ERROR;
    if (plank_transport_setup_encode(
          response_type,
          PLANK_TRANSPORT_SETUP_FLAG_RESPONSE,
          static_cast<std::uint16_t>(start_result.status),
          request_packet.request_id,
          reinterpret_cast<const std::uint8_t *>(response_payload.data()),
          response_payload.size(), packet.data(), packet.size(), &response_size
        ) != 0 ||
        plank_transport_native_data_send(endpoint, packet.data(), response_size) !=
          PLANK_TRANSPORT_OK) {
      BOOST_LOG(error) << "Unable to return native session negotiation result"sv;
    } else if (start_result.session) {
      stream::session::mark_setup_response_sent(*start_result.session);
    }
  }

  void start() {
    platf::set_thread_name("native-setup");
    auto shutdown_event = mail::man->event<bool>(mail::shutdown);
    auto broadcast_shutdown_event = mail::man->event<bool>(mail::broadcast_shutdown);
    BOOST_LOG(info) << "Native QUIC session negotiation active"sv;
    while (!shutdown_event->peek()) {
      auto launch_session = server.launch_event.pop(500ms);
      if (launch_session) {
        process_native_launch(launch_session);
      }
      if (broadcast_shutdown_event->peek()) {
        server.clear();
      } else {
        server.clear(false);
      }
    }
    // Viewer setups notice the shutdown event within a quarter second.
    server.join_viewer_setups();
    terminate_sessions();
  }

}  // namespace session_stream
