/**
 * @file src/nvhttp.cpp
 * @brief Definitions for the nvhttp (GameStream) server.
 */
// macros
#define BOOST_BIND_GLOBAL_PLACEHOLDERS
#ifdef __linux__
  #include "auth/pam_broker_channel.h"  // POSIX sockets; Windows authenticates in-process
#endif

// standard includes
#include <algorithm>

#include "src/plank_win32_compat.h"
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <format>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <tuple>
#include <utility>

// lib includes
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/context_base.hpp>
#include <boost/algorithm/string/predicate.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/property_tree/ptree.hpp>
#include <boost/property_tree/xml_parser.hpp>
#include <nlohmann/json.hpp>
#include <Simple-Web-Server/server_http.hpp>

#ifndef _WIN32
  #include <unistd.h>
#endif

#ifdef PLANK_TRANSPORT
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include "plank_transport.h"
#include "plank_transport_control.h"
#endif

// local includes
#include "config.h"
#include "auth/web_auth.h"
#ifdef _WIN32
  #include "auth/second_factor.h"
  #include "auth/second_factor_wait.h"
#endif
#include "display_device.h"
#include "globals.h"
#include "httpcommon.h"
#include "logging.h"
#include "network.h"
#include "nvhttp.h"
#include "platform/common.h"
#ifdef _WIN32
  #include "platform/windows/ndi_output.h"
#endif
#include "process.h"
#include "session_stream.h"
#include "session/session_context.h"
#ifdef _WIN32
  #include "session/display_arrange.h"
#endif
#include "stream.h"
#include "plank_shared_screen.h"
#include "plank_topology.h"
#include "utility.h"
#include "uuid.h"
#include "video.h"

using namespace std::literals;

namespace nvhttp {

  /**
   * @brief Identify this media-worker lifetime without exposing account or desktop state.
   * @return Process-local opaque UUID, shared by discovery and successful launches.
   */
  const std::string &worker_instance_id() {
    static const auto id = uuid_util::uuid_t::generate().string();
    return id;
  }

  static constexpr std::string_view EMPTY_PROPERTY_TREE_ERROR_MSG = "Property tree is empty. Probably, control flow got interrupted by an unexpected C++ exception. This is a bug in PLANK Host. PLANK Client will report Malformed XML (missing root element)."sv;

  namespace fs = std::filesystem;
  namespace pt = boost::property_tree;

  namespace {
    /**
     * @brief Live probe of which PLANK capture sources work right now.
     *
     * The set is platform-specific: NvFBC and the 10-bit X11 path exist only on
     * Linux, DXGI Desktop Duplication and Windows.Graphics.Capture only on
     * Windows; each is kept only if video::capture_source_available() passes.
     * On Windows that creates a D3D11 device and attempts DuplicateOutput on
     * every output, which can block indefinitely (desktop switches, RDP). Never
     * call it on the HTTPS thread; use the cached accessors below.
     */
    std::string probe_plank_capture_sources() {
#ifdef _WIN32
      static constexpr std::array sources {"nvfbc"sv, "ddup"sv, "wgc"sv};
#else
      static constexpr std::array sources {"nvfbc"sv, "x11-native10"sv};
#endif
      std::string result;
      for (const auto source : sources) {
        if (!video::capture_source_available(source)) {
          continue;
        }
        if (!result.empty()) {
          result += ',';
        }
        result += source;
      }
      return result;
    }

    /**
     * @brief Background-refreshed cache of probe_plank_capture_sources().
     *
     * Every client polls serverinfo every few seconds. Probing inline ran
     * several duplication tests per poll on the single HTTPS thread, and one
     * probe that never returned stopped the server from accepting connections
     * until restart (clients piled up in CLOSE_WAIT and showed the host
     * offline). The probe now runs on a detached worker at most every
     * capture_sources_max_age; a probe that never returns parks only that
     * worker, and callers keep the last known answer.
     */
    struct capture_sources_cache_t {
      std::mutex mutex;
      std::condition_variable updated;
      std::string value;
      std::uint64_t generation = 0;  ///< Completed probes; 0 means no answer yet.
      bool refreshing = false;
      bool stall_logged = false;
      std::chrono::steady_clock::time_point refreshed_at;
      std::chrono::steady_clock::time_point refresh_started_at;
    };

    constexpr auto capture_sources_max_age = 30s;
    constexpr auto capture_sources_first_wait = 3s;
    constexpr auto capture_sources_launch_wait = 5s;
    constexpr auto capture_sources_stall_warning = 20s;

    capture_sources_cache_t &capture_sources_cache() {
      static capture_sources_cache_t cache;
      return cache;
    }

    /**
     * @brief Start a background probe unless one is already running.
     * @param cache Cache whose mutex the caller holds.
     */
    void start_capture_sources_refresh(capture_sources_cache_t &cache) {
      if (cache.refreshing) {
        return;
      }
      cache.refreshing = true;
      cache.refresh_started_at = std::chrono::steady_clock::now();
      std::thread([&cache] {
        std::optional<std::string> sources;
        try {
          sources = probe_plank_capture_sources();
        } catch (const std::exception &e) {
          BOOST_LOG(error) << "PLANK capture source probe failed: "sv << e.what();
        }
        std::lock_guard lock {cache.mutex};
        if (sources) {
          cache.value = std::move(*sources);
          cache.refreshed_at = std::chrono::steady_clock::now();
          ++cache.generation;
        }
        cache.refreshing = false;
        cache.stall_logged = false;
        cache.updated.notify_all();
      }).detach();
    }

    /**
     * @brief Warn once when a probe has been running far longer than normal.
     * @param cache Cache whose mutex the caller holds.
     */
    void log_capture_sources_stall(capture_sources_cache_t &cache) {
      const auto running = std::chrono::steady_clock::now() - cache.refresh_started_at;
      if (cache.refreshing && !cache.stall_logged && running > capture_sources_stall_warning) {
        cache.stall_logged = true;
        BOOST_LOG(warning) << "PLANK capture source probe has not returned after "sv
                           << std::chrono::duration_cast<std::chrono::seconds>(running).count()
                           << "s; serving the last known capture sources"sv;
      }
    }

    bool source_listed(std::string_view sources, std::string_view source) {
      while (!sources.empty()) {
        const auto comma = sources.find(',');
        if (sources.substr(0, comma) == source) {
          return true;
        }
        if (comma == std::string_view::npos) {
          break;
        }
        sources.remove_prefix(comma + 1);
      }
      return false;
    }
  }  // namespace

  /**
   * @brief Comma-separated PLANK capture sources available on this host.
   *
   * Served from the background cache; refreshes it when stale. Only the very
   * first call waits, briefly, for an initial answer.
   */
  std::string plank_capture_sources() {
    auto &cache = capture_sources_cache();
    std::unique_lock lock {cache.mutex};
    if (cache.generation == 0 ||
        std::chrono::steady_clock::now() - cache.refreshed_at > capture_sources_max_age) {
      start_capture_sources_refresh(cache);
    }
    if (cache.generation == 0) {
      cache.updated.wait_for(lock, capture_sources_first_wait, [&cache] {
        return cache.generation != 0 || !cache.refreshing;
      });
    }
    log_capture_sources_stall(cache);
    return cache.value;
  }

  /**
   * @brief Whether a session may start with the given capture source.
   *
   * Trusts a cached "available". A cached "unavailable" may be stale (a
   * display can appear after the last probe), so it is re-probed, waiting a
   * bounded time for a fresh answer instead of blocking the HTTPS thread.
   */
  bool plank_capture_source_ready(std::string_view source) {
    auto &cache = capture_sources_cache();
    std::unique_lock lock {cache.mutex};
    if (cache.generation != 0 && source_listed(cache.value, source)) {
      return true;
    }
    const auto seen = cache.generation;
    start_capture_sources_refresh(cache);
    cache.updated.wait_for(lock, capture_sources_launch_wait, [&cache, seen] {
      return cache.generation != seen || !cache.refreshing;
    });
    log_capture_sources_stall(cache);
    return source_listed(cache.value, source);
  }

  /**
   * @brief Whether a client-requested capture source is known to this platform.
   */
  bool plank_capture_source_supported(std::string_view source) {
#ifdef _WIN32
    return source == "nvfbc" || source == "ddup" || source == "wgc";
#else
    return source == "nvfbc" || source == "x11-native10";
#endif
  }

  constexpr std::string_view runtime_display_state =
    "/run/plank/host/display-state"sv;
  std::unique_ptr<plank::auth::web_auth_manager_t> web_auth;  ///< PAM conversations and ephemeral tokens.
  constexpr auto plank_topology_version = plank::topology::protocol_version;
  constexpr std::uint32_t plank_host_metadata_version = 1;
  constexpr auto plank_feature_selected_output =
    plank::topology::feature_selected_output;
  constexpr auto plank_feature_scaled_span =
    plank::topology::feature_scaled_span;
  constexpr auto plank_topology_two_screen_capture =
    plank::topology::feature_two_screen_capture;
  constexpr auto plank_feature_topology_generation =
    plank::topology::feature_topology_generation;
  constexpr auto plank_feature_composite_source_regions =
    plank::topology::feature_composite_source_regions;
  constexpr auto plank_feature_host_layout_binding =
    plank::topology::feature_host_layout_binding;
  constexpr auto plank_feature_independent_virtual_modes =
    plank::topology::feature_independent_virtual_modes;
  constexpr auto plank_feature_dynamic_host_layout =
    plank::topology::feature_dynamic_host_layout;
  constexpr auto plank_feature_temporary_physical_layout =
    plank::topology::feature_temporary_physical_layout;
  constexpr auto plank_feature_capture_source_selection =
    plank::topology::feature_capture_source_selection;
  constexpr auto plank_feature_encoder_backend_selection =
    plank::topology::feature_encoder_backend_selection;
  constexpr auto plank_feature_nvfbc_hevc10_nvenc =
    plank::topology::feature_nvfbc_hevc10_nvenc;
  constexpr auto plank_feature_fixed_transport_mtu =
    plank::topology::feature_fixed_transport_mtu;
  constexpr auto plank_feature_session_takeover =
    plank::topology::feature_session_takeover;
  constexpr auto plank_topology_features = plank::topology::feature_flags;

  /**
   * @brief Feature bits this host advertises, including shared screen when enabled.
   *
   * @return PLANK feature flags for serverinfo.
   */
  std::uint32_t advertised_feature_flags() {
    return plank_topology_features |
           (config::plank_auth.shared_screen ? plank::shared_screen::feature_shared_screen : 0U);
  }

#ifdef PLANK_TRANSPORT
  std::string plank_transport_last_error(PlankTransportNativeEndpoint *endpoint) {
    std::array<char, 512> error {};
    plank_transport_native_endpoint_last_error(endpoint, error.data(), error.size());
    return error.data();
  }

  std::optional<std::string> certificate_sha256(const std::string &path) {
    BIO *bio = BIO_new_file(path.c_str(), "r");
    if (bio == nullptr) {
      return std::nullopt;
    }
    X509 *certificate = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (certificate == nullptr) {
      return std::nullopt;
    }

    std::array<unsigned char, EVP_MAX_MD_SIZE> digest {};
    unsigned int digest_size = 0;
    const bool success =
      X509_digest(certificate, EVP_sha256(), digest.data(), &digest_size) == 1 &&
      digest_size == 32;
    X509_free(certificate);
    if (!success) {
      return std::nullopt;
    }
    // util::hex_vec() defaults to the little-endian representation used by
    // legacy GameStream fields. Certificate pins use the conventional byte
    // order emitted by TLS implementations and openssl x509 -fingerprint.
    return util::hex_vec(std::vector<std::uint8_t>(
      digest.begin(), digest.begin() + digest_size
    ), true);
  }

  /// UDP ports above the host port that shared screen viewer listeners use:
  /// port+1 .. port+8, one per viewer (shared_screen_max_viewers is at most 8).
  /// A native endpoint accepts exactly one QUIC connection and owns its UDP
  /// socket, so a viewer cannot share the controller's port. The host
  /// firewall must admit this range for sunshine.exe.
  constexpr int viewer_port_first_offset = 1;
  constexpr int viewer_port_count = 8;

  std::mutex viewer_ports_mutex;  ///< Guards viewer_ports_in_use.
  std::set<std::uint16_t> viewer_ports_in_use;  ///< Viewer ports handed to live endpoints.

  /**
   * @brief Whether nothing else on this machine holds a UDP port.
   *
   * @param port Port to probe on all IPv4 addresses, as the endpoint binds.
   * @return True when a test socket could bind it.
   */
  bool udp_port_free(const std::uint16_t port) {
    boost::asio::io_context io;
    boost::asio::ip::udp::socket socket {io};
    boost::system::error_code error;
    socket.open(boost::asio::ip::udp::v4(), error);
    if (error) {
      return false;
    }
    socket.bind({boost::asio::ip::address_v4::any(), port}, error);
    return !error;
  }

  /**
   * @brief Reserve a UDP port for one shared screen viewer's listener.
   *
   * @return The port, or no value when the whole range is busy.
   */
  std::optional<std::uint16_t> reserve_viewer_port() {
    std::lock_guard lock {viewer_ports_mutex};
    for (int offset = viewer_port_first_offset; offset < viewer_port_first_offset + viewer_port_count; ++offset) {
      const auto port = net::map_port(offset);
      if (viewer_ports_in_use.contains(port) || !udp_port_free(port)) {
        continue;
      }
      viewer_ports_in_use.insert(port);
      return port;
    }
    return std::nullopt;
  }

  /**
   * @brief Return a viewer port once its endpoint is destroyed.
   *
   * @param port Port from reserve_viewer_port().
   */
  void release_viewer_port(const std::uint16_t port) {
    std::lock_guard lock {viewer_ports_mutex};
    viewer_ports_in_use.erase(port);
  }

  bool start_plank_transport_data_plane(session_stream::launch_session_t &session,
                                  pt::ptree &tree, const bool viewer = false) {
    const auto fingerprint = certificate_sha256(config::nvhttp.cert);
    if (!fingerprint) {
      tree.put("root.<xmlattr>.status_code", 503);
      tree.put("root.<xmlattr>.status_message",
               "Unable to fingerprint the PLANK data-plane certificate");
      return false;
    }

    std::array<unsigned char, 32> token_bytes {};
    if (RAND_bytes(token_bytes.data(), token_bytes.size()) != 1) {
      tree.put("root.<xmlattr>.status_code", 503);
      tree.put("root.<xmlattr>.status_message",
               "Unable to create the PLANK data-plane token");
      return false;
    }
    std::string token = util::hex_vec(std::vector<std::uint8_t>(
      token_bytes.begin(), token_bytes.end()
    ));
    OPENSSL_cleanse(token_bytes.data(), token_bytes.size());

    // The controller listens on the host port. Each viewer gets its own port
    // above it, released when its endpoint is destroyed.
    std::uint16_t port = net::map_port(0);
    if (viewer) {
      const auto viewer_port = reserve_viewer_port();
      if (!viewer_port) {
        OPENSSL_cleanse(token.data(), token.size());
        BOOST_LOG(error) << "No free UDP port for a shared screen viewer between "sv
                         << net::map_port(viewer_port_first_offset) << " and "sv
                         << net::map_port(viewer_port_first_offset + viewer_port_count - 1);
        tree.put("root.<xmlattr>.status_code", 503);
        tree.put("root.<xmlattr>.status_message", "No free port for another viewer");
        return false;
      }
      port = *viewer_port;
    }
    const std::string bind_address = "0.0.0.0:" + std::to_string(port);
    PlankTransportConfig endpoint_config {};
    endpoint_config.struct_size = sizeof(endpoint_config);
    endpoint_config.abi_version = PLANK_TRANSPORT_ABI_VERSION;
    endpoint_config.mode = PLANK_TRANSPORT_MODE_SERVER;
    endpoint_config.handshake_timeout_ms = 10000;
    const auto configured_idle_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(
        config::stream.ping_timeout
      ).count();
    const auto idle_ms = std::clamp<std::int64_t>(configured_idle_ms, 200, 120000);
    const auto keep_alive_ms = std::clamp<std::int64_t>(idle_ms / 2, 100, 5000);
    endpoint_config.idle_timeout_ms = static_cast<std::uint32_t>(idle_ms);
    endpoint_config.keep_alive_interval_ms = static_cast<std::uint32_t>(keep_alive_ms);
    endpoint_config.max_udp_payload_size = session.quic_udp_payload_mtu;
    // The exact per-bookmark target is authenticated by the native setup
    // request after this listener starts. Media does not begin until that
    // request updates the shared encoder/transport rate policy.
    endpoint_config.initial_video_bitrate_kbps = 0;
    endpoint_config.bind_address = bind_address.c_str();
    endpoint_config.certificate_path = config::nvhttp.cert.c_str();
    endpoint_config.private_key_path = config::nvhttp.pkey.c_str();
    endpoint_config.session_token = token.c_str();

    PlankTransportNativeEndpoint *endpoint = nullptr;
    int result = plank_transport_native_endpoint_create(&endpoint_config, &endpoint);
    if (result == PLANK_TRANSPORT_OK) {
      result = plank_transport_native_endpoint_start(endpoint);
    }
    if (result != PLANK_TRANSPORT_OK) {
      const std::string error_message = endpoint == nullptr ?
        "endpoint creation failed" : plank_transport_last_error(endpoint);
      if (endpoint != nullptr) {
        plank_transport_native_endpoint_destroy(endpoint);
      }
      if (viewer) {
        release_viewer_port(port);
      }
      OPENSSL_cleanse(token.data(), token.size());
      BOOST_LOG(error) << "Unable to start PLANK transport listener: "sv
                       << error_message;
      tree.put("root.<xmlattr>.status_code", 503);
      tree.put("root.<xmlattr>.status_message",
               "Unable to start the experimental PLANK data plane");
      return false;
    }

    session.plank_transport_endpoint = std::shared_ptr<void>(endpoint, [viewer, port](void *raw_endpoint) {
      auto *endpoint = static_cast<PlankTransportNativeEndpoint *>(raw_endpoint);
      plank_transport_native_endpoint_stop(endpoint);
      plank_transport_native_endpoint_destroy(endpoint);
      if (viewer) {
        release_viewer_port(port);
      }
    });
    tree.put("root.PlankTransportPort", port);
    tree.put("root.PlankTransportCertificateSha256", *fingerprint);
    tree.put("root.PlankTransportToken", token);
    tree.put("root.PlankQuicUdpPayloadMtu", session.quic_udp_payload_mtu);
    OPENSSL_cleanse(token.data(), token.size());
    BOOST_LOG(info) << (viewer ? "Shared screen viewer plank_transport listener started on UDP port "sv :
                                 "Experimental plank_transport listener started on UDP port "sv) << port
                    << " (idle timeout "sv << idle_ms << " ms, fixed QUIC UDP payload "sv
                    << session.quic_udp_payload_mtu << " bytes)"sv;
    return true;
  }
#endif

  /**
   * @brief HTTPS server backend that requires TLS 1.3.
   */
  class SunshineHTTPSServer: public SimpleWeb::ServerBase<SunshineHTTPS> {
  public:
    /**
     * @brief Initialize the HTTPS server with Sunshine's certificate and key files.
     *
     * @param certification_file Path to the server certificate file.
     * @param private_key_file Path to the matching private key file.
     */
    SunshineHTTPSServer(const std::string &certification_file, const std::string &private_key_file,
                        bool tls13_only):
        ServerBase<SunshineHTTPS>::ServerBase(443),
        context(boost::asio::ssl::context::tls_server) {
      // Disabling TLS 1.0 and 1.1 (see RFC 8996)
      context.set_options(boost::asio::ssl::context::no_tlsv1);
      context.set_options(boost::asio::ssl::context::no_tlsv1_1);
      if (tls13_only && SSL_CTX_set_min_proto_version(context.native_handle(), TLS1_3_VERSION) != 1) {
        throw std::runtime_error("Unable to require TLS 1.3 for PLANK authentication");
      }
      context.use_certificate_chain_file(certification_file);
      context.use_private_key_file(private_key_file, boost::asio::ssl::context::pem);
    }

  protected:
    boost::asio::ssl::context context;  ///< TLS server context configured with Sunshine's certificate and protocol policy.

    // This is Server<HTTPS>::accept() with SSL validation support added
    /**
     * @brief Accept a pending connection and arm the server for the next client.
     */
    void accept() override {
      auto connection = create_connection(*io_service, context);

      acceptor->async_accept(connection->socket->lowest_layer(), [this, connection](const SimpleWeb::error_code &ec) {
        auto lock = connection->handler_runner->continue_lock();
        if (!lock) {
          return;
        }

        if (ec != SimpleWeb::error::operation_aborted) {
          this->accept();
        }

        auto session = std::make_shared<Session>(config.max_request_streambuf_size, connection);

        if (!ec) {
          boost::asio::ip::tcp::no_delay option(true);
          SimpleWeb::error_code ec;
          session->connection->socket->lowest_layer().set_option(option, ec);

          session->connection->set_timeout(config.timeout_request);
          session->connection->socket->async_handshake(boost::asio::ssl::stream_base::server, [this, session](const SimpleWeb::error_code &ec) {
            session->connection->cancel_timeout();
            auto lock = session->connection->handler_runner->continue_lock();
            if (!lock) {
              return;
            }
            if (!ec) {
              this->read(session);
            } else if (this->on_error) {
              this->on_error(session->request, ec);
            }
          });
        } else if (this->on_error) {
          this->on_error(session->request, ec);
        }
      });
    }
  };

  /**
   * @brief HTTPS server type used for GameStream endpoints requiring TLS.
   */
  using https_server_t = SunshineHTTPSServer;

  std::atomic<uint32_t> session_id_counter;  ///< Monotonic counter used to allocate GameStream session IDs.
  std::mutex session_start_mutex;  ///< Serializes launch/resume state transitions.

  /**
   * @brief Case-insensitive map used for HTTP headers and query parameters.
   */
  using args_t = SimpleWeb::CaseInsensitiveMultimap;
  /**
   * @brief Shared HTTPS response object passed to GameStream handlers.
   */
  using resp_https_t = std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Response>;
  /**
   * @brief Shared HTTPS request object received by GameStream handlers.
   */
  using req_https_t = std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Request>;
  /**
   * @brief Return the normalized peer address used to bind an authentication session.
   *
   * @param request HTTPS request.
   * @return Normalized peer address without a port.
   */
  std::string authentication_peer(const req_https_t &request) {
    return net::addr_to_normalized_string(request->remote_endpoint().address());
  }

  /**
   * @brief Write a non-cacheable JSON authentication response.
   *
   * @param response HTTPS response.
   * @param status HTTP status.
   * @param body JSON response body.
   */
  void write_auth_json(const resp_https_t &response, SimpleWeb::StatusCode status,
                       const nlohmann::json &body) {
    SimpleWeb::CaseInsensitiveMultimap headers {
      {"Content-Type", "application/json"},
      {"Cache-Control", "no-store"},
      {"Pragma", "no-cache"},
    };
    response->write(status, body.dump(), headers);
    response->close_connection_after_response = true;
  }

  /**
   * @brief Convert one internal PAM step to the HTTPS schema.
   *
   * @param step Internal authentication state.
   * @return JSON response without credential data.
   */
  nlohmann::json auth_step_json(const plank::auth::web_auth_step_t &step) {
    using state_e = plank::auth::step_t::state_e;
    nlohmann::json body;
    if (step.state == state_e::challenge) {
      body["state"] = "challenge";
      body["conversation_id"] = step.conversation_id;
      body["messages"] = nlohmann::json::array();
      for (const auto &prompt : step.prompts) {
        body["messages"].push_back({{"style", prompt.style}, {"text", prompt.text}});
      }
    } else if (step.state == state_e::authenticated) {
      body["state"] = "authenticated";
      body["session_token"] = step.session_token;
      body["expires_in"] = 300;
      // Advisory UI state, published only after PAM succeeds. Stream launch
      // still independently enforces active-desktop ownership and generation.
      body["desktop_stage"] = plank::session::confirmed_desktop_stage();
    } else {
      body["state"] = "denied";
      body["phase"] = static_cast<std::uint16_t>(step.phase);
      body["pam_status"] = step.pam_status;
    }
    return body;
  }

  /**
   * @brief Read a bounded JSON request body without logging it.
   *
   * @param request HTTPS request.
   * @return Parsed JSON object, or null on malformed input.
   */
  nlohmann::json read_auth_json(const req_https_t &request) {
    std::ostringstream stream;
    stream << request->content.rdbuf();
    std::string content = stream.str();
    if (content.size() > 64U * 1024U) {
      if (!content.empty()) {
        explicit_bzero(content.data(), content.size());
      }
      return nullptr;
    }
    auto body = nlohmann::json::parse(content, nullptr, false);
    if (!content.empty()) {
      explicit_bzero(content.data(), content.size());
    }
    return body;
  }

  /**
   * @brief Begin a network PAM conversation.
   *
   * @param response HTTPS response.
   * @param request HTTPS request carrying only a username.
   */
  void auth_start(const resp_https_t &response, const req_https_t &request) {
    if (!web_auth) {
      write_auth_json(response, SimpleWeb::StatusCode::server_error_service_unavailable,
                      {{"state", "unavailable"}});
      return;
    }
    const auto body = read_auth_json(request);
    if (!body.is_object() || !body.contains("username") || !body["username"].is_string()) {
      write_auth_json(response, SimpleWeb::StatusCode::client_error_bad_request,
                      {{"state", "invalid-request"}});
      return;
    }
    const auto username = body["username"].get<std::string>();
#ifdef _WIN32
    if (body.contains("resume_ticket") && body["resume_ticket"].is_string()) {
      plank::auth::stage_resume_ticket(username, authentication_peer(request),
                                       body["resume_ticket"].get<std::string>());
    }
#endif
    const auto step = web_auth->begin(username, authentication_peer(request));
    write_auth_json(response, SimpleWeb::StatusCode::success_ok, auth_step_json(step));
  }

  /**
   * @brief Advance a network PAM conversation and build its reply.
   *
   * May wait for a second factor for up to security.second_factor_round_wait_ms,
   * so on Windows it runs on an auth-round worker, never the HTTPS thread.
   *
   * @param conversation_id Opaque conversation identifier.
   * @param peer Normalized TLS peer address.
   * @param responses Prompt responses; erased by the conversation.
   * @param arrived When the HTTPS request arrived; a second-factor round waits until arrived + budget.
   * @return JSON reply body.
   */
  nlohmann::json advance_auth_conversation(const std::string &conversation_id, const std::string &peer,
                                           std::vector<std::string> responses,
                                           std::chrono::steady_clock::time_point arrived) {
    const auto step = web_auth->respond(conversation_id, peer, std::move(responses), arrived);
    auto result = auth_step_json(step);
#ifdef _WIN32
    if (step.state == plank::auth::step_t::state_e::authenticated) {
      if (const auto identity = web_auth->identity(step.session_token, peer)) {
        if (auto ticket = plank::auth::issue_resume_ticket(*identity, peer); !ticket.empty()) {
          result["resume_ticket"] = std::move(ticket);
        }
      }
    }
#endif
    return result;
  }

#ifdef _WIN32
  /**
   * @brief An authentication reply finished by an auth-round worker.
   *
   * Simple-Web-Server sends a response when its last reference is released,
   * posting the write to the connection's strand, so another thread may
   * finish it - but only while the server object exists. Shutdown therefore
   * withdraws every pending reply before the server is destroyed, and a
   * worker that finds its reply withdrawn drops its result.
   */
  struct deferred_auth_reply_t {
    std::mutex mutex;  ///< Guards response.
    resp_https_t response;  ///< Null once sent or withdrawn.
  };

  /// Most sign-in rounds advanced at once. Each lasts at most one round wait
  /// plus the password check, and a busy reply makes the client stop cleanly.
  constexpr std::size_t max_auth_round_workers = 16;
  /// Most rounds advanced at once for one client address, so one client cannot
  /// take every slot or run more than a few password guesses in parallel.
  constexpr std::size_t max_auth_round_workers_per_peer = 4;

  std::mutex deferred_auth_mutex;  ///< Guards deferred_auth_replies.
  std::set<std::shared_ptr<deferred_auth_reply_t>> deferred_auth_replies;  ///< Replies a worker still owes.

  plank::auth::factor_wait::worker_slots_t &auth_round_workers() {
    static plank::auth::factor_wait::worker_slots_t slots {max_auth_round_workers, plank::auth::factor_wait::unlimited_slots, max_auth_round_workers_per_peer};
    return slots;
  }

  /**
   * @brief Drop every reply still owed by a worker; called before the server is destroyed.
   */
  void withdraw_deferred_auth_replies() {
    std::set<std::shared_ptr<deferred_auth_reply_t>> pending;
    {
      std::lock_guard lock {deferred_auth_mutex};
      pending.swap(deferred_auth_replies);
    }
    for (const auto &reply : pending) {
      std::lock_guard lock {reply->mutex};
      reply->response.reset();
    }
  }
#endif

  /**
   * @brief Advance a network PAM conversation.
   *
   * @param response HTTPS response.
   * @param request HTTPS request carrying prompt responses.
   */
  void auth_respond(const resp_https_t &response, const req_https_t &request) {
    // Taken first, on the io thread: the client's 5 s timeout started when it sent this request.
    const auto arrived = std::chrono::steady_clock::now();
    auto body = read_auth_json(request);
    if (!web_auth || !body.is_object() || !body.contains("conversation_id") ||
        !body["conversation_id"].is_string() || !body.contains("responses") ||
        !body["responses"].is_array() || body["responses"].size() > 64) {
      write_auth_json(response, SimpleWeb::StatusCode::client_error_bad_request,
                      {{"state", "invalid-request"}});
      return;
    }
    std::vector<std::string> responses;
    for (auto &item : body["responses"]) {
      if (!item.is_string()) {
        for (auto &value : responses) {
          explicit_bzero(value.data(), value.size());
        }
        write_auth_json(response, SimpleWeb::StatusCode::client_error_bad_request,
                        {{"state", "invalid-request"}});
        return;
      }
      responses.push_back(item.get<std::string>());
      auto &stored = item.get_ref<std::string &>();
      if (!stored.empty()) {
        explicit_bzero(stored.data(), stored.size());
      }
    }
    auto conversation_id = body["conversation_id"].get<std::string>();
    auto peer = authentication_peer(request);
#ifdef _WIN32
    // A round may wait seconds for a DUO push and this server has one thread,
    // so the round runs on a worker and the reply is sent from there. Other
    // clients' serverinfo polls are answered meanwhile.
    auto &workers = auth_round_workers();
    const auto peer_key = plank::auth::factor_wait::limiter_key(peer);
    if (!workers.try_acquire({}, peer_key)) {
      for (auto &value : responses) {
        explicit_bzero(value.data(), value.size());
      }
      BOOST_LOG(warning) << "PLANK sign-in round refused: "sv << max_auth_round_workers << " rounds already in progress or "sv
                         << max_auth_round_workers_per_peer << " for client "sv << peer;
      write_auth_json(response, SimpleWeb::StatusCode::success_ok, {{"state", "busy"}});
      return;
    }
    auto reply = std::make_shared<deferred_auth_reply_t>();
    reply->response = response;
    {
      std::lock_guard lock {deferred_auth_mutex};
      deferred_auth_replies.insert(reply);
    }
    auto finish = [reply, &workers, peer_key](const nlohmann::json &result) {
      {
        std::lock_guard lock {reply->mutex};
        if (reply->response) {
          write_auth_json(reply->response, SimpleWeb::StatusCode::success_ok, result);
          reply->response.reset();  // sends it
        }
      }
      {
        std::lock_guard lock {deferred_auth_mutex};
        deferred_auth_replies.erase(reply);
      }
      workers.release({}, peer_key);
    };
    // Shared so the password can still be erased if the worker fails to start.
    auto owned = std::make_shared<std::vector<std::string>>(std::move(responses));
    try {
      std::thread([finish, owned, arrived, conversation_id = std::move(conversation_id), peer = std::move(peer)]() {
        platf::set_thread_name("auth-round");
        nlohmann::json result;
        try {
          result = advance_auth_conversation(conversation_id, peer, std::move(*owned), arrived);
        } catch (const std::exception &e) {
          BOOST_LOG(error) << "PLANK sign-in round failed: "sv << e.what();
          result = auth_step_json({});  // denied
        }
        finish(result);
      }).detach();
    } catch (const std::system_error &e) {
      for (auto &value : *owned) {
        explicit_bzero(value.data(), value.size());
      }
      BOOST_LOG(error) << "PLANK sign-in round worker could not start: "sv << e.what();
      finish({{"state", "busy"}});
    }
#else
    write_auth_json(response, SimpleWeb::StatusCode::success_ok,
                    advance_auth_conversation(conversation_id, peer, std::move(responses), arrived));
#endif
  }

  /**
   * @brief Extract a bearer token without authenticating it.
   *
   * @param request HTTPS request.
   * @return Token view backed by the request headers, or an empty view.
   */
  std::string_view bearer_token(const req_https_t &request) {
    const auto header = request->header.find("Authorization");
    constexpr std::string_view prefix = "Bearer ";
    if (header == request->header.end() || !header->second.starts_with(prefix)) {
      return {};
    }
    return std::string_view {header->second}.substr(prefix.size());
  }

  /**
   * @brief Extract and validate a peer-bound bearer token.
   *
   * @param request HTTPS request.
   * @return True when its token authorizes the peer.
   */
  bool authenticated(const req_https_t &request) {
    const auto token = bearer_token(request);
    return !token.empty() && web_auth &&
           web_auth->authorize(token, authentication_peer(request));
  }

  /**
   * @brief Retain the request's PAM session for a streaming launch.
   *
   * @param request Authorized HTTPS request.
   * @return Type-erased PAM session lifetime, or null on failure.
   */
  std::string authenticated_identity(const req_https_t &request) {
    if (!web_auth) {
      return {};
    }
    return web_auth->identity(bearer_token(request), authentication_peer(request)).value_or(std::string {});
  }

  std::shared_ptr<void> claim_authentication_session(const req_https_t &request) {
    return web_auth ? web_auth->claim(bearer_token(request), authentication_peer(request)) : nullptr;
  }

  /**
   * @brief Verify that a request's PAM account owns this user-service process.
   *
   * @param request Authorized HTTPS request.
   * @return True when the authenticated account UID matches the active desktop.
   */
  std::optional<uid_t> authenticated_account_uid_for_desktop(
    const req_https_t &request
  ) {
    if (!web_auth) {
      return std::nullopt;
    }
    const auto token = bearer_token(request);
    const auto identity = web_auth->identity(token, authentication_peer(request));
    if (!identity) {
      return std::nullopt;
    }
    const auto uid = plank::auth::account_uid(*identity);
#ifdef _WIN32
    // RIDs collide across domains; Windows authorizes by full SID.
    const bool attested = uid && plank::session::supervisor_attests_account_name_for_active_seat0(*identity);
#else
    const bool attested = uid && plank::session::supervisor_attests_account_for_active_seat0(*uid);
#endif
    if (!attested) {
#ifdef _WIN32
      // Supervisor override: a member of the admin group (admin_group, default
      // BUILTIN\Administrators) who has authenticated may attach to the active
      // desktop even when a different account owns the seat, the way a console
      // support tool can. Off unless admin_desktop_override is enabled. The
      // returned uid is the admin's own, so the display lease is keyed to them.
      if (uid && config::plank_auth.admin_desktop_override &&
          plank::auth::account_is_plank_admin(*identity)) {
        BOOST_LOG(warning) << "PLANK admin desktop override: attaching "sv << *identity
                           << " to the active seat, which another account owns"sv;
        return uid;
      }
#endif
      web_auth->cancel(token);
      BOOST_LOG(warning) << "Rejecting PLANK stream for an account that is not authorized for the active desktop"sv;
      return std::nullopt;
    }
    return uid;
  }

  /**
   * @brief Return a GameStream-compatible authorization failure.
   *
   * @param response HTTPS response.
   * @param request Rejected request.
   * @return False for convenient handler guards.
   */
  bool require_authentication(const resp_https_t &response, const req_https_t &request) {
    if (authenticated(request)) {
      return true;
    }
    pt::ptree tree;
    tree.put("root.<xmlattr>.status_code", 401);
    tree.put("root.<xmlattr>.query", request->path);
    tree.put("root.<xmlattr>.status_message", "Operating-system authentication required.");
    std::ostringstream data;
    pt::write_xml(data, tree);
    response->write(data.str());
    response->close_connection_after_response = true;
    return false;
  }

  struct live_layout_t {
    std::string startup_kind;
    std::string kind;
    bool virtual_layout {};
    std::vector<std::string> virtual_modes;
    /// Mode the host set when it could not serve the first virtual mode as
    /// asked; empty when the request was served exactly.
    std::string applied_mode_1;
    bool temporary_physical_lease {};
    uid_t lease_uid {};
  };

  live_layout_t live_display_layout(
    const std::vector<platf::display_info_t> &outputs
  ) {
    live_layout_t result;
    // The protocol field describes the concrete boot topology, while the
    // administrator setting is now a physical/virtual policy. Virtual hosts
    // always initialize one 1920x1080 output before bookmark negotiation.
    result.startup_kind = config::sunshine.startup_layout == "virtual" ?
      "single" : "physical";
    if (const auto runtime = plank::session::read_runtime_display_state(
          runtime_display_state
        )) {
      result.kind = runtime->layout;
      result.virtual_layout = true;
      result.virtual_modes = {runtime->mode_1};
      if (!runtime->mode_2.empty()) result.virtual_modes.push_back(runtime->mode_2);
      result.applied_mode_1 = runtime->applied_mode_1;
      result.temporary_physical_lease = true;
      result.lease_uid = runtime->lease_uid;
      return result;
    }
    result.virtual_layout = result.startup_kind != "physical";
    result.kind = !result.virtual_layout ? "physical" :
      outputs.size() == 1 ? "single" :
      outputs.size() == 2 ? "dual-horizontal" : "unhealthy";
    if (result.virtual_layout) {
      for (const auto &output : outputs) {
        result.virtual_modes.push_back(
          std::format("{}x{}", output.width, output.height)
        );
      }
    }
    return result;
  }


  /**
   * @brief The displays a leased layout streams.
   *
   * A workstation keeps its other displays, and gains virtual ones from other
   * remote-desktop software. Reporting any of them contradicts the lease: a
   * one-screen lease names one mode, and both the client and the host's own
   * binding check refuse a layout claiming one mode for two outputs. Until
   * one-screen sessions were allowed on a workstation with two displays, this
   * could not arise.
   *
   * @param outputs Every output the capture reports, ordered left to right.
   * @param layout Live layout, which answers from the lease when one is held.
   * @return The leased displays, or every output when no lease is held.
   */
  std::vector<platf::display_info_t> leased_outputs(
    std::vector<platf::display_info_t> outputs,
    const live_layout_t &layout
  ) {
#ifdef _WIN32
    if (!layout.temporary_physical_lease || outputs.empty()) {
      return outputs;
    }
    const auto streamable = plank::display_arrange::streamable_displays();
    const auto is_streamable = [&streamable](const std::string &name) {
      return std::any_of(streamable.begin(), streamable.end(),
                         [&name](const auto &display) { return display.name == name; });
    };
    std::vector<platf::display_info_t> leased;
    for (const auto &output : outputs) {
      if (!is_streamable(output.name)) {
        continue;
      }
      // One screen is the display whose mode was changed, which is the one
      // the capture uses: the Windows primary.
      if (layout.kind == "single" && !output.primary) {
        continue;
      }
      leased.push_back(output);
    }
    if (leased.empty()) {
      // Nothing matched, which means the names the capture reports and the
      // names Windows arranges by have diverged. Say so rather than publish a
      // topology that contradicts the lease.
      BOOST_LOG(warning)
        << "Leased layout "sv << layout.kind
        << " matched none of the capture's outputs; reporting them all"sv;
      return outputs;
    }
    BOOST_LOG(info) << "Leased layout "sv << layout.kind << " streams "sv
                    << leased.size() << " of "sv << outputs.size() << " output(s)"sv;
    return leased;
#else
    (void) layout;
    return outputs;
#endif
  }

  /**
   * @brief Feature bits each client declared at its last launch or resume.
   *
   * The topology request carries no feature bits, so the host remembers what
   * the same client declared and narrows the list it publishes to match. The
   * store is kept across restarts in plank-client-flags.json beside the state
   * file, so a client is refused for a retry at most once ever.
   */
  std::mutex client_flags_mutex;
  plank::topology::client_flag_store client_flag_cache;
  bool client_flags_loaded = false;

  fs::path client_flags_path() {
    return fs::path(config::nvhttp.file_state).parent_path() / "plank-client-flags.json";
  }

  /// Caller holds client_flags_mutex.
  void load_client_flags_locked() {
    if (client_flags_loaded) {
      return;
    }
    client_flags_loaded = true;
    std::ifstream in(client_flags_path(), std::ios::binary);
    if (!in) {
      return;
    }
    std::stringstream text;
    text << in.rdbuf();
    client_flag_cache = plank::topology::client_flag_store::from_json(text.str());
  }

  /// Caller holds client_flags_mutex. Writes a temporary file and renames it.
  void save_client_flags_locked() {
    const auto path = client_flags_path();
    auto temporary = path;
    temporary += ".tmp";
    std::error_code ec;
    {
      std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
      if (!out) {
        BOOST_LOG(warning) << "Couldn't write "sv << temporary.string();
        return;
      }
      out << client_flag_cache.to_json().dump();
    }
    fs::rename(temporary, path, ec);
    if (ec) {
      BOOST_LOG(warning) << "Couldn't replace "sv << path.string() << ": "sv << ec.message();
      fs::remove(temporary, ec);
    }
  }

  /**
   * @brief Key a client by its authenticated account and address.
   *
   * Two accounts behind one NAT address stay separate. When the request has no
   * authenticated account the address alone is used.
   */
  std::string client_flags_key(const req_https_t &request) {
    const auto peer = authentication_peer(request);
    const auto identity = authenticated_identity(request);
    return identity.empty() ? "ip:" + peer : "id:" + identity + "|" + peer;
  }

  std::optional<std::uint32_t> known_client_flags(const std::string &key) {
    std::scoped_lock lock {client_flags_mutex};
    load_client_flags_locked();
    return client_flag_cache.lookup(key);
  }

  void remember_client_flags(const std::string &key, std::uint32_t flags) {
    std::scoped_lock lock {client_flags_mutex};
    load_client_flags_locked();
    if (client_flag_cache.record(key, flags)) {
      save_client_flags_locked();
    }
  }

  /**
   * @brief Whether the manual one-screen file exists on this host.
   */
  bool one_screen_file_present() {
#ifdef _WIN32
    std::error_code ec;
    return fs::exists(R"(C:\ProgramData\PLANK\one-screen)", ec);
#else
    return false;
#endif
  }

  /**
   * @brief Pick the output a one-screen session shows: the primary, else the first.
   */
  const platf::display_info_t &primary_output(const std::vector<platf::display_info_t> &outputs) {
    const auto primary = std::find_if(outputs.begin(), outputs.end(), [](const auto &output) {
      return output.primary;
    });
    return primary == outputs.end() ? outputs.front() : *primary;
  }

  /**
   * @brief Publish only the primary output when the client cannot use two screens.
   *
   * Clients without the Windows two-screen capability (older Mac and Linux
   * clients) lay out every published output, but a Windows host captures only
   * one output for them, so with two monitors they size the stream and map the
   * mouse for both and get one shrunk into it. In the default auto mode a
   * client whose feature bits lack the two-screen bit is shown just the
   * primary output. C:\ProgramData\PLANK\one-screen, or one_screen = always,
   * does the same for every client. Removing the file restores the full list.
   * No restart.
   *
   * @param outputs Outputs about to be published.
   * @param client_flags The client's feature bits when known.
   * @return The primary output alone when narrowing applies, otherwise @p outputs.
   */
  std::vector<platf::display_info_t> one_screen_outputs(std::vector<platf::display_info_t> outputs,
                                                        std::optional<std::uint32_t> client_flags) {
#ifdef _WIN32
    if (!plank::topology::publish_single_output(
          plank::topology::parse_one_screen_mode(config::video.plank_one_screen),
          one_screen_file_present(), client_flags, outputs.size())) {
      return outputs;
    }
    const auto primary = primary_output(outputs);
    BOOST_LOG(info) << "One-screen mode: publishing only "sv << primary.name;
    return {primary};
#else
    (void) client_flags;
    return outputs;
#endif
  }

  nlohmann::json output_topology_json(std::optional<std::uint32_t> client_flags) {
    auto outputs = video::output_topology();
    std::sort(outputs.begin(), outputs.end(), [](const auto &left, const auto &right) {
      return std::tie(left.x, left.y, left.id) < std::tie(right.x, right.y, right.id);
    });
    const auto leased_layout = live_display_layout(outputs);

    // The generation fingerprints the workstation's own outputs and is what a
    // launch compares its token against, so it is taken before the lease
    // narrows the list. Computing it from the leased subset made every launch
    // disagree with the topology the client had just read.
    const auto generation = video::output_topology_generation(outputs);

    // A leased layout describes the screens being streamed, and both the
    // published topology and the binding check below must agree about which
    // those are.
    outputs = one_screen_outputs(leased_outputs(std::move(outputs), leased_layout), client_flags);

    int min_x = 0;
    int min_y = 0;
    int max_x = 0;
    int max_y = 0;
    bool first = true;
    for (const auto &output : outputs) {
      if (first) {
        min_x = output.x;
        min_y = output.y;
        max_x = output.x + output.width;
        max_y = output.y + output.height;
        first = false;
      } else {
        min_x = std::min(min_x, output.x);
        min_y = std::min(min_y, output.y);
        max_x = std::max(max_x, output.x + output.width);
        max_y = std::max(max_y, output.y + output.height);
      }
    }

    const auto &live_layout = leased_layout;
    nlohmann::json virtual_modes = live_layout.virtual_modes;
    nlohmann::json allowed_layouts = nlohmann::json::array();
    if (live_layout.startup_kind == "physical") {
      allowed_layouts.push_back("physical");
    }
    allowed_layouts.push_back("single");
    allowed_layouts.push_back("dual-horizontal");
    nlohmann::json body {
      {"schema_version", plank_topology_version},
      {"feature_flags", plank_topology_features},
      {"layout", {
        {"kind", live_layout.kind},
        {"virtual", live_layout.virtual_layout},
        {"virtual_modes", virtual_modes},
        {"output_count", outputs.size()},
        {"startup_kind", live_layout.startup_kind},
        {"allowed_kinds", allowed_layouts},
      }},
      {"outputs", nlohmann::json::array()},
    };
    for (std::size_t index = 0; index < outputs.size(); ++index) {
      const auto &output = outputs[index];
      const std::string configured_mode = !live_layout.virtual_layout ? std::string {} :
        index < live_layout.virtual_modes.size() ? live_layout.virtual_modes[index] :
                                                   std::string {};
      body["outputs"].push_back({
        {"id", output.id},
        {"name", output.name},
        {"x", output.x},
        {"y", output.y},
        {"width", output.width},
        {"height", output.height},
        {"rotation", output.rotation},
        {"refresh_millihz", output.refresh_millihz},
        {"primary", output.primary},
        {"virtual", live_layout.virtual_layout},
        {"configured_mode", configured_mode},
        {"source_rect", {
          {"x", output.x - min_x},
          {"y", output.y - min_y},
          {"width", output.width},
          {"height", output.height},
        }},
      });
    }
    body["desktop"] = {
      {"x", min_x}, {"y", min_y}, {"width", max_x - min_x}, {"height", max_y - min_y},
    };
    body["generation"] = generation;
    return body;
  }

  bool bind_host_layout(session_stream::launch_session_t &session,
                        std::vector<platf::display_info_t> &outputs,
                        uid_t authenticated_uid,
                        pt::ptree &tree,
                        bool just_transitioned = false,
                        bool *transitioned = nullptr) {
    if (session.plank_protocol_version != plank_topology_version ||
        (session.plank_feature_flags & plank_feature_fixed_transport_mtu) == 0 ||
        (session.plank_feature_flags & plank_feature_host_layout_binding) == 0 ||
        (session.plank_feature_flags & plank_feature_independent_virtual_modes) == 0 ||
        (session.plank_feature_flags & plank_feature_dynamic_host_layout) == 0 ||
        (session.plank_feature_flags & plank_feature_temporary_physical_layout) == 0 ||
        (session.plank_feature_flags & plank_feature_session_takeover) == 0 ||
        session.host_layout.empty()) {
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Missing PLANK host-layout binding");
      return false;
    }

    const auto live_layout = live_display_layout(outputs);
    // Every check below judges the leased screens, not every display the
    // workstation happens to have attached.
    const auto bound_outputs = leased_outputs(outputs, live_layout);

    std::vector<std::reference_wrapper<const platf::display_info_t>> ordered_outputs;
    ordered_outputs.reserve(bound_outputs.size());
    for (const auto &output : bound_outputs) {
      ordered_outputs.emplace_back(output);
    }
    std::sort(ordered_outputs.begin(), ordered_outputs.end(), [](const auto &left, const auto &right) {
      const auto &l = left.get();
      const auto &r = right.get();
      return std::tie(l.x, l.y, l.id) < std::tie(r.x, r.y, r.id);
    });
    if (!plank::topology::layout_allowed_by_startup_layout(
          session.host_layout, live_layout.startup_kind
        )) {
      tree.put("root.<xmlattr>.status_code", 409);
      tree.put(
        "root.<xmlattr>.status_message",
        "The requested display layout is not supported by this workstation"
      );
      return false;
    }
    const auto &actual_layout = live_layout.kind;
    const auto actual_mode_1 = live_layout.virtual_layout &&
      !live_layout.virtual_modes.empty() ? live_layout.virtual_modes[0] : std::string {};
    const auto actual_mode_2 = actual_layout == "dual-horizontal" ?
      live_layout.virtual_modes.size() > 1 ? live_layout.virtual_modes[1] : std::string {} :
      std::string {};
    const auto validation = plank::topology::validate_layout_binding(
      session.host_layout,
      session.virtual_mode_1,
      session.virtual_mode_2,
      actual_layout,
      actual_mode_1,
      actual_mode_2,
      bound_outputs.size()
    );
    if (validation == plank::topology::layout_error::invalid_request) {
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Invalid PLANK host-layout binding");
      return false;
    }
    if (validation == plank::topology::layout_error::mismatch) {
      const auto transition = plank::session::request_display_transition({
        plank::session::display_request_t::action_t::acquire,
        session.host_layout, session.virtual_mode_1, session.virtual_mode_2,
        authenticated_uid
      });
      if (transition == plank::session::display_request_status::submitted) {
#ifdef _WIN32
        // The Windows host applies the change before it answers, so the
        // display is usually already in the new mode. Look again now, with no
        // wait, and carry on when the capture reports it; a client that does
        // not retry then connects first time. If the capture has not caught
        // up, answer 425 as before.
        if (!just_transitioned) {
          if (transitioned != nullptr) {
            *transitioned = true;
          }
          outputs = video::output_topology();
          BOOST_LOG(info) << "PLANK host display transition applied; rechecking the layout"sv;
          return bind_host_layout(session, outputs, authenticated_uid, tree, true, transitioned);
        }
#endif
        tree.put("root.<xmlattr>.status_code", 425);
        tree.put("root.<xmlattr>.status_message",
                 "PLANK host display transition started");
        return false;
      }
      if (transition == plank::session::display_request_status::wrong_user) {
        tree.put("root.<xmlattr>.status_code", 423);
        tree.put("root.<xmlattr>.status_message",
                 "Only the active desktop user may change its display layout");
        return false;
      }
      tree.put("root.<xmlattr>.status_code", 503);
      tree.put(
        "root.<xmlattr>.status_message",
        "Host display layout transition is currently unavailable"
      );
      return false;
    }
    if (validation == plank::topology::layout_error::unhealthy) {
      if (just_transitioned) {
        // The displays were rearranged a moment ago and the capture does not
        // list them all yet: let the client retry, as for a mode not yet live,
        // rather than give the displays back and fail the session.
        tree.put("root.<xmlattr>.status_code", 425);
        tree.put("root.<xmlattr>.status_message",
                 "PLANK host display transition started");
        return false;
      }
      tree.put("root.<xmlattr>.status_code", 409);
      tree.put("root.<xmlattr>.status_message", "Configured host display layout is not healthy");
      return false;
    }
    if (live_layout.virtual_layout) {
      // A substituted mode is what the display is actually in.
      // The substitute is any size the display supports, not only one of the
      // sizes a client can name, so it is parsed rather than looked up.
      const auto mode_1 = live_layout.applied_mode_1.empty() ?
                            plank::topology::virtual_mode_size(actual_mode_1) :
                            plank::topology::parse_mode_size(live_layout.applied_mode_1);
      const bool first_matches = ordered_outputs[0].get().width == mode_1.width &&
                                 ordered_outputs[0].get().height == mode_1.height;
      bool second_matches = true;
      if (actual_layout == "dual-horizontal") {
        const auto mode_2 = plank::topology::virtual_mode_size(actual_mode_2);
        second_matches = ordered_outputs[1].get().width == mode_2.width &&
                         ordered_outputs[1].get().height == mode_2.height &&
                         ordered_outputs[1].get().x ==
                           ordered_outputs[0].get().x + mode_1.width;
      }
      if (!first_matches || !second_matches) {
        if (just_transitioned) {
          // The change was applied but the capture still reports the old
          // mode: let the client retry rather than fail the session.
          tree.put("root.<xmlattr>.status_code", 425);
          tree.put("root.<xmlattr>.status_message",
                   "PLANK host display transition started");
          return false;
        }
        tree.put("root.<xmlattr>.status_code", 409);
        tree.put("root.<xmlattr>.status_message", "Configured host display modes are not live");
        return false;
      }
    }
    if (live_layout.temporary_physical_lease) {
      if (live_layout.lease_uid != authenticated_uid) {
        tree.put("root.<xmlattr>.status_code", 423);
        tree.put("root.<xmlattr>.status_message",
                 "The temporary workstation display layout belongs to another account");
        return false;
      }
      session.plank_display_lease = true;
      session.plank_display_lease_uid = authenticated_uid;
    }
    return true;
  }

  void output_topology(const resp_https_t &response, const req_https_t &request) {
    // A client may declare itself with plankFeatureFlags; otherwise fall back
    // to what this address declared at its last launch.
    std::optional<std::uint32_t> client_flags;
    const auto query = request->parse_query_string();
    if (const auto declared = query.find("plankFeatureFlags"); declared != query.end()) {
      client_flags = static_cast<std::uint32_t>(util::from_view(declared->second));
    } else {
      client_flags = known_client_flags(client_flags_key(request));
    }
    write_auth_json(response, SimpleWeb::StatusCode::success_ok, output_topology_json(client_flags));
  }

#ifdef _WIN32
  /**
   * @brief Report or change the optional NDI screen output.
   *
   * GET or POST /plank/ndi reports the state; adding state=on or state=off
   * changes it. Changing is for the account that owns the desktop and for PLANK
   * administrators only: a viewer in a shared screen session is refused. The
   * work is handed to the NDI supervisor thread, so this never waits for the
   * helper to start or stop.
   */
  void ndi_control(const resp_https_t &response, const req_https_t &request) {
    const auto query = request->parse_query_string();
    const auto requested = query.find("state");
    const auto identity = authenticated_identity(request);

    auto write_state = [&](SimpleWeb::StatusCode status, const char *error) {
      const auto current = platf::ndi_output::status();
      nlohmann::json body;
      body["state"] = std::string {plank::ndi::report_text(current.report)};
      if (!current.source_names.empty()) {
        body["source"] = current.source_names;
      }
      if (error) {
        body["error"] = error;
      }
      write_auth_json(response, status, body);
    };

    if (requested == query.end()) {
      write_state(SimpleWeb::StatusCode::success_ok, nullptr);
      return;
    }

    const auto text = requested->second;
    bool on = false;
    if (text == "on") {
      on = true;
    } else if (text != "off") {
      write_state(SimpleWeb::StatusCode::client_error_bad_request, "state must be on or off");
      return;
    }

    const bool is_owner = !identity.empty() &&
                          plank::session::desktop_owner_relation(identity) == plank::session::desktop_owner_e::same;
    const bool is_admin = !identity.empty() && plank::auth::account_is_plank_admin(identity);
    if (!plank::ndi::may_toggle(is_owner, is_admin)) {
      BOOST_LOG(warning) << "Refusing NDI switch "sv << text << " for "sv << identity
                         << ": only the desktop owner or a PLANK admin may change it"sv;
      write_state(SimpleWeb::StatusCode::client_error_forbidden, "Only the desktop owner or an administrator can change NDI");
      return;
    }

    switch (platf::ndi_output::set_enabled(on, stream::session::running_count() > 0, identity)) {
      case platf::ndi_output::toggle_result_e::ok:
        write_state(SimpleWeb::StatusCode::success_ok, nullptr);
        break;
      case platf::ndi_output::toggle_result_e::always_on:
        write_state(SimpleWeb::StatusCode::client_error_conflict, "NDI is always on on this host (ndi_output = on)");
        break;
      case platf::ndi_output::toggle_result_e::unavailable:
        write_state(SimpleWeb::StatusCode::client_error_conflict, "NDI is not available on this host");
        break;
    }
  }
#endif

  bool bind_topology_generation(session_stream::launch_session_t &session,
                                const std::vector<platf::display_info_t> &outputs,
                                pt::ptree &tree) {
    // Bind the requested output layout atomically at launch. Do not poll the
    // display server from the capture callback: NVIDIA/X11 enumeration can
    // block physical presentation as well as the capture pipeline.
    if ((session.plank_feature_flags & plank_feature_topology_generation) == 0) {
      session.topology_generation.clear();
      return true;
    }
    if (session.plank_protocol_version != plank_topology_version ||
        session.topology_generation.empty()) {
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Missing PLANK topology generation");
      return false;
    }
    const auto current_generation = video::output_topology_generation(outputs);
    if (session.topology_generation != current_generation) {
      tree.put("root.<xmlattr>.status_code", 409);
      tree.put("root.<xmlattr>.status_message", "Host output topology changed; refresh and retry");
      return false;
    }
    return true;
  }

  /// What resolving the output did to the host, beyond success or failure.
  struct select_output_outcome_t {
    bool transitioned {};  ///< This request applied a display transition.
    bool lease_held {};  ///< The account's display lease is held once the output is resolved, from this or an earlier request.
    bool client_retries {};  ///< A failure means the client retries against the changed displays (425, topology refresh).
  };

  bool resolve_selected_output_impl(session_stream::launch_session_t &session,
                                    uid_t authenticated_uid,
                                    const std::string &client_key,
                                    pt::ptree &tree,
                                    select_output_outcome_t &outcome) {
    bool &transitioned = outcome.transitioned;
    auto outputs = video::output_topology();
    const auto previous_flags = known_client_flags(client_key);
    remember_client_flags(client_key, session.plank_feature_flags);
#ifndef _WIN32
    (void) previous_flags;
#endif
    if (!bind_host_layout(session, outputs, authenticated_uid, tree, false, &transitioned)) {
      return false;
    }
    // The client read the topology before the host changed its displays, so a
    // generation mismatch right after a transition means "retry", as it did
    // before the host began answering without a retry.
    const auto bind_generation_after_transition = [&]() {
      if (bind_topology_generation(session, outputs, tree)) {
        return true;
      }
      if (transitioned) {
        tree.put("root.<xmlattr>.status_code", 425);
        tree.put("root.<xmlattr>.status_message", "PLANK host display transition started");
      }
      // The client re-reads the topology and retries, or retries after the
      // transition settled; either way it expects the displays as they are now.
      outcome.client_retries = true;
      return false;
    };
    if (session.display_mode == "scaled-span" || session.display_mode == "separate-displays") {
      if (session.plank_protocol_version != plank_topology_version ||
          (session.plank_feature_flags & plank_feature_scaled_span) == 0 ||
          (session.display_mode == "separate-displays" &&
           (session.plank_feature_flags & plank_feature_composite_source_regions) == 0) ||
          !session.output_id.empty()) {
        tree.put("root.<xmlattr>.status_code", 400);
        tree.put("root.<xmlattr>.status_message", "Invalid PLANK composite-display negotiation");
        return false;
      }
      if (outputs.empty()) {
        tree.put("root.<xmlattr>.status_code", 409);
        tree.put("root.<xmlattr>.status_message", "Host desktop topology is unavailable");
        return false;
      }
      if (!bind_generation_after_transition()) {
        return false;
      }
      session.output_name.clear();
#ifdef _WIN32
      // Windows joins two outputs into one canvas, which older clients cannot
      // lay out. They get the primary output alone, which is also what the
      // topology publishes to them, so the picture and the mouse agree.
      const bool two_screen_client =
        (session.plank_feature_flags & plank_topology_two_screen_capture) != 0;
      const auto leased = leased_outputs(outputs, live_display_layout(outputs));
      const auto mode = plank::topology::parse_one_screen_mode(config::video.plank_one_screen);
      if (plank::topology::launch_needs_topology_refresh(
            mode, one_screen_file_present(), previous_flags, session.plank_feature_flags, leased.size())) {
        // The client laid out the topology published for its remembered flags
        // (or both screens, if unknown), which differs from what this launch
        // captures. The new flags are already stored; have it read again.
        tree.put("root.<xmlattr>.status_code", 409);
        tree.put("root.<xmlattr>.status_message", "Host output topology changed; refresh and retry");
        outcome.client_retries = true;
        return false;
      }
      if (plank::topology::publish_single_output(
            mode, one_screen_file_present(), session.plank_feature_flags, leased.size())) {
        session.span_desktop = false;
        session.output_name = primary_output(leased).capture_name;
        BOOST_LOG(info) << "One-screen mode: capturing only "sv
                        << logging::bracket(session.output_name) << " for "sv << session.display_mode;
        return true;
      }
      session.span_desktop = two_screen_client;
#else
      session.span_desktop = true;
#endif
      BOOST_LOG(info) << "PLANK selected "sv << session.display_mode
                      << " virtual-desktop span"sv;
      return true;
    }
    if (!session.display_mode.empty() && session.display_mode != "single-output") {
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Unknown PLANK display mode");
      return false;
    }
    if (session.output_id.empty()) {
      session.output_name.clear();
      return true;
    }
    if (session.plank_protocol_version != plank_topology_version ||
        (session.plank_feature_flags & plank_feature_selected_output) == 0) {
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Invalid PLANK output negotiation");
      return false;
    }
    if (!bind_generation_after_transition()) {
      return false;
    }
    const auto capture_name = video::resolve_output_capture_name(outputs, session.output_id);
    if (!capture_name) {
      tree.put("root.<xmlattr>.status_code", 409);
      tree.put("root.<xmlattr>.status_message", "Selected host output is no longer available");
      return false;
    }
    session.output_name = *capture_name;
    BOOST_LOG(info) << "PLANK selected output "sv << logging::bracket(session.output_id)
                    << " using capture name "sv << logging::bracket(session.output_name);
    return true;
  }

  /**
   * @brief Resolve the output a launch captures and report what that did to the displays.
   *
   * @param session Launch being resolved.
   * @param authenticated_uid Account that owns the desktop session.
   * @param client_key Key the client's feature flags are remembered under.
   * @param tree Response tree filled on failure.
   * @param outcome Filled with whether this request applied a display transition and whether
   *                a failure means the client retries against the changed displays.
   * @return True when the output was resolved.
   */
  bool resolve_selected_output(session_stream::launch_session_t &session,
                               uid_t authenticated_uid,
                               const std::string &client_key,
                               pt::ptree &tree,
                               select_output_outcome_t &outcome) {
    const bool resolved = resolve_selected_output_impl(session, authenticated_uid, client_key, tree, outcome);
    outcome.lease_held = outcome.transitioned || session.plank_display_lease;
    if (resolved) {
      return true;
    }
    // A 425 is only ever answered for a transition the client is meant to retry.
    if (tree.get<int>("root.<xmlattr>.status_code", 0) == 425) {
      outcome.client_retries = true;
    }
    return false;
  }

  /**
   * @brief Give the host displays back when a launch exits without starting a stream.
   *
   * The lease is otherwise released only when a stream ends. Call this on every exit of
   * launch() and resume() once the output resolution ran; it does nothing for a success,
   * or for an outcome where the client retries against the changed displays (a timer
   * releases the lease if no stream ever starts).
   *
   * @param authenticated_uid Account that owns the lease.
   * @param outcome Result of resolve_selected_output().
   * @param status_code Status the launch is answering with.
   */
  void release_display_lease_after_failed_launch(uid_t authenticated_uid,
                                                 const select_output_outcome_t &outcome,
                                                 int status_code) {
#ifdef _WIN32
    if (plank::topology::should_release_display_lease_on_launch_exit(
          outcome.lease_held, status_code, outcome.client_retries)) {
      BOOST_LOG(warning) << "Launch failed after a display transition; restoring the host displays"sv;
      plank::session::release_display_lease(authenticated_uid);
    }
#else
    (void) authenticated_uid;
    (void) outcome;
    (void) status_code;
#endif
  }

  /**
   * @brief Check the client's capture source before a launch.
   *
   * @param joins_running_capture True for a shared screen viewer whose source matches the
   *        running stream: it reuses that capture, so the readiness probe is skipped. The
   *        probe would fail anyway, because DuplicateOutput is refused for a display this
   *        process is already duplicating.
   */
  bool validate_capture_source(session_stream::launch_session_t &session,
                               pt::ptree &tree,
                               bool joins_running_capture = false) {
    if (session.plank_protocol_version != plank_topology_version ||
        (session.plank_feature_flags &
         plank_feature_capture_source_selection) == 0) {
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message",
               "PLANK capture-source negotiation is required");
      return false;
    }
    if (!plank_capture_source_supported(session.capture_source)) {
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message",
               "Unsupported PLANK capture source");
      return false;
    }
    if (!joins_running_capture && !plank_capture_source_ready(session.capture_source)) {
      tree.put("root.<xmlattr>.status_code", 503);
      tree.put("root.<xmlattr>.status_message",
               "Requested PLANK capture source is unavailable");
      return false;
    }
    return true;
  }

  bool validate_encoder_backend(session_stream::launch_session_t &session,
                                pt::ptree &tree) {
    if (session.plank_protocol_version != plank_topology_version ||
        (session.plank_feature_flags &
         plank_feature_encoder_backend_selection) == 0) {
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message",
               "PLANK encoder-backend negotiation is required");
      return false;
    }
    const bool nvenc_hevc10_mode = session.encoding_mode == "hevc-10-444-nvenc";
    if (!plank::topology::valid_encoding_tuple(
          session.capture_source,
          session.encoder_backend,
          session.encoding_mode)) {
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message",
               "Unsupported PLANK capture and encoding mode combination");
      return false;
    }
    if (session.capture_source == "nvfbc" && nvenc_hevc10_mode &&
        (session.plank_feature_flags &
         plank_feature_nvfbc_hevc10_nvenc) == 0) {
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message",
               "NvFBC HEVC 10-bit NVENC negotiation is required");
      return false;
    }
    const bool exact_mode_available =
      video::encoding_mode_available(session.encoding_mode);
    if (!exact_mode_available) {
      tree.put("root.<xmlattr>.status_code", 503);
      tree.put("root.<xmlattr>.status_message",
               "Requested PLANK encoding mode is unavailable");
      return false;
    }
    return true;
  }

  bool validate_transport_mtu(session_stream::launch_session_t &session,
                              pt::ptree &tree) {
    if (session.plank_protocol_version != plank_topology_version ||
        (session.plank_feature_flags &
         plank_feature_fixed_transport_mtu) == 0 ||
        !plank::topology::valid_quic_udp_payload_mtu(
          session.quic_udp_payload_mtu)) {
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message",
               "A valid fixed PLANK QUIC UDP payload is required");
      return false;
    }
    return true;
  }

  /**
   * @brief Read a named query argument from the HTTP request map.
   *
   * @param args Parsed query-string argument map.
   * @param name Query parameter name to read.
   * @param default_value Value returned when the parameter is absent.
   * @return Query parameter value, default value, or an empty string.
   */
  std::string get_arg(const args_t &args, const char *name, const char *default_value = nullptr) {
    auto it = args.find(name);
    if (it == std::end(args)) {
      if (default_value != nullptr) {
        return std::string(default_value);
      }

      throw std::out_of_range(name);
    }
    return it->second;
  }

  /**
   * @brief Parse an explicitly negotiated active-session takeover request.
   * @return False when omitted, true when requested, or no value when malformed.
   */
  std::optional<bool> session_takeover_requested(const args_t &args) {
    const auto takeover = args.find("plankTakeover"s);
    if (takeover == std::end(args)) {
      return false;
    }
    if (takeover->second != "1"sv) {
      return std::nullopt;
    }
    const auto protocol_version = static_cast<std::uint32_t>(util::from_view(
      get_arg(args, "plankProtocolVersion", "0")
    ));
    const auto feature_flags = static_cast<std::uint32_t>(util::from_view(
      get_arg(args, "plankFeatureFlags", "0")
    ));
    if (protocol_version != plank_topology_version ||
        (feature_flags & plank_feature_session_takeover) == 0) {
      return std::nullopt;
    }
    return true;
  }

  /**
   * @brief Persist the current state to its backing store.
   */
  void save_state() {
    pt::ptree root;
    root.put("root.uniqueid", http::unique_id);

    try {
      pt::write_json(config::nvhttp.file_state, root);
    } catch (std::exception &e) {
      BOOST_LOG(error) << "Couldn't write "sv << config::nvhttp.file_state << ": "sv << e.what();
      return;
    }
  }

  /**
   * @brief Load state from its backing store.
   */
  void load_state() {
    if (!fs::exists(config::nvhttp.file_state)) {
      BOOST_LOG(info) << "File "sv << config::nvhttp.file_state << " doesn't exist"sv;
      http::unique_id = uuid_util::uuid_t::generate().string();
      save_state();
      return;
    }

    pt::ptree tree;
    try {
      pt::read_json(config::nvhttp.file_state, tree);
    } catch (std::exception &e) {
      BOOST_LOG(error) << "Couldn't read "sv << config::nvhttp.file_state << ": "sv << e.what();
      http::unique_id = uuid_util::uuid_t::generate().string();
      return;
    }

    auto unique_id_p = tree.get_optional<std::string>("root.uniqueid");
    if (!unique_id_p) {
      http::unique_id = uuid_util::uuid_t::generate().string();
      save_state();
      return;
    }
    http::unique_id = std::move(*unique_id_p);
  }

  /**
   * @brief Create launch session.
   *
   * @param host_audio Host audio.
   * @param args Arguments forwarded to the callable or parser.
   * @return Constructed launch session object.
   */
  std::shared_ptr<session_stream::launch_session_t> make_launch_session(bool host_audio, const args_t &args) {
    auto launch_session = std::make_shared<session_stream::launch_session_t>();

    launch_session->id = ++session_id_counter;

    launch_session->host_audio = host_audio;
    std::stringstream mode = std::stringstream(get_arg(args, "mode", "0x0x0"));
    // Split mode by the char "x", to populate width/height/fps
    int x = 0;
    std::string segment;
    while (std::getline(mode, segment, 'x')) {
      if (x == 0) {
        launch_session->width = atoi(segment.c_str());
      }
      if (x == 1) {
        launch_session->height = atoi(segment.c_str());
      }
      if (x == 2) {
        launch_session->fps = atoi(segment.c_str());
      }
      x++;
    }
    launch_session->appid = (int) util::from_view(get_arg(args, "appid", "unknown"));
    launch_session->surround_info = (int) util::from_view(get_arg(args, "surroundAudioInfo", "196610"));
    launch_session->surround_params = (get_arg(args, "surroundParams", ""));
    launch_session->continuous_audio = util::from_view(get_arg(args, "continuousAudio", "0"));
    launch_session->enable_hdr = util::from_view(get_arg(args, "hdrMode", "0"));
    launch_session->output_id = get_arg(args, "plankOutputId", "");
    launch_session->display_mode = get_arg(args, "plankDisplayMode", "");
    launch_session->topology_generation = get_arg(args, "plankTopologyGeneration", "");
    launch_session->host_layout = get_arg(args, "plankHostLayout", "");
    launch_session->virtual_mode_1 = get_arg(args, "plankVirtualMode1", "");
    launch_session->virtual_mode_2 = get_arg(args, "plankVirtualMode2", "");
    launch_session->capture_source = get_arg(args, "plankCaptureSource", "");
    launch_session->encoder_backend = get_arg(args, "plankEncoderBackend", "");
    launch_session->encoding_mode = get_arg(args, "plankEncodingMode", "");
    launch_session->quic_udp_payload_mtu =
      static_cast<std::uint32_t>(util::from_view(
        get_arg(args, "plankQuicUdpPayloadMtu", "0")
      ));
    launch_session->plank_protocol_version =
      static_cast<std::uint32_t>(util::from_view(get_arg(args, "plankProtocolVersion", "0")));
    launch_session->plank_feature_flags =
      static_cast<std::uint32_t>(util::from_view(get_arg(args, "plankFeatureFlags", "0")));

    return launch_session;
  }

  template<class T>
  struct tunnel;

  /**
   * @brief HTTPS tunnel session used for encrypted client requests.
   */
  template<>
  struct tunnel<SunshineHTTPS> {
    static auto constexpr to_string = "HTTPS"sv;  ///< To string.
  };

  /**
   * @brief Plain HTTP server wrapper used for non-TLS endpoints.
   */
  template<>
  struct tunnel<SimpleWeb::HTTP> {
    static auto constexpr to_string = "NONE"sv;  ///< To string.
  };

  /**
   * @brief Write req details to the log.
   *
   * @param request HTTP request data from the client.
   */
  template<class T>
  void print_req(std::shared_ptr<typename SimpleWeb::ServerBase<T>::Request> request) {
    BOOST_LOG(debug) << "TUNNEL :: "sv << tunnel<T>::to_string;

    BOOST_LOG(debug) << "METHOD :: "sv << request->method;
    BOOST_LOG(debug) << "DESTINATION :: "sv << request->path;

    for (auto &[name, val] : request->header) {
      if (boost::iequals(name, "Authorization") || boost::iequals(name, "Cookie")) {
        BOOST_LOG(debug) << name << " -- <redacted>"sv;
      } else {
        BOOST_LOG(debug) << name << " -- " << val;
      }
    }

    BOOST_LOG(debug) << " [--] "sv;

    for (auto &[name, val] : request->parse_query_string()) {
      BOOST_LOG(debug) << name << " -- " << val;
    }

    BOOST_LOG(debug) << " [--] "sv;
  }

  /**
   * @brief Return a GameStream HTTP not-found response.
   *
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  template<class T>
  void not_found(std::shared_ptr<typename SimpleWeb::ServerBase<T>::Response> response, std::shared_ptr<typename SimpleWeb::ServerBase<T>::Request> request) {
    print_req<T>(request);

    pt::ptree tree;
    tree.put("root.<xmlattr>.status_code", 404);

    std::ostringstream data;

    pt::write_xml(data, tree);
    response->write(data.str());

    *response
      << "HTTP/1.1 404 NOT FOUND\r\n"
      << data.str();

    response->close_connection_after_response = true;
  }

  /**
   * @brief Get codec mode flags.
   *
   * @return Codec capability bitmask for the exact PLANK profiles.
   */
  uint32_t get_codec_mode_flags() {
    uint32_t codec_mode_flags = SCM_H264;
    if (video::last_encoder_probe_supported_yuv444_for_codec[0] ||
        video::nvenc_direct_supports_h264_444_8bit()) {
      codec_mode_flags |= SCM_H264_HIGH8_444;
    }
    if (video::last_encoder_probe_supported_h264_10bit_444) {
      codec_mode_flags |= SCM_H264_HIGH10_444;
    }
    if (video::last_encoder_probe_supported_yuv444_for_codec[0] ||
        video::last_encoder_probe_supported_h264_10bit_444 ||
        video::nvenc_direct_supports_h264_444_8bit() ||
        video::nvenc_direct_supports_hevc_444_8bit() ||
        video::nvenc_direct_supports_hevc_444_10bit()) {
#if defined(SUNSHINE_BUILD_CUDA) || defined(_WIN32)
      // Windows D3D11 conversion applies the identity-GBR colour vectors too.
      codec_mode_flags |= SCM_IDENTITY_GBR_444;
#endif
    }
    if (video::last_encoder_probe_supported_h264_8bit_422) {
      codec_mode_flags |= SCM_H264_HIGH8_422;
    }
    if (video::last_encoder_probe_supported_h264_10bit_422) {
      codec_mode_flags |= SCM_H264_HIGH10_422;
    }
    if (video::nvenc_direct_supports_hevc_420_8bit() ||
        video::nvenc_direct_supports_hevc_444_8bit() ||
        video::nvenc_direct_supports_hevc_444_10bit()) {
      codec_mode_flags |= SCM_HEVC;
      if (video::nvenc_direct_supports_hevc_444_8bit()) {
        codec_mode_flags |= SCM_HEVC_REXT8_444;
      }
    }
    if (video::nvenc_direct_supports_hevc_444_10bit()) {
      codec_mode_flags |= SCM_HEVC_REXT10_444;
    }
    return codec_mode_flags;
  }

  std::string get_plank_encoding_modes() {
    static constexpr std::array modes {
      "h264-8-422-software"sv,
      "h264-8-444-software"sv,
      "h264-10-422-software"sv,
      "h264-10-444-software"sv,
      "h264-8-444-nvenc"sv,
      "hevc-8-420-nvenc"sv,
      "hevc-8-444-nvenc"sv,
      "hevc-10-444-nvenc"sv,
    };
    std::string result;
    for (const auto mode : modes) {
      if (!video::encoding_mode_available(mode)) {
        continue;
      }
      if (!result.empty()) {
        result += ',';
      }
      result += mode;
    }
    return result;
  }

  /**
   * @brief Build the GameStream server-info response.
   *
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  template<class T>
  void serverinfo(std::shared_ptr<typename SimpleWeb::ServerBase<T>::Response> response, std::shared_ptr<typename SimpleWeb::ServerBase<T>::Request> request) {
    print_req<T>(request);

    int authorization_status = 0;
    if constexpr (std::is_same_v<SunshineHTTPS, T>) {
      authorization_status = authenticated(request) ? 1 : 0;
    }

    auto local_endpoint = request->local_endpoint();

#ifdef _WIN32
    // A host that settled on the software encoder advertises no PLANK modes. Look
    // for the hardware encoder again in the background (rate limited, never waits)
    // so it is usually back by the time someone clicks connect.
    //
    // Check the cheap encoder condition first so hardware-encoder hosts pay nothing,
    // and never use session_count() here: it joins STOPPING sessions, which can take
    // seconds on a status poll. running_count() and launch_session_pending() only read.
    if (video::encoder_is_software_or_missing() && !video::encoder_probe_in_flight() &&
        video::reprobe_precedes_mode_validation(stream::session::running_count() > 0 ||
                                                session_stream::launch_session_pending())) {
      video::kick_encoder_reprobe_async();
    }
#endif

    pt::ptree tree;

    tree.put("root.<xmlattr>.status_code", 200);
    tree.put("root.hostname", config::nvhttp.host_name);

    tree.put("root.appversion", VERSION);
    tree.put("root.GfeVersion", GFE_VERSION);
    tree.put("root.uniqueid", http::unique_id);
    tree.put("root.HttpsPort", net::map_port(PORT_HTTPS));
    tree.put("root.ExternalPort", net::map_port(PORT_HTTPS));
    tree.put("root.PlankAuth", 1);
    tree.put("root.PlankHostMetadataVersion", plank_host_metadata_version);
    tree.put("root.PlankHostVersion", PROJECT_VERSION);
    tree.put("root.PlankWorkerInstance", worker_instance_id());
    tree.put("root.PlankTopologyVersion", plank_topology_version);
    tree.put("root.PlankFeatureFlags", advertised_feature_flags());
    tree.put("root.PlankCaptureSources", plank_capture_sources());
    tree.put("root.PlankEncoderBackends", "software-cuda,nvenc-direct");
    tree.put("root.PlankEncodingModes", get_plank_encoding_modes());
    tree.put("root.MaxLumaPixelsHEVC",
             video::nvenc_direct_supports_hevc_420_8bit() ||
                 video::nvenc_direct_supports_hevc_444_8bit() ||
                 video::nvenc_direct_supports_hevc_444_10bit() ?
               "1869449984" : "0");

    // Moonlight clients track LAN IPv6 addresses separately from LocalIP which is expected to
    // always be an IPv4 address. If we return that same IPv6 address here, it will clobber the
    // stored LAN IPv4 address. To avoid this, we need to return an IPv4 address in this field
    // when we get a request over IPv6.
    //
    // HACK: We should return the IPv4 address of local interface here, but we don't currently
    // have that implemented. For now, we will emulate the behavior of GFE+GS-IPv6-Forwarder,
    // which returns 127.0.0.1 as LocalIP for IPv6 connections. Moonlight clients with IPv6
    // support know to ignore this bogus address.
    if (local_endpoint.address().is_v6() && !local_endpoint.address().to_v6().is_v4_mapped()) {
      tree.put("root.LocalIP", "127.0.0.1");
    } else {
      tree.put("root.LocalIP", net::addr_to_normalized_string(local_endpoint.address()));
    }

    const uint32_t codec_mode_flags = get_codec_mode_flags();
    tree.put("root.ServerCodecModeSupport", codec_mode_flags);

    auto current_appid = authorization_status == 1 ? proc::proc.running() : 0;
    // This compatibility-shaped field reports PAM bearer authorization.
    tree.put("root.PairStatus", authorization_status);
    tree.put("root.currentgame", current_appid);
    // Whether anyone is streaming, so clients can warn before taking over.
    const bool stream_active = stream::session::running_count() > 0;
    tree.put("root.PlankStreamActive", stream_active ? 1 : 0);
    // PLANK 1.1 clients show "In Session" from this nameless bit: a stream owns
    // the host (or is being admitted), or someone is signed in at the desktop.
    bool occupied = stream_active || session_stream::launch_session_pending();
#ifdef _WIN32
    occupied = occupied || !plank::session::signed_in_account().empty();
#endif
    tree.put("root.PlankOccupied", occupied ? 1 : 0);
    // What a shared screen viewer must match; only for authorized requests.
    if (authorization_status == 1 && config::plank_auth.shared_screen) {
      if (const auto shared = session_stream::shared_stream()) {
        tree.put("root.PlankSharedStreamMode", std::to_string(shared->width) + 'x' +
                                                 std::to_string(shared->height) + 'x' +
                                                 std::to_string(shared->fps));
        tree.put("root.PlankSharedStreamEncodingMode", shared->encoding_mode);
        tree.put("root.PlankSharedStreamCaptureSource", shared->capture_source);
        tree.put("root.PlankSharedStreamEncoderBackend", shared->encoder_backend);
        tree.put("root.PlankSharedStreamBitrateKbps", shared->bitrate_kbps);
        tree.put("root.PlankSharedStreamAudioChannels", shared->audio_channels);
        tree.put("root.PlankSharedStreamViewers", stream::session::visible_viewer_count());
      }
    }
#ifdef _WIN32
    // The Windows account at the desktop is shown only to admin-group members.
    if constexpr (std::is_same_v<SunshineHTTPS, T>) {
      if (authorization_status == 1 && plank::auth::account_is_plank_admin(authenticated_identity(request))) {
        tree.put("root.PlankSignedInUser", plank::session::signed_in_account());
      }
      // Optional NDI screen output; absent when this host has no NDI support configured.
      if (authorization_status == 1) {
        const auto ndi = platf::ndi_output::status();
        tree.put("root.PlankNdi", std::string {plank::ndi::report_text(ndi.report)});
        if (!ndi.source_names.empty()) {
          tree.put("root.PlankNdiSource", ndi.source_names);
        }
      }
    }
#endif
    tree.put("root.state", current_appid > 0 ? "SUNSHINE_SERVER_BUSY" : "SUNSHINE_SERVER_FREE");

    std::ostringstream data;

    pt::write_xml(data, tree);
    response->write(data.str());
    response->close_connection_after_response = true;
  }

  /**
   * @brief Build the GameStream application list response.
   *
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  void applist(resp_https_t response, req_https_t request) {
    print_req<SunshineHTTPS>(request);

    pt::ptree tree;

    auto g = util::fail_guard([&]() {
      std::ostringstream data;

      pt::write_xml(data, tree);
      response->write(data.str());
      response->close_connection_after_response = true;
    });

    auto &apps = tree.add_child("root", pt::ptree {});

    apps.put("<xmlattr>.status_code", 200);

    pt::ptree app;
    app.put("IsHdrSupported"s, 0);
    app.put("AppTitle"s, proc::desktop_app_name);
    app.put("ID", proc::desktop_app_id);
    apps.push_back(std::make_pair("App", std::move(app)));
  }

  /**
   * @brief Admit a client that asked to watch the running stream view-only.
   *
   * Runs instead of the desktop auth gate: any authenticated account may ask
   * to watch. The desktop's own account joins directly, a PLANK admin using
   * the desktop override joins silently, and anyone else is held at native
   * setup until the owner allows it on the controller's client. A viewer
   * never terminates, reconfigures or takes over the controller's stream.
   *
   * @param args Launch query arguments.
   * @param request Authorized HTTPS request.
   * @param tree Response tree to fill.
   * @param result_field "root.gamesession" or "root.resume".
   * @return False when the client asked to be the controller (today's path);
   *         true when the request was handled here, admitted or refused.
   */
  bool handle_viewer_join(const args_t &args, const req_https_t &request, pt::ptree &tree, const char *result_field) {
    namespace shared = plank::shared_screen;
    const auto role = shared::parse_role(get_arg(args, "plankSessionRole", ""));
    if (!role) {
      tree.put(result_field, 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Invalid PLANK session role");
      return true;
    }
    if (*role == shared::role_e::controller) {
      return false;
    }

    const auto identity = authenticated_identity(request);
    if (identity.empty()) {
      tree.put(result_field, 0);
      tree.put("root.<xmlattr>.status_code", 401);
      tree.put("root.<xmlattr>.status_message", "Operating-system authentication required.");
      return true;
    }
    bool same_account = false;
    bool admin_override = false;
#ifdef _WIN32
    same_account = plank::session::desktop_owner_relation(identity) ==
                   plank::session::desktop_owner_e::same;
    admin_override = config::plank_auth.admin_desktop_override &&
                     plank::auth::account_is_plank_admin(identity);
#endif
    auto launch_session = make_launch_session(false, args);
    const auto running = session_stream::shared_stream();
    const auto consent = shared::decide_consent(
      config::plank_auth.shared_screen, same_account, admin_override,
      running && running->owner_can_approve
    );
    const bool launch_matches = running &&
      launch_session->width == running->width &&
      launch_session->height == running->height &&
      launch_session->fps == running->fps &&
      launch_session->encoding_mode == running->encoding_mode &&
      launch_session->capture_source == running->capture_source &&
      launch_session->encoder_backend == running->encoder_backend;
    const auto admission = shared::admit_viewer({
      config::plank_auth.shared_screen,
      launch_session->plank_protocol_version == plank_topology_version,
      launch_session->plank_feature_flags,
      running.has_value(),
      static_cast<int>(stream::session::viewer_count()),
      config::plank_auth.shared_screen_max_viewers,
      launch_matches,
    });
    if (!admission.admitted() || consent == shared::consent_e::refuse) {
      const int status = !admission.admitted() ? admission.status : 403;
      const std::string message = !admission.admitted() ?
        std::string {admission.message} :
        std::string {"The owner's client cannot approve viewers"};
      BOOST_LOG(warning) << "Refusing shared screen viewer "sv << identity << ": "sv << message;
      tree.put(result_field, 0);
      tree.put("root.<xmlattr>.status_code", status);
      tree.put("root.<xmlattr>.status_message", message);
      return true;
    }

    // admit_viewer() only admits a launch whose capture source matches the running stream.
    if (!validate_capture_source(*launch_session, tree, true) ||
        !validate_encoder_backend(*launch_session, tree) ||
        !validate_transport_mtu(*launch_session, tree)) {
      tree.put(result_field, 0);
      return true;
    }

    launch_session->role = shared::role_e::viewer;
    launch_session->admin_observer = consent == shared::consent_e::admit_admin_silently;
    launch_session->owner_approval_required = consent == shared::consent_e::ask_owner;
    launch_session->authenticated_account = identity;
    // Checked before the sign-in is claimed, so a retry after "too many viewers" does not cost a new sign-in.
    if (!session_stream::viewer_launch_has_room()) {
      tree.put("root.<xmlattr>.status_code", 503);
      tree.put("root.<xmlattr>.status_message", "Too many viewers are joining; try again");
      tree.put(result_field, 0);
      return true;
    }
    launch_session->authentication_session = claim_authentication_session(request);
    if (!launch_session->authentication_session) {
      tree.put("root.<xmlattr>.status_code", 401);
      tree.put("root.<xmlattr>.status_message", "A new operating-system login is required.");
      tree.put(result_field, 0);
      return true;
    }

#ifdef PLANK_TRANSPORT
    if (!start_plank_transport_data_plane(*launch_session, tree, true)) {
      tree.put(result_field, 0);
      return true;
    }
#endif

    if (!session_stream::viewer_launch_raise(launch_session)) {
      // Drop every launch credential just issued; the endpoint stops with it.
      tree.clear();
      tree.put(result_field, 0);
      tree.put("root.<xmlattr>.status_code", 503);
      tree.put("root.<xmlattr>.status_message", "Too many viewers are joining; try again");
      return true;
    }
    tree.put("root.<xmlattr>.status_code", 200);
    tree.put(result_field, 1);
    tree.put("root.PlankWorkerInstance", worker_instance_id());
    tree.put("root.PlankCaptureSource", launch_session->capture_source);
    tree.put("root.PlankEncoderBackend", launch_session->encoder_backend);
    tree.put("root.PlankEncodingMode", launch_session->encoding_mode);
    tree.put("root.PlankSessionRole", std::string {shared::role_name(shared::role_e::viewer)});
    BOOST_LOG(info) << "Shared screen viewer admitted for native setup"sv;
    return true;
  }

  /**
   * @brief Restart the lease start timer once a launch holding the lease is answered 200.
   *
   * The lease timer is otherwise cancelled only when the media session allocates, so a lease
   * acquired ~90 s earlier by 425 retries could be restored before that happens. Call after
   * the launch is raised so the timer also sees it as pending.
   */
  void claim_display_lease_for_launch(uid_t authenticated_uid, const select_output_outcome_t &outcome) {
#ifdef _WIN32
    if (outcome.lease_held) {
      plank::session::claim_display_lease(authenticated_uid);
    }
#else
    (void) authenticated_uid;
    (void) outcome;
#endif
  }

  /**
   * @brief Re-check the video encoders before the requested mode is validated.
   *
   * Only Windows hosts re-probe: they can start on the software encoder while another
   * remote-desktop product holds the console. The probe runs on its own thread and this
   * waits about a second at most; if it is still running the launch is refused with a
   * retryable 503 rather than proceeding while the encoder state is being rewritten.
   *
   * @param active_session Whether a stream is active or a launch is pending.
   * @param tree Response tree to fill when the launch must be refused.
   * @return False when the launch must be refused.
   */
  bool reprobe_encoders_if_idle(bool active_session, pt::ptree &tree) {
#ifdef _WIN32
    if (video::reprobe_precedes_mode_validation(active_session) &&
        video::reprobe_encoders_before_session() == video::reprobe_result_e::busy) {
      tree.put("root.<xmlattr>.status_code", 503);
      tree.put("root.<xmlattr>.status_message",
               "Host is re-checking its video encoder; retry in a few seconds");
      return false;
    }
#else
    (void) active_session;
    (void) tree;
#endif
    return true;
  }

  /**
   * @brief Tell another account that the desktop is busy, so its client can offer to watch.
   *
   * With shared screen on, a launch from an account that neither owns the
   * desktop nor is an admin with the override would be refused by the
   * ownership gate, which also revokes its sign-in. While a stream is live
   * that account can still ask to watch, so answer with the ordinary
   * "session is active" conflict instead and keep its sign-in.
   *
   * @param request Authorized HTTPS request.
   * @param tree Response tree to fill.
   * @param result_field "root.gamesession" or "root.resume".
   * @return True when the conflict was returned.
   */
  bool shared_screen_busy_for_other_account(const req_https_t &request, pt::ptree &tree, const char *result_field) {
#ifdef _WIN32
    if (!config::plank_auth.shared_screen || !session_stream::shared_stream()) {
      return false;
    }
    const auto identity = authenticated_identity(request);
    // Only an account that is clearly not the desktop's owner is turned away. "none" (the Windows
    // login screen) must still connect so the user can sign in or take over.
    if (identity.empty() ||
        plank::session::desktop_owner_relation(identity) != plank::session::desktop_owner_e::different ||
        (config::plank_auth.admin_desktop_override && plank::auth::account_is_plank_admin(identity))) {
      return false;
    }
    tree.put(result_field, 0);
    tree.put("root.<xmlattr>.status_code", 409);
    tree.put("root.<xmlattr>.status_message", "PLANK workstation session is active");
    return true;
#else
    (void) request;
    (void) tree;
    (void) result_field;
    return false;
#endif
  }

  /**
   * @brief Launch the requested application for a GameStream session.
   *
   * @param host_audio Host audio.
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  void launch(bool &host_audio, resp_https_t response, req_https_t request) {
    print_req<SunshineHTTPS>(request);

    std::scoped_lock session_start_lock {session_start_mutex};

    pt::ptree tree;
    bool revert_display_configuration {false};
    bool output_resolution_ran {false};
    uid_t lease_uid {};
    select_output_outcome_t output_outcome;
    auto g = util::fail_guard([&]() {
      std::ostringstream data;

      if (tree.empty()) {
        BOOST_LOG(error) << EMPTY_PROPERTY_TREE_ERROR_MSG;
      }

      pt::write_xml(data, tree);
      response->write(data.str());
      response->close_connection_after_response = true;

      if (revert_display_configuration) {
        display_device::revert_configuration();
      }
      // Any exit after the displays may have changed that is not a success or a
      // retry-against-the-changed-displays answer hands the displays back.
      if (output_resolution_ran) {
        release_display_lease_after_failed_launch(
          lease_uid, output_outcome, tree.get<int>("root.<xmlattr>.status_code", 0));
      }
    });

    auto args = request->parse_query_string();
    if (
      args.find("localAudioPlayMode"s) == std::end(args) ||
      args.find("appid"s) == std::end(args)
    ) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Missing a required launch parameter");

      return;
    }

    auto appid = util::from_view(get_arg(args, "appid"));

    // A viewer asks to watch; it never owns the desktop, so it skips the
    // ownership gate and is admitted (or held for the owner) separately.
    if (handle_viewer_join(args, request, tree, "root.gamesession") ||
        shared_screen_busy_for_other_account(request, tree, "root.gamesession")) {
      return;
    }

    const auto authenticated_uid = authenticated_account_uid_for_desktop(request);
    if (!authenticated_uid) {
      tree.put("root.gamesession", 0);
      tree.put("root.<xmlattr>.status_code", 403);
      tree.put("root.<xmlattr>.status_message", "The authenticated account does not own this desktop session");
      return;
    }

    if (!proc::is_desktop_app((int) appid)) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 403);
      tree.put("root.<xmlattr>.status_message", "PLANK permits only the Desktop session");
      return;
    }

    const auto takeover_requested = session_takeover_requested(args);
    if (!takeover_requested) {
      tree.put("root.gamesession", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Invalid PLANK session takeover request");
      return;
    }
    const bool active_session = session_stream::session_count() > 0 ||
                                session_stream::launch_session_pending();
    if (active_session && !*takeover_requested) {
      tree.put("root.gamesession", 0);
      tree.put("root.<xmlattr>.status_code", 409);
      tree.put("root.<xmlattr>.status_message", "PLANK workstation session is active");
      return;
    }

    host_audio = util::from_view(get_arg(args, "localAudioPlayMode"));
    auto launch_session = make_launch_session(host_audio, args);
    if (!validate_capture_source(*launch_session, tree)) {
      tree.put("root.gamesession", 0);
      return;
    }
    if (!reprobe_encoders_if_idle(active_session, tree)) {
      tree.put("root.gamesession", 0);
      return;
    }
    if (!validate_encoder_backend(*launch_session, tree)) {
      tree.put("root.gamesession", 0);
      return;
    }
    if (!validate_transport_mtu(*launch_session, tree)) {
      tree.put("root.gamesession", 0);
      return;
    }

    auto current_appid = proc::proc.running();
    if (active_session) {
      BOOST_LOG(info) << "Authenticated PLANK session takeover requested"sv;
      session_stream::terminate_sessions(
        PLANK_TRANSPORT_TERMINATION_SESSION_TAKEN_OVER
      );
      proc::proc.terminate();
      current_appid = 0;
    }
    if (current_appid > 0 &&
        !active_session) {
      // The Desktop application is a process-less reservation. A normal
      // disconnect stops and joins the media session, but the reservation can
      // outlive it and make a rapid reconnect look like a competing launch.
      // session_count() above synchronously removes STOPPING sessions. Once no
      // active or pending native session owns this reservation, clear it before
      // admitting the replacement launch.
      BOOST_LOG(info) << "Clearing orphaned PLANK Desktop reservation before launch"sv;
      proc::proc.terminate();
      current_appid = 0;
    }
    if (current_appid > 0) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "An app is already running on this host");

      return;
    }

    output_resolution_ran = true;
    lease_uid = *authenticated_uid;
    if (!resolve_selected_output(*launch_session, *authenticated_uid, client_flags_key(request), tree, output_outcome)) {
      tree.put("root.gamesession", 0);
      return;
    }

    if (session_stream::session_count() == 0) {
      if (!video::select_encoder_backend_for_session(
              launch_session->encoder_backend)) {
        tree.put("root.<xmlattr>.status_code", 503);
        tree.put("root.<xmlattr>.status_message",
                 "Requested PLANK encoder backend is unavailable");
        tree.put("root.gamesession", 0);
        return;
      }
      // The display should be restored in case something fails as there are no other sessions.
      revert_display_configuration = true;

      // We want to prepare display only if there are no active sessions at
      // the moment. This should be done before probing encoders as it could
      // change the active displays.
#ifdef _WIN32
      // A PLANK display lease has already switched the display for this
      // launch; with display configuration disabled this call would revert it.
      if (!launch_session->plank_display_lease) {
        display_device::configure_display(config::video, *launch_session);
      }
#else
      display_device::configure_display(config::video, *launch_session);
#endif

      // The media worker probes capture and encoding before its HTTP interface
      // starts. Reprobing here can race a reconnecting NvFBC capture thread.
    }

    if (appid > 0) {
      auto err = proc::proc.execute((int) appid);
      if (err) {
        tree.put("root.<xmlattr>.status_code", err);
        tree.put("root.<xmlattr>.status_message", "Failed to start the specified application");
        tree.put("root.gamesession", 0);

        return;
      }
    }

    launch_session->authenticated_account = authenticated_identity(request);
    launch_session->authenticated_peer = authentication_peer(request);
    launch_session->authentication_session = claim_authentication_session(request);
    if (!launch_session->authentication_session) {
      tree.put("root.<xmlattr>.status_code", 401);
      tree.put("root.<xmlattr>.status_message", "A new operating-system login is required.");
      tree.put("root.gamesession", 0);
      return;
    }

#ifdef PLANK_TRANSPORT
    if (!start_plank_transport_data_plane(*launch_session, tree)) {
      tree.put("root.gamesession", 0);
      return;
    }
#endif

    tree.put("root.<xmlattr>.status_code", 200);
    tree.put("root.gamesession", 1);
    tree.put("root.PlankWorkerInstance", worker_instance_id());
    tree.put("root.PlankCaptureSource", launch_session->capture_source);
    tree.put("root.PlankEncoderBackend", launch_session->encoder_backend);
    tree.put("root.PlankEncodingMode", launch_session->encoding_mode);

    session_stream::launch_session_raise(launch_session);
    claim_display_lease_for_launch(lease_uid, output_outcome);

    // Stream was started successfully, we will revert the config when the app or session terminates
    revert_display_configuration = false;
  }

  /**
   * @brief Resume an existing GameStream session.
   *
   * @param host_audio Host audio.
   * @param response HTTP response object to populate.
   * @param request HTTP request data from the client.
   */
  void resume(bool &host_audio, resp_https_t response, req_https_t request) {
    print_req<SunshineHTTPS>(request);

    std::scoped_lock session_start_lock {session_start_mutex};

    pt::ptree tree;
    bool output_resolution_ran {false};
    uid_t lease_uid {};
    select_output_outcome_t output_outcome;
    auto g = util::fail_guard([&]() {
      std::ostringstream data;

      if (tree.empty()) {
        BOOST_LOG(error) << EMPTY_PROPERTY_TREE_ERROR_MSG;
      }

      pt::write_xml(data, tree);
      response->write(data.str());
      response->close_connection_after_response = true;

      // See launch(): a non-success exit that is not a retry hands the displays back.
      if (output_resolution_ran) {
        release_display_lease_after_failed_launch(
          lease_uid, output_outcome, tree.get<int>("root.<xmlattr>.status_code", 0));
      }
    });

    if (handle_viewer_join(request->parse_query_string(), request, tree, "root.resume") ||
        shared_screen_busy_for_other_account(request, tree, "root.resume")) {
      return;
    }

    const auto authenticated_uid = authenticated_account_uid_for_desktop(request);
    if (!authenticated_uid) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 403);
      tree.put("root.<xmlattr>.status_message", "The authenticated account does not own this desktop session");
      return;
    }

    auto current_appid = proc::proc.running();
    if (current_appid == 0) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 503);
      tree.put("root.<xmlattr>.status_message", "No running app to resume");

      return;
    }

    if (!proc::is_desktop_app(current_appid)) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 403);
      tree.put("root.<xmlattr>.status_message", "PLANK permits only the Desktop session");
      return;
    }

    auto args = request->parse_query_string();
    const auto takeover_requested = session_takeover_requested(args);
    if (!takeover_requested) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Invalid PLANK session takeover request");
      return;
    }
    const bool active_session = session_stream::session_count() > 0 ||
                                session_stream::launch_session_pending();
    if (active_session && !*takeover_requested) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 409);
      tree.put("root.<xmlattr>.status_message", "PLANK workstation session is active");
      return;
    }

    // Newer Moonlight clients send localAudioPlayMode on /resume too,
    // so we should use it if it's present in the args and there are
    // no active sessions we could be interfering with.
    bool no_active_sessions {!active_session};
    if (no_active_sessions && args.find("localAudioPlayMode"s) != std::end(args)) {
      host_audio = util::from_view(get_arg(args, "localAudioPlayMode"));
    }
    const auto launch_session = make_launch_session(host_audio, args);
    if (!validate_capture_source(*launch_session, tree)) {
      tree.put("root.resume", 0);
      return;
    }
    if (!reprobe_encoders_if_idle(active_session, tree)) {
      tree.put("root.resume", 0);
      return;
    }
    if (!validate_encoder_backend(*launch_session, tree)) {
      tree.put("root.resume", 0);
      return;
    }
    if (!validate_transport_mtu(*launch_session, tree)) {
      tree.put("root.resume", 0);
      return;
    }
    if (active_session) {
      BOOST_LOG(info) << "Authenticated PLANK session takeover requested"sv;
      session_stream::terminate_sessions(
        PLANK_TRANSPORT_TERMINATION_SESSION_TAKEN_OVER
      );
      no_active_sessions = true;
      if (args.find("localAudioPlayMode"s) != std::end(args)) {
        host_audio = util::from_view(get_arg(args, "localAudioPlayMode"));
        launch_session->host_audio = host_audio;
      }
    }
    output_resolution_ran = true;
    lease_uid = *authenticated_uid;
    if (!resolve_selected_output(*launch_session, *authenticated_uid, client_flags_key(request), tree, output_outcome)) {
      tree.put("root.resume", 0);
      return;
    }

    if (no_active_sessions) {
      if (!video::select_encoder_backend_for_session(
              launch_session->encoder_backend)) {
        tree.put("root.<xmlattr>.status_code", 503);
        tree.put("root.<xmlattr>.status_message",
                 "Requested PLANK encoder backend is unavailable");
        tree.put("root.resume", 0);
        return;
      }
      // We want to prepare display only if there are no active sessions at
      // the moment. This should be done before probing encoders as it could
      // change the active displays.
#ifdef _WIN32
      // A PLANK display lease has already switched the display for this
      // launch; with display configuration disabled this call would revert it.
      if (!launch_session->plank_display_lease) {
        display_device::configure_display(config::video, *launch_session);
      }
#else
      display_device::configure_display(config::video, *launch_session);
#endif

      // Worker startup probing remains authoritative; avoid racing NvFBC
      // probing with a prior stream's capture teardown.
    }

    launch_session->authenticated_account = authenticated_identity(request);
    launch_session->authenticated_peer = authentication_peer(request);
    launch_session->authentication_session = claim_authentication_session(request);
    if (!launch_session->authentication_session) {
      tree.put("root.<xmlattr>.status_code", 401);
      tree.put("root.<xmlattr>.status_message", "A new operating-system login is required.");
      tree.put("root.resume", 0);
      return;
    }

#ifdef PLANK_TRANSPORT
    if (!start_plank_transport_data_plane(*launch_session, tree)) {
      tree.put("root.resume", 0);
      return;
    }
#endif

    tree.put("root.<xmlattr>.status_code", 200);
    tree.put("root.resume", 1);
    tree.put("root.PlankWorkerInstance", worker_instance_id());
    tree.put("root.PlankCaptureSource", launch_session->capture_source);
    tree.put("root.PlankEncoderBackend", launch_session->encoder_backend);
    tree.put("root.PlankEncodingMode", launch_session->encoding_mode);

    session_stream::launch_session_raise(launch_session);
    claim_display_lease_for_launch(lease_uid, output_outcome);
  }

  void start() {
    platf::set_thread_name("nvhttp");
    auto shutdown_event = mail::man->event<bool>(mail::shutdown);

    auto port_https = net::map_port(PORT_HTTPS);
    load_state();

    // resume doesn't always get the parameter "localAudioPlayMode"
    // launch will store it in host_audio
    bool host_audio {};

#ifdef __linux__
    const int broker_probe = plank::auth::broker_channel::request_connection();
    if (broker_probe < 0) {
      BOOST_LOG(fatal) << "PLANK PAM broker is unavailable; refusing to start session negotiation"sv;
      shutdown_event->raise(true);
      return;
    }
    close(broker_probe);
#endif
    // On Windows there is no broker: pam_client_win32.cpp authenticates
    // in-process (LogonUser + second factor).
    web_auth = std::make_unique<plank::auth::web_auth_manager_t>(
      plank::auth::pam_conversation_factory(),
      plank::auth::secure_random_hex
    );
    BOOST_LOG(info) << "PLANK PAM authentication active"sv;

    https_server_t https_server {
      config::nvhttp.cert,
      config::nvhttp.pkey,
      true,
    };
    https_server.default_resource["GET"] = not_found<SunshineHTTPS>;
    https_server.resource["^/serverinfo$"]["GET"] = serverinfo<SunshineHTTPS>;
    https_server.resource["^/plank/auth/start$"]["POST"] = auth_start;
    https_server.resource["^/plank/auth/respond$"]["POST"] = auth_respond;
    https_server.resource["^/plank/topology$"]["GET"] = [](auto resp, auto req) {
      if (require_authentication(resp, req)) {
        output_topology(resp, req);
      }
    };
#ifdef _WIN32
    for (const char *method : {"GET", "POST"}) {
      https_server.resource["^/plank/ndi$"][method] = [](auto resp, auto req) {
        if (require_authentication(resp, req)) {
          ndi_control(resp, req);
        }
      };
    }
#endif
    https_server.resource["^/applist$"]["GET"] = [](auto resp, auto req) {
      if (require_authentication(resp, req)) {
        applist(resp, req);
      }
    };
    https_server.resource["^/launch$"]["GET"] = [&host_audio](auto resp, auto req) {
      if (require_authentication(resp, req)) {
        launch(host_audio, resp, req);
      }
    };
    https_server.resource["^/resume$"]["GET"] = [&host_audio](auto resp, auto req) {
      if (require_authentication(resp, req)) {
        resume(host_audio, resp, req);
      }
    };

    https_server.config.reuse_address = true;
    // Preserve the qualified dual-stack wildcard HTTPS listener. Native QUIC
    // independently uses its qualified IPv4 wildcard socket above.
    https_server.config.address = "::";
    https_server.config.port = port_https;

    auto accept_and_run = [&](auto *http_server) {
      try {
        std::string name = "nvhttp::" + std::to_string(http_server->config.port);
        platf::set_thread_name(name);
        http_server->start();
      } catch (boost::system::system_error &err) {
        // It's possible the exception gets thrown after calling http_server->stop() from a different thread
        if (shutdown_event->peek()) {
          return;
        }

        BOOST_LOG(fatal) << "Couldn't start HTTPS server on port "sv << port_https << ": "sv << err.what();
        shutdown_event->raise(true);
        return;
      }
    };
    std::jthread ssl {accept_and_run, &https_server};

    // Wait for any event
    shutdown_event->view();

    https_server.stop();

    ssl.join();
#ifdef _WIN32
    // Auth-round workers must not finish a reply once the server is gone.
    withdraw_deferred_auth_replies();
    if (!auth_round_workers().wait_idle(10s)) {
      BOOST_LOG(warning) << "PLANK sign-in rounds still running at shutdown"sv;
    }
#endif
  }

}  // namespace nvhttp
