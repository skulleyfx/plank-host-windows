/**
 * @file src/plank_bitrate.h
 * @brief Validation for PLANK active-session bitrate messages.
 */
#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string_view>

#include "utility.h"

namespace plank::bitrate {
  constexpr int minimum_kbps = 500;
  constexpr int maximum_kbps = 500000;

  // The transport paces video only between 10 and 500 Mbps
  // (plank_transport_native_set_video_bitrate). The encoder may run lower, for
  // example when adaptive bitrate backs off a lossy link, so the pacing budget
  // is held at the transport's floor rather than refused.
  constexpr int transport_minimum_kbps = 10000;
  constexpr int transport_maximum_kbps = 500000;
  constexpr int transport_peak_maximum_kbps = 1000000;

  struct transport_pacing_t {
    std::uint32_t rate_kbps;
    std::uint32_t peak_kbps;
  };

  /**
   * @brief Map an encoder target and peak to a pacing budget the transport accepts.
   */
  inline transport_pacing_t transport_pacing(const int target_kbps, const int peak_kbps) {
    const int rate = std::clamp(target_kbps, transport_minimum_kbps, transport_maximum_kbps);
    const int peak = std::clamp(peak_kbps, rate, transport_peak_maximum_kbps);
    return {static_cast<std::uint32_t>(rate), static_cast<std::uint32_t>(peak)};
  }

  /**
   * @brief Validate an encoder target supplied during native setup or by the control stream.
   */
  inline std::optional<int> validate_target(const std::int64_t bitrate_kbps) {
    if (bitrate_kbps < minimum_kbps || bitrate_kbps > maximum_kbps) {
      return std::nullopt;
    }
    return static_cast<int>(bitrate_kbps);
  }

  /**
   * @brief Decode and validate a little-endian bitrate control payload.
   */
  inline std::optional<int> decode_request(const std::string_view payload) {
    if (payload.size() != sizeof(std::uint32_t)) {
      return std::nullopt;
    }

    std::uint32_t encoded_bitrate;
    std::memcpy(&encoded_bitrate, payload.data(), sizeof(encoded_bitrate));
    return validate_target(util::endian::little(encoded_bitrate));
  }
}  // namespace plank::bitrate
