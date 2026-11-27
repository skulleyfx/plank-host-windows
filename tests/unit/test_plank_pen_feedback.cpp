/**
 * @file tests/unit/test_plank_pen_feedback.cpp
 * @brief Tests for turning Windows pen feedback off during a stream.
 */
#include "src/plank_pen_feedback.h"

#include <gtest/gtest.h>

#include <string>

namespace pen = plank::pen_feedback;
using role = plank::shared_screen::role_e;

TEST(PlankPenFeedback, SuppressesOnceForAControllerWithAPen) {
  pen::tracker_t tracker;
  EXPECT_EQ(tracker.stream_started(role::controller, true, true), pen::action_e::suppress);
  EXPECT_TRUE(tracker.suppressing());
  EXPECT_EQ(tracker.stream_ended(role::controller), pen::action_e::restore);
  EXPECT_FALSE(tracker.suppressing());
  EXPECT_EQ(tracker.stream_ended(role::controller), pen::action_e::none);
}

TEST(PlankPenFeedback, LeavesFeedbackAloneWithoutAPenOrWhenSwitchedOff) {
  pen::tracker_t tracker;
  EXPECT_EQ(tracker.stream_started(role::controller, false, true), pen::action_e::none);
  EXPECT_EQ(tracker.stream_ended(role::controller), pen::action_e::none);
  EXPECT_EQ(tracker.stream_started(role::controller, true, false), pen::action_e::none);
  EXPECT_EQ(tracker.stream_ended(role::controller), pen::action_e::none);
  EXPECT_FALSE(tracker.suppressing());
}

TEST(PlankPenFeedback, ViewersNeverChangeFeedback) {
  pen::tracker_t tracker;
  EXPECT_EQ(tracker.stream_started(role::viewer, true, true), pen::action_e::none);
  EXPECT_EQ(tracker.controllers(), 0U);
  EXPECT_EQ(tracker.stream_started(role::controller, true, true), pen::action_e::suppress);
  EXPECT_EQ(tracker.stream_started(role::viewer, true, true), pen::action_e::none);
  EXPECT_EQ(tracker.stream_ended(role::viewer), pen::action_e::none);
  EXPECT_TRUE(tracker.suppressing());
  EXPECT_EQ(tracker.stream_ended(role::controller), pen::action_e::restore);
}

TEST(PlankPenFeedback, RestoresOnlyAfterTheLastControllerOfATakeover) {
  pen::tracker_t tracker;
  EXPECT_EQ(tracker.stream_started(role::controller, true, true), pen::action_e::suppress);
  // A takeover starts the new controller before the old one has ended.
  EXPECT_EQ(tracker.stream_started(role::controller, true, true), pen::action_e::none);
  EXPECT_EQ(tracker.stream_ended(role::controller), pen::action_e::none);
  EXPECT_TRUE(tracker.suppressing());
  EXPECT_EQ(tracker.stream_ended(role::controller), pen::action_e::restore);
}

TEST(PlankPenFeedback, ALaterControllerWithAPenStillSuppresses) {
  pen::tracker_t tracker;
  EXPECT_EQ(tracker.stream_started(role::controller, false, true), pen::action_e::none);
  EXPECT_EQ(tracker.stream_started(role::controller, true, true), pen::action_e::suppress);
  EXPECT_EQ(tracker.stream_ended(role::controller), pen::action_e::none);
  EXPECT_EQ(tracker.stream_ended(role::controller), pen::action_e::restore);
}

TEST(PlankPenFeedback, SavedValuesSurviveARoundTrip) {
  pen::saved_t saved;
  saved.account = "EXAMPLE\\alice";
  saved.pen_visualization = 0x23;
  saved.hold_mode_saved = true;
  saved.hold_mode = 1;

  const auto text = pen::format_saved(saved);
  EXPECT_EQ(text, "account=EXAMPLE\\alice\npen_visualization=35\nhold_mode=1\n");
  const auto parsed = pen::parse_saved(text);
  EXPECT_EQ(parsed.account, saved.account);
  EXPECT_EQ(parsed.pen_visualization, saved.pen_visualization);
  EXPECT_TRUE(parsed.hold_mode_saved);
  EXPECT_EQ(parsed.hold_mode, saved.hold_mode);
}

TEST(PlankPenFeedback, AnAbsentHoldModeIsRememberedAsAbsent) {
  pen::saved_t saved;
  saved.hold_mode_saved = true;
  const auto text = pen::format_saved(saved);
  EXPECT_EQ(text, "hold_mode=absent\n");
  const auto parsed = pen::parse_saved(text);
  EXPECT_TRUE(parsed.hold_mode_saved);
  EXPECT_FALSE(parsed.hold_mode.has_value());
  EXPECT_FALSE(parsed.pen_visualization.has_value());
  EXPECT_FALSE(parsed.empty());
}

TEST(PlankPenFeedback, ReadsWindowsLineEndingsAndIgnoresDamage) {
  const auto parsed = pen::parse_saved("pen_visualization=35\r\nhold_mode=banana\r\nother=1\r\nnoequals\r\n");
  EXPECT_EQ(parsed.pen_visualization, 35U);
  EXPECT_FALSE(parsed.hold_mode_saved);

  EXPECT_TRUE(pen::parse_saved("").empty());
  EXPECT_TRUE(pen::parse_saved("pen_visualization=-1\nhold_mode=4294967296\n").empty());
  EXPECT_TRUE(pen::parse_saved("pen_visualization=12x\n").empty());
}

TEST(PlankPenFeedback, NeverWritesAnAccountThatWouldBreakTheFormat) {
  pen::saved_t saved;
  saved.account = "evil\npen_visualization=0";
  saved.pen_visualization = 35;
  const auto parsed = pen::parse_saved(pen::format_saved(saved));
  EXPECT_TRUE(parsed.account.empty());
  EXPECT_EQ(parsed.pen_visualization, 35U);
}
