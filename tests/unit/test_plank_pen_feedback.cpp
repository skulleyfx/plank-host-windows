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

TEST(PlankPenFeedback, ClearsOnlyTheFeedbackBits) {
  // PENVISUALIZATION_ON = TAP | DOUBLETAP | CURSOR; the cursor stays.
  EXPECT_EQ(pen::suppressed_pen_visualization(0x23U), 0x20U);
  EXPECT_EQ(pen::suppressed_pen_visualization(0x0U), 0x0U);
  EXPECT_EQ(pen::suppressed_pen_visualization(0xFFFFFFFFU), 0xFFFFFFFCU);
  // GESTUREVISUALIZATION_ON is all five bits.
  EXPECT_EQ(pen::suppressed_gesture_visualization(0x1FU), 0x0U);
  EXPECT_EQ(pen::suppressed_gesture_visualization(0xFFU), 0xE0U);
}

TEST(PlankPenFeedback, SavedValuesSurviveARoundTrip) {
  pen::saved_t saved;
  saved.account = "EXAMPLE\\alice";
  saved.pen_visualization = 0x23;
  saved.gesture_visualization = 0x1F;

  const auto text = pen::format_saved(saved);
  EXPECT_EQ(text, "version=2\naccount=EXAMPLE\\alice\npen_visualization=35\ngesture_visualization=31\n");
  const auto parsed = pen::parse_saved(text);
  EXPECT_EQ(parsed.account, saved.account);
  EXPECT_EQ(parsed.pen_visualization, saved.pen_visualization);
  EXPECT_EQ(parsed.gesture_visualization, saved.gesture_visualization);
}

TEST(PlankPenFeedback, ReadsAVersionOneStateFile) {
  const auto parsed = pen::parse_saved("account=EXAMPLE\\alice\npen_visualization=35\nhold_mode=1\n");
  EXPECT_EQ(parsed.account, "EXAMPLE\\alice");
  EXPECT_EQ(parsed.pen_visualization, 35U);
  EXPECT_FALSE(parsed.gesture_visualization.has_value());
  // HoldMode is no longer changed, so a version 1 file holding only it has nothing to restore.
  EXPECT_TRUE(pen::parse_saved("account=EXAMPLE\\alice\nhold_mode=absent\n").empty());
}

TEST(PlankPenFeedback, ReadsWindowsLineEndingsAndIgnoresDamage) {
  const auto parsed = pen::parse_saved("pen_visualization=35\r\ngesture_visualization=banana\r\nother=1\r\nnoequals\r\n");
  EXPECT_EQ(parsed.pen_visualization, 35U);
  EXPECT_FALSE(parsed.gesture_visualization.has_value());

  EXPECT_TRUE(pen::parse_saved("").empty());
  EXPECT_TRUE(pen::parse_saved("version=2\n").empty());
  EXPECT_TRUE(pen::parse_saved("pen_visualization=-1\ngesture_visualization=4294967296\n").empty());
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

TEST(PlankPenFeedback, MatchesTheAccountWithoutCase) {
  pen::saved_t saved;
  EXPECT_TRUE(pen::belongs_to(saved, "EXAMPLE\\alice"));
  saved.account = "EXAMPLE\\Alice";
  EXPECT_TRUE(pen::belongs_to(saved, "example\\alice"));
  EXPECT_FALSE(pen::belongs_to(saved, "EXAMPLE\\bob"));
  EXPECT_FALSE(pen::belongs_to(saved, "EXAMPLE\\alicex"));
}

TEST(PlankPenFeedback, PendingOriginalsPreferTheFileButSurviveADamagedOne) {
  pen::saved_t file;
  file.pen_visualization = 35;
  pen::saved_t memory;
  memory.gesture_visualization = 31;

  EXPECT_FALSE(pen::pending_originals(std::nullopt, std::nullopt).has_value());
  EXPECT_EQ(pen::pending_originals(file, memory)->pen_visualization, 35U);
  // An empty or unreadable file parses as empty: the copy in memory is used.
  EXPECT_EQ(pen::pending_originals(pen::saved_t {}, memory)->gesture_visualization, 31U);
  EXPECT_EQ(pen::pending_originals(std::nullopt, memory)->gesture_visualization, 31U);
  EXPECT_FALSE(pen::pending_originals(pen::saved_t {}, pen::saved_t {}).has_value());
}

TEST(PlankPenFeedback, KeepsTheFirstOriginalsAfterACrash) {
  pen::saved_t pending;
  pending.account = "EXAMPLE\\alice";
  pending.pen_visualization = 35;  // read before PLANK changed it
  pen::saved_t fresh;
  fresh.pen_visualization = 32;  // PLANK's own suppressed value, left by the crash
  fresh.gesture_visualization = 31;  // not saved before, so the fresh read is the original

  const auto merged = pen::keep_first_originals(pending, fresh, "EXAMPLE\\alice");
  EXPECT_EQ(merged.account, "EXAMPLE\\alice");
  EXPECT_EQ(merged.pen_visualization, 35U);
  EXPECT_EQ(merged.gesture_visualization, 31U);

  const auto first = pen::keep_first_originals(std::nullopt, fresh, "EXAMPLE\\alice");
  EXPECT_EQ(first.pen_visualization, 32U);
}

TEST(PlankPenFeedback, CollectsHelperDiagnosticsWithoutTreatingThemAsValues) {
  const std::string output =
    "version=2\npen_visualization=35\ngesture_visualization=31\r\n"
    "note=set gesture visualization to 0 (pointer, uiParam 0) failed: error 87\r\n"
    "note = second line\n"
    "other=ignored\n";

  const auto notes = pen::diagnostic_lines(output);
  ASSERT_EQ(notes.size(), 2U);
  EXPECT_EQ(notes[0], "set gesture visualization to 0 (pointer, uiParam 0) failed: error 87");
  EXPECT_EQ(notes[1], "second line");

  const auto saved = pen::parse_saved(output);
  EXPECT_EQ(saved.pen_visualization, 35U);
  EXPECT_EQ(saved.gesture_visualization, 31U);
  EXPECT_TRUE(pen::diagnostic_lines("version=2\n").empty());
}
