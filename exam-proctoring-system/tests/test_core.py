import tempfile
import unittest
from pathlib import Path

from proctoring import db
from proctoring.behavior import PoseMotionAnalyzer
from proctoring.llm import fallback_summary
from proctoring.reports import report_text
from proctoring.scoring import RiskScorer, ScoreConfig


class ScoringTests(unittest.TestCase):
    def test_only_configured_correlated_events_add_points(self):
        scorer = RiskScorer(ScoreConfig())
        self.assertEqual(scorer.add("mobile_phone_detected"), 40)
        self.assertEqual(scorer.add("repeated_head_side_motion_observation"), 0)
        self.assertEqual(scorer.category(), "medium")

    def test_multiple_people_can_raise_review_category(self):
        scorer = RiskScorer(ScoreConfig())
        scorer.add("mobile_phone_detected")
        scorer.add("multiple_people_detected")
        self.assertEqual(scorer.category(), "high")


class DatabaseTests(unittest.TestCase):
    def test_registered_camera_lifecycle(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cameras.db"
            db.initialize(path)
            camera = db.create_camera(
                path, "room-1", "Front camera", "0", "Exam hall", "USB webcam"
            )
            self.assertEqual(camera["camera_id"], "room-1")
            self.assertEqual(db.list_cameras(path)[0]["location"], "Exam hall")
            self.assertTrue(
                db.update_camera(path, "room-1", "Updated camera", "1", enabled=False)
            )
            self.assertEqual(db.get_camera(path, "room-1")["enabled"], 0)
            self.assertTrue(db.delete_camera(path, "room-1"))
            self.assertIsNone(db.get_camera(path, "room-1"))

    def test_empty_session_report_creates_referenced_subjects(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.db"
            db.initialize(path)
            report_id = db.save_report(path, "UNASSIGNED", "DEMO", "No events.", 0)
            self.assertGreater(report_id, 0)

    def test_event_lifecycle_and_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.db"
            db.initialize(path)
            event_id = db.add_event(
                path,
                student_id="S001",
                exam_id="EXAM1",
                camera_id="cam-1",
                event_type="mobile_phone_detected",
                confidence=0.91,
                details={"bbox": [1, 2, 3, 4]},
                score_delta=40,
                cumulative_risk=40,
            )
            event = db.get_event(path, event_id)
            self.assertEqual(event["details"]["bbox"], [1, 2, 3, 4])
            self.assertEqual(event["verification_status"], "pending")
            self.assertTrue(db.set_verification(path, event_id, "dismissed"))
            self.assertEqual(db.get_event(path, event_id)["verification_status"], "dismissed")

    def test_camera_session_duration_is_available(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sessions.db"
            db.initialize(path)
            session_id = db.open_camera_session(path, "S001", "EXAM1", "cam-1", "0")
            db.close_camera_session(path, session_id)
            self.assertGreaterEqual(db.monitoring_duration_seconds(path, "S001", "EXAM1"), 0)


class BehaviorTests(unittest.TestCase):
    def test_incomplete_pose_is_ignored(self):
        analyzer = PoseMotionAnalyzer()
        self.assertEqual(analyzer.observe(1, [(0.0, 0.0)]), [])

    def test_stationary_pose_does_not_emit_motion_observations(self):
        analyzer = PoseMotionAnalyzer()
        points = [(50.0, 20.0)] * 17
        points[0] = (50.0, 20.0)
        points[3] = (45.0, 22.0)
        points[4] = (55.0, 22.0)
        points[5] = (40.0, 50.0)
        points[6] = (60.0, 50.0)
        for _ in range(10):
            self.assertEqual(analyzer.observe(1, points), [])


class ReportingTests(unittest.TestCase):
    def test_report_contains_timestamps_duration_and_review_status(self):
        event = {
            "event_type": "mobile_phone_detected",
            "timestamp": "2026-12-10T10:30:25+00:00",
            "verification_status": "pending",
        }
        text = report_text([event], "EXAM1", "S001", "Review required.", 42)
        self.assertIn(event["timestamp"], text)
        self.assertIn("42 seconds", text)
        self.assertIn("pending", text)

    def test_local_summary_is_uncertain_and_requires_review(self):
        text = fallback_summary([{"event_type": "mobile_phone_detected", "timestamp": "10:30"}])
        self.assertIn("not proof", text)
        self.assertIn("human reviewer", text)


if __name__ == "__main__":
    unittest.main()