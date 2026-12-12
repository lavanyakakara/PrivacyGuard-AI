"""Synthetic unit and integration tests for PrivacyGuard AI."""

import unittest

from app import app
from context_analyzer import MAX_CONTEXTUAL_SCORE, analyze_with_context
from privacy_engine import MAX_INPUT_LENGTH, analyze_text


class PrivacyEngineTests(unittest.TestCase):
    def test_clean_text_returns_zero_risk(self):
        result = analyze_text(
            "Quarterly product roadmap review scheduled with the engineering team."
        )
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "Minimal")
        self.assertEqual(result["summary"]["total_findings"], 0)
        self.assertEqual(
            result["masked_preview"],
            "Quarterly product roadmap review scheduled with the engineering team.",
        )

    def test_synthetic_mixed_indian_pii_detection_and_masking(self):
        synthetic_text = (
            "Synthetic User: Aarav Test\n"
            "Email: aarav.synthetic@example.test\n"
            "Mobile: +91 98765 43210\n"
            "DOB: 15/08/1996\n"
            "Address: Flat No. 402, Lotus Residency, MG Road, Bengaluru 560001"
        )
        result = analyze_text(synthetic_text)

        found_types = {item["type"] for item in result["findings"]}
        self.assertEqual(found_types, {"email", "indian_mobile", "dob", "address"})
        # Individual score only (12 + 20 + 20 + 20 = 72, no co-occurrence bonus)
        self.assertEqual(result["risk_score"], 72)
        self.assertEqual(result["risk_level"], "High")

        masked = result["masked_preview"]
        self.assertNotIn("aarav.synthetic@example.test", masked)
        self.assertNotIn("98765 43210", masked)
        self.assertNotIn("15/08/1996", masked)
        self.assertNotIn("560001", masked)
        self.assertIn("[EMAIL_REDACTED]", masked)
        self.assertIn("[PHONE_REDACTED]", masked)
        self.assertIn("[DOB_REDACTED]", masked)
        self.assertIn("[ADDRESS_REDACTED]", masked)

    def test_inline_labeled_address_does_not_swallow_following_fields(self):
        synthetic_text = (
            "Address: 221B Sample Marg, Sector 18, Noida 201301, "
            "Phone: 9123456789, Email: test.user@sample.org"
        )
        result = analyze_text(synthetic_text)
        found_types = {item["type"] for item in result["findings"]}
        self.assertEqual(found_types, {"address", "indian_mobile", "email"})

    def test_indian_mobile_boundaries_and_prefixes(self):
        valid_cases = "Call 9876543210 or 09876543210 or +91-98765-43210; ignore 1234567890."
        result = analyze_text(valid_cases)
        mobiles = [f["matched_text"] for f in result["findings"] if f["type"] == "indian_mobile"]
        self.assertEqual(len(mobiles), 3)
        self.assertNotIn("1234567890", mobiles)

    def test_invalid_inputs_raise_value_error(self):
        with self.assertRaises(ValueError):
            analyze_text("")
        with self.assertRaises(ValueError):
            analyze_text("    \n\t ")
        with self.assertRaises(ValueError):
            analyze_text("x" * (MAX_INPUT_LENGTH + 1))


class ContextAnalyzerTests(unittest.TestCase):
    def test_keywords_without_pii_do_not_invent_contextual_findings(self):
        result = analyze_with_context(
            "Urgent KYC bank OTP verification notice for all team members."
        )
        self.assertEqual(result["individual_risk"]["score"], 0)
        self.assertEqual(result["contextual_risk"]["score"], 0)
        self.assertEqual(result["overall_risk"]["score"], 0)
        self.assertEqual(result["contextual_risk"]["risks"], [])

    def test_single_email_without_context_has_zero_contextual_score(self):
        result = analyze_with_context("Send notes to dev.synthetic@example.org.")
        self.assertEqual(result["individual_risk"]["score"], 12)
        self.assertEqual(result["contextual_risk"]["score"], 0)
        self.assertEqual(result["overall_risk"]["score"], 12)

    def test_dual_channel_contact_combination_no_double_counting(self):
        result = analyze_with_context(
            "Reach synthetic user at meera.demo@example.com or +91 9876501234."
        )
        self.assertEqual(result["individual_risk"]["score"], 32)  # 12 + 20
        self.assertEqual(result["contextual_risk"]["score"], 10)  # unwanted_contact only
        self.assertEqual(result["overall_risk"]["score"], 42)
        risk_ids = {r["id"] for r in result["contextual_risk"]["risks"]}
        self.assertEqual(risk_ids, {"unwanted_contact"})

    def test_full_profile_and_phishing_pretext_triggers_all_three_contextual_vectors(self):
        synthetic_text = (
            "KYC Bank Verification Update - Urgent OTP check\n"
            "Email: rohan.synthetic@example.test\n"
            "Mobile: +91 98200 11223\n"
            "DOB: 12/04/1992\n"
            "Address: Flat 12B, Palm Heights, MG Road, Mumbai 400001"
        )
        result = analyze_with_context(synthetic_text)

        self.assertEqual(result["individual_risk"]["score"], 72)
        self.assertEqual(result["contextual_risk"]["score"], MAX_CONTEXTUAL_SCORE)
        self.assertEqual(result["overall_risk"]["score"], 100)
        self.assertTrue(result["overall_risk"]["clamped"])

        risk_ids = {r["id"] for r in result["contextual_risk"]["risks"]}
        self.assertEqual(
            risk_ids,
            {"identity_profiling", "unwanted_contact", "targeted_phishing"},
        )
        for risk in result["contextual_risk"]["risks"]:
            self.assertTrue(risk["explanation"])
            self.assertGreater(len(risk["evidence"]), 0)

    def test_score_audit_and_severity_first_order_independence(self):
        # Medium standalone date appears before High explicit DOB
        text_a = "Event on 2022-01-10; applicant DOB: 1994-05-18."
        text_b = "Applicant DOB: 1994-05-18; event on 2022-01-10."
        res_a = analyze_with_context(text_a)
        res_b = analyze_with_context(text_b)

        self.assertEqual(res_a["individual_risk"]["score"], 23)  # 20 (High) + 3 (Medium repeat)
        self.assertEqual(res_b["individual_risk"]["score"], 23)
        self.assertTrue(res_a["overall_risk"]["audit"]["audit_verified"])
        self.assertEqual(
            sum(item["points"] for item in res_a["individual_risk"]["breakdown"]),
            res_a["individual_risk"]["raw_score"],
        )

    def test_smart_recommendations_priorities_and_privacy_safe_rewrite(self):
        fictional_text = (
            "Hello team, please contact Kabir Fictional at kabir.fictional@example.test "
            "or +91 98111 22334. DOB: 14/07/1995. "
            "Address: Flat 7A, Horizon Residency, MG Road, Pune 411001."
        )
        result = analyze_with_context(fictional_text)

        priorities = {rec["priority"] for rec in result["recommendations"]}
        self.assertTrue(priorities.issubset({"Immediate", "Recommended", "Optional"}))
        self.assertIn("Immediate", priorities)
        self.assertIn("Recommended", priorities)
        self.assertIn("Optional", priorities)

        rewrite = result["safe_rewrite"]
        safe_text = rewrite["safe_text"]
        self.assertIn("Hello team, please contact Kabir Fictional at [redacted email]", safe_text)
        self.assertIn("[redacted Indian phone number]", safe_text)
        self.assertIn("DOB: [redacted date of birth]", safe_text)
        self.assertIn("Address: [redacted address]", safe_text)
        self.assertNotIn("kabir.fictional@example.test", safe_text)
        self.assertNotIn("98111 22334", safe_text)
        self.assertNotIn("14/07/1995", safe_text)
        self.assertNotIn("411001", safe_text)
        self.assertEqual(rewrite["replacement_count"], 4)
        self.assertTrue(any(seg["kind"] == "highlight" for seg in rewrite["before_segments"]))
        self.assertTrue(any(seg["kind"] == "masked" for seg in rewrite["after_segments"]))


class FlaskEndpointTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_homepage_and_health(self):
        home_res = self.client.get("/")
        self.assertEqual(home_res.status_code, 200)
        self.assertIn(b"PrivacyGuard", home_res.data)
        self.assertIn(b"Contextual Risk Analysis", home_res.data)
        self.assertIn(b"Privacy-Safe Rewrite", home_res.data)
        self.assertIn(b"Smart Recommendations", home_res.data)

        health_res = self.client.get("/health")
        self.assertEqual(health_res.status_code, 200)
        self.assertEqual(health_res.get_json(), {"status": "ok"})

    def test_analyze_valid_synthetic_payload_separates_individual_and_combined(self):
        res = self.client.post(
            "/analyze",
            json={
                "text": (
                    "Reach Priya at priya.demo@example.com or 9876501234, "
                    "DOB: 1995-07-14."
                )
            },
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn("no-store", res.headers.get("Cache-Control", ""))
        data = res.get_json()
        self.assertEqual(data["status"], "success")
        self.assertIn("individual_risk", data)
        self.assertIn("contextual_risk", data)
        self.assertIn("overall_risk", data)
        self.assertIn("safe_rewrite", data)
        self.assertIn("recommendation_summary", data)
        self.assertIn("methodology", data)
        self.assertTrue(data["overall_risk"]["audit"]["audit_verified"])
        self.assertEqual(
            data["overall_risk"]["score"],
            min(100, data["individual_risk"]["score"] + data["contextual_risk"]["score"]),
        )
        self.assertNotIn("9876501234", data["masked_preview"])
        self.assertNotIn("9876501234", data["safe_rewrite"]["safe_text"])

    def test_analyze_empty_and_invalid_payloads(self):
        for bad_payload in [None, {}, {"text": ""}, {"text": "   "}, {"text": 12345}]:
            if bad_payload is None:
                res = self.client.post("/analyze", data="not-json", content_type="application/json")
            else:
                res = self.client.post("/analyze", json=bad_payload)
            self.assertEqual(res.status_code, 400)
            self.assertEqual(res.get_json()["status"], "error")

    def test_analyze_cors_preflight_and_json_method_not_allowed(self):
        opt_res = self.client.options("/analyze")
        self.assertEqual(opt_res.status_code, 204)
        self.assertEqual(opt_res.headers.get("Access-Control-Allow-Origin"), "*")

        get_res = self.client.get("/analyze")
        self.assertEqual(get_res.status_code, 405)
        self.assertEqual(get_res.get_json()["status"], "error")


if __name__ == "__main__":
    unittest.main()
