"""Unit tests for the phanhung Role 2 text-processing package."""

import unittest

from phanhung import (
    analyze_and_mask,
    analyze_risk,
    detect_by_regex,
    mask_text,
    merge_entities,
    normalize_label,
    unmask_text,
)


class TestNormalizeLabel(unittest.TestCase):
    def test_case_insensitive_and_bio_prefix(self):
        self.assertEqual(normalize_label("person"), "Person")
        self.assertEqual(normalize_label("CREDENTIAL"), "Credential")
        self.assertEqual(normalize_label("B-Person"), "Person")
        self.assertEqual(normalize_label("I-ID_Person"), "ID_Person")
        self.assertEqual(normalize_label("b-server_info"), "server_info")
        self.assertEqual(normalize_label("CustomLabel"), "CustomLabel")


class TestRegexDetector(unittest.TestCase):
    def test_detect_person_email_and_phone(self):
        text = "Liên hệ hung.phan@company.com.vn hoặc số 0912345678 và +84 987 654 321."
        entities = detect_by_regex(text)
        by_sub = {(e["label"], e["subtype"]): e["text"] for e in entities}

        self.assertEqual(by_sub.get(("Person", "email")), "hung.phan@company.com.vn")
        phones = [e["text"] for e in entities if e["label"] == "Person" and e["subtype"] == "phone"]
        self.assertEqual(phones, ["0912345678", "+84 987 654 321"])

    def test_detect_id_person_cccd_cmnd_only(self):
        text = "CCCD: 079201001234, CMND cũ 123456789, mã tỉnh 001234567890."
        entities = detect_by_regex(text)
        id_entities = [e for e in entities if e["label"] == "ID_Person"]
        self.assertEqual(
            [e["text"] for e in id_entities],
            ["079201001234", "123456789", "001234567890"],
        )

    def test_negative_normal_numbers_not_misclassified(self):
        text = "Đơn hàng #123456789 có tổng cộng 50000000 đồng, mã lô 999123456789."
        entities = detect_by_regex(text)
        self.assertEqual(entities, [])

    def test_detect_server_info(self):
        text = (
            "DB: postgres://admin:pass@10.0.0.5:5432/prod_db "
            "và API http://internal.abc.local:8080/v1, IP dự phòng 192.168.1.10:3000."
        )
        entities = detect_by_regex(text)
        server_items = [e for e in entities if e["label"] == "server_info"]
        subtypes = {e["subtype"] for e in server_items}
        self.assertIn("db_uri", subtypes)
        self.assertIn("internal_host", subtypes)
        self.assertIn("ip_port", subtypes)
        self.assertTrue(any(e["text"] == "192.168.1.10:3000" for e in server_items))

    def test_detect_credential(self):
        text = (
            "OpenAI sk-proj1234567890abcdef, "
            "Google AIzaSyA12345678901234567890, "
            "password=\"MySecret@2026\""
        )
        entities = detect_by_regex(text)
        creds = [e for e in entities if e["label"] == "Credential"]
        texts = [e["text"] for e in creds]
        self.assertIn("sk-proj1234567890abcdef", texts)
        self.assertIn("AIzaSyA12345678901234567890", texts)
        self.assertIn("MySecret@2026", texts)

    def test_detect_financial(self):
        text = "Thẻ 4111-2222-3333-4444 và STK VCB: 012345678901."
        entities = detect_by_regex(text)
        fin = [e for e in entities if e["label"] == "Financial"]
        self.assertEqual(
            [e["text"] for e in fin],
            ["4111-2222-3333-4444", "012345678901"],
        )


class TestMergeEntities(unittest.TestCase):
    def test_merge_ai_without_spans_and_priority_resolution(self):
        text = "Anh Hùng dùng key sk-1234567890abcdefghij tại 123 Lê Lợi."
        ai_entities = [
            {"text": "Anh Hùng", "label": "B-Person"},
            {"text": "123 Lê Lợi", "label": "address"},
            {"text": "sk-1234567890abcdefghij", "label": "internal"},  # Lower priority than Credential
        ]
        merged = merge_entities(text, ai_entities)
        by_text = {e["text"]: e for e in merged}
        self.assertEqual(by_text["Anh Hùng"]["label"], "Person")
        self.assertEqual(by_text["123 Lê Lợi"]["label"], "Address")
        self.assertEqual(by_text["sk-1234567890abcdefghij"]["label"], "Credential")


class TestRiskAnalyzer(unittest.TestCase):
    def test_safe_level(self):
        risk = analyze_risk([])
        self.assertEqual(risk["level"], "SAFE")
        self.assertEqual(risk["level_vi"], "An toàn")

    def test_warning_level(self):
        entities = [
            {"text": "Nguyễn Văn A", "label": "Person"},
            {"text": "123 Lê Lợi", "label": "Address"},
        ]
        risk = analyze_risk(entities)
        self.assertEqual(risk["level"], "WARNING")
        self.assertEqual(risk["level_vi"], "Cảnh báo")
        self.assertEqual(risk["counts"], {"Person": 1, "Address": 1})

    def test_danger_by_credential_or_server_info(self):
        risk_cred = analyze_risk([{"text": "sk-xxx", "label": "Credential"}])
        self.assertEqual(risk_cred["level"], "DANGER")
        self.assertEqual(risk_cred["level_vi"], "Nguy hiểm")

        risk_srv = analyze_risk([{"text": "10.0.0.1:8080", "label": "server_info"}])
        self.assertEqual(risk_srv["level"], "DANGER")

    def test_danger_by_three_distinct_labels(self):
        entities = [
            {"text": "A", "label": "Person"},
            {"text": "B", "label": "Address"},
            {"text": "0123456789", "label": "Financial"},
        ]
        risk = analyze_risk(entities)
        self.assertEqual(risk["level"], "DANGER")
        self.assertEqual(risk["distinct_labels"], 3)


class TestTextMasker(unittest.TestCase):
    def test_placeholder_reuses_tag_and_unmasks_cleanly(self):
        text = "Gửi Hùng và Hùng xác nhận sđt 0912345678."
        entities = [
            {"text": "Hùng", "label": "Person", "start": 4, "end": 8},
            {"text": "Hùng", "label": "Person", "start": 12, "end": 16},
            {"text": "0912345678", "label": "Person", "start": 30, "end": 40, "subtype": "phone"},
        ]
        res = mask_text(text, entities, mode="placeholder")
        self.assertEqual(res["masked_text"], "Gửi [PERSON_1] và [PERSON_1] xác nhận sđt [PERSON_2].")
        self.assertEqual(res["mapping"], {"[PERSON_1]": "Hùng", "[PERSON_2]": "0912345678"})
        self.assertEqual(unmask_text(res["masked_text"], res["mapping"]), text)

    def test_unmask_prefix_collision_person_1_vs_person_10(self):
        mapping = {"[PERSON_1]": "An", "[PERSON_10]": "Bình"}
        masked = "Chào [PERSON_10] và [PERSON_1]!"
        self.assertEqual(unmask_text(masked, mapping), "Chào Bình và An!")

    def test_stars_and_partial_modes(self):
        text = "Email: hung@abc.com, SĐT: 0912345678."
        entities = detect_by_regex(text)

        stars = mask_text(text, entities, mode="stars")
        self.assertEqual(stars["masked_text"], "Email: ***, SĐT: ***.")
        self.assertEqual(stars["mapping"], {})

        partial = mask_text(text, entities, mode="partial")
        self.assertEqual(partial["masked_text"], "Email: h***@abc.com, SĐT: 091****678.")

    def test_selective_labels_and_indices(self):
        text = "Tên: Hùng, Email: hung@abc.com, Key: sk-1234567890abcdefghij."
        entities = merge_entities(text, [{"text": "Hùng", "label": "Person", "start": 5, "end": 9}])

        only_cred = mask_text(text, entities, mode="stars", selected_labels=["Credential"])
        self.assertEqual(only_cred["masked_text"], "Tên: Hùng, Email: hung@abc.com, Key: ***.")

        only_first = mask_text(text, entities, mode="stars", selected_indices=[0])
        self.assertEqual(only_first["masked_text"], "Tên: ***, Email: hung@abc.com, Key: sk-1234567890abcdefghij.")


class TestEndToEndPipeline(unittest.TestCase):
    def test_analyze_and_mask(self):
        text = "Nhân viên Hùng (hung@abc.com) truy cập 192.168.1.5:5432 với password=SecretPass123."
        ai_entities = [{"text": "Hùng", "label": "Person"}]
        result = analyze_and_mask(text, ai_entities=ai_entities, mode="placeholder")

        self.assertEqual(result["risk"]["level"], "DANGER")
        self.assertGreaterEqual(result["masked_count"], 4)
        self.assertEqual(unmask_text(result["masked_text"], result["mapping"]), text)


if __name__ == "__main__":
    unittest.main()
