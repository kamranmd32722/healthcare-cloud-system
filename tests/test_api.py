import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

# Ensure backend package is importable
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

import app as backend_app  # noqa: E402


class HealthcareRBACTestCase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        tmp_path = Path(self.temp_dir.name)
        backend_app.DB_PATH = tmp_path / "test_healthcare.db"
        backend_app.VAULT_DIR = tmp_path / "encrypted_vault"
        backend_app.VAULT_KEY_FILE = tmp_path / ".vault.key"
        backend_app.init_db()
        backend_app.app.config["TESTING"] = True
        self.client = backend_app.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def _register(self, name, email, password, role):
        return self.client.post(
            "/api/register",
            json={"name": name, "email": email, "password": password, "role": role},
        )

    def test_full_rbac_and_local_vault_encryption_flow(self):
        # 1. Register patient, assigned doctor, and second doctor
        res_p = self._register("Alice Patient", "alice@example.com", "secret123", "patient")
        self.assertEqual(res_p.status_code, 201)
        patient_token = res_p.get_json()["token"]

        res_d1 = self._register("Dr. House", "house@hospital.org", "secret123", "doctor")
        self.assertEqual(res_d1.status_code, 201)
        doctor1_token = res_d1.get_json()["token"]

        res_d2 = self._register("Dr. Wilson", "wilson@hospital.org", "secret123", "doctor")
        self.assertEqual(res_d2.status_code, 201)
        doctor2_token = res_d2.get_json()["token"]

        # 2. Doctor cannot upload a patient report (RBAC -> 403)
        pdf_payload = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF"
        res_doc_upload = self.client.post(
            "/api/records/upload",
            headers={"Authorization": f"Bearer {doctor1_token}"},
            data={
                "title": "Unauthorized Upload",
                "doctor_email": "house@hospital.org",
                "file": (io.BytesIO(pdf_payload), "report.pdf"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(res_doc_upload.status_code, 403)

        # 3. Patient uploads encrypted PDF assigned to Dr. House
        res_upload = self.client.post(
            "/api/records/upload",
            headers={"Authorization": f"Bearer {patient_token}"},
            data={
                "title": "Blood Panel CBC",
                "doctor_email": "house@hospital.org",
                "file": (io.BytesIO(pdf_payload), "cbc_report.pdf"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(res_upload.status_code, 201)
        rec = res_upload.get_json()["record"]
        self.assertEqual(rec["encryption_type"], "LOCAL-FERNET-AES")
        record_id = rec["id"]

        # Verify file on disk in encrypted_vault is encrypted (not plaintext PDF)
        vault_file = backend_app.VAULT_DIR / f"{rec['s3_key']}.enc"
        self.assertTrue(vault_file.exists())
        self.assertFalse(vault_file.read_bytes().startswith(b"%PDF-"))

        # 4. Patient sees own record; Dr. House sees it; Dr. Wilson does NOT
        p_recs = self.client.get(
            "/api/records", headers={"Authorization": f"Bearer {patient_token}"}
        ).get_json()["records"]
        self.assertEqual(len(p_recs), 1)

        d1_recs = self.client.get(
            "/api/records", headers={"Authorization": f"Bearer {doctor1_token}"}
        ).get_json()["records"]
        self.assertEqual(len(d1_recs), 1)

        d2_recs = self.client.get(
            "/api/records", headers={"Authorization": f"Bearer {doctor2_token}"}
        ).get_json()["records"]
        self.assertEqual(len(d2_recs), 0)

        # 5. Unassigned doctor cannot view or add diagnosis
        self.assertEqual(
            self.client.get(
                f"/api/records/{record_id}/view",
                headers={"Authorization": f"Bearer {doctor2_token}"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.put(
                f"/api/records/{record_id}/diagnosis",
                headers={"Authorization": f"Bearer {doctor2_token}"},
                json={"diagnosis": "Unauthorized note"},
            ).status_code,
            403,
        )

        # 6. Patient cannot add diagnosis (RBAC -> 403)
        self.assertEqual(
            self.client.put(
                f"/api/records/{record_id}/diagnosis",
                headers={"Authorization": f"Bearer {patient_token}"},
                json={"diagnosis": "Self diagnosis"},
            ).status_code,
            403,
        )

        # 7. Assigned doctor adds diagnosis
        res_diag = self.client.put(
            f"/api/records/{record_id}/diagnosis",
            headers={"Authorization": f"Bearer {doctor1_token}"},
            json={"diagnosis": "Normal CBC; follow up in 6 months."},
        )
        self.assertEqual(res_diag.status_code, 200)
        self.assertEqual(
            res_diag.get_json()["record"]["diagnosis"],
            "Normal CBC; follow up in 6 months.",
        )

        # 8. Authorized patient & doctor can decrypt and view the original PDF bytes
        for tok in (patient_token, doctor1_token):
            res_view = self.client.get(
                f"/api/records/{record_id}/view",
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(res_view.status_code, 200)
            self.assertEqual(res_view.data, pdf_payload)

        # 9. Audit Logs verification: patient sees all 3 events (diagnosis + 2 views);
        # assigned doctor sees their own 2 events; unassigned doctor sees 0.
        p_logs = self.client.get(
            "/api/audit-logs", headers={"Authorization": f"Bearer {patient_token}"}
        ).get_json()["logs"]
        self.assertEqual(len(p_logs), 3)
        self.assertEqual({log["action"] for log in p_logs}, {"ADD_DIAGNOSIS", "VIEW_REPORT"})

        d1_logs = self.client.get(
            "/api/audit-logs", headers={"Authorization": f"Bearer {doctor1_token}"}
        ).get_json()["logs"]
        self.assertEqual(len(d1_logs), 2)
        self.assertTrue(all(log["viewer_email"] == "house@hospital.org" for log in d1_logs))

        d2_logs = self.client.get(
            "/api/audit-logs", headers={"Authorization": f"Bearer {doctor2_token}"}
        ).get_json()["logs"]
        self.assertEqual(len(d2_logs), 0)

        # 10. AI Report Summarizer (Smart Fallback + Cached + Gemini Mock)
        res_sum = self.client.post(
            f"/api/records/{record_id}/summarize",
            headers={"Authorization": f"Bearer {patient_token}"},
            json={},
        )
        self.assertEqual(res_sum.status_code, 200)
        sum_data = res_sum.get_json()
        self.assertEqual(sum_data["mode"], "smart_fallback")
        self.assertFalse(sum_data["cached"])
        self.assertIn("### Overview", sum_data["summary"])

        # Cached hit without force=True
        res_sum_cached = self.client.post(
            f"/api/records/{record_id}/summarize",
            headers={"Authorization": f"Bearer {doctor1_token}"},
            json={},
        )
        self.assertEqual(res_sum_cached.status_code, 200)
        self.assertTrue(res_sum_cached.get_json()["cached"])

        # Mocked Gemini AI regeneration
        mock_client_instance = MagicMock()
        mock_client_instance.models.generate_content.return_value = MagicMock(
            text="### Overview\nGemini summary of Blood Panel CBC."
        )
        with patch.dict(os.environ, {"GEMINI_API_KEY": "AIzaSyTestKeyForUnitTest"}), patch.object(
            backend_app.genai, "Client", return_value=mock_client_instance
        ):
            res_gem = self.client.post(
                f"/api/records/{record_id}/summarize",
                headers={"Authorization": f"Bearer {patient_token}"},
                json={"force": True},
            )
            self.assertEqual(res_gem.status_code, 200)
            gem_data = res_gem.get_json()
            self.assertEqual(gem_data["mode"], "gemini")
            self.assertFalse(gem_data["cached"])
            self.assertIn("Gemini summary", gem_data["summary"])

    def test_s3_aes256_and_presigned_url_when_configured(self):
        res_p = self._register("Bob Patient", "bob@example.com", "secret123", "patient")
        patient_token = res_p.get_json()["token"]

        mock_s3 = MagicMock()
        mock_s3.generate_presigned_url.return_value = "https://s3.amazonaws.com/signed-5min"
        png_payload = b"\x89PNG\r\n\x1a\nfake-png-content"

        with patch.dict(
            os.environ,
            {
                "AWS_ACCESS_KEY_ID": "AKIA_REAL_TEST_KEY",
                "AWS_SECRET_ACCESS_KEY": "REAL_SECRET_TEST_KEY",
                "S3_BUCKET_NAME": "medvault-test-bucket",
                "STORAGE_MODE": "auto",
            },
        ), patch.object(backend_app, "get_s3_client", return_value=mock_s3):
            res_up = self.client.post(
                "/api/records/upload",
                headers={"Authorization": f"Bearer {patient_token}"},
                data={
                    "title": "Chest X-Ray",
                    "doctor_email": "house@hospital.org",
                    "file": (io.BytesIO(png_payload), "xray.png"),
                },
                content_type="multipart/form-data",
            )
            self.assertEqual(res_up.status_code, 201)
            rec = res_up.get_json()["record"]
            self.assertEqual(rec["encryption_type"], "AWS-S3-AES256")
            mock_s3.put_object.assert_called_once()
            self.assertEqual(
                mock_s3.put_object.call_args.kwargs["ServerSideEncryption"], "AES256"
            )

            res_view = self.client.get(
                f"/api/records/{rec['id']}/view",
                headers={"Authorization": f"Bearer {patient_token}"},
            )
            self.assertEqual(res_view.status_code, 200)
            view_json = res_view.get_json()
            self.assertEqual(view_json["mode"], "presigned_url")
            self.assertEqual(view_json["expires_in"], 300)
            mock_s3.generate_presigned_url.assert_called_once()
            self.assertEqual(
                mock_s3.generate_presigned_url.call_args.kwargs["ExpiresIn"], 300
            )

    def test_google_oauth_auto_register_and_existing_login(self):
        # 1. New Google user chooses 'doctor' role -> auto-registered as doctor
        fake_claims_doc = {
            "email": "dr.google@hospital.org",
            "email_verified": True,
            "name": "Dr. Google",
        }
        with patch.object(
            backend_app.google_id_token,
            "verify_oauth2_token",
            return_value=fake_claims_doc,
        ):
            res_new = self.client.post(
                "/api/auth/google",
                json={"credential": "mock-google-jwt-1", "role": "doctor"},
            )
            self.assertEqual(res_new.status_code, 200)
            payload_new = res_new.get_json()
            self.assertTrue(payload_new["is_new_user"])
            self.assertEqual(payload_new["role"], "doctor")
            self.assertEqual(payload_new["name"], "Dr. Google")
            self.assertIn("token", payload_new)

        # 2. Existing Google user logs in again (even if UI sends 'patient', keeps stored 'doctor' role)
        with patch.object(
            backend_app.google_id_token,
            "verify_oauth2_token",
            return_value=fake_claims_doc,
        ):
            res_existing = self.client.post(
                "/api/auth/google",
                json={"credential": "mock-google-jwt-2", "role": "patient"},
            )
            self.assertEqual(res_existing.status_code, 200)
            payload_existing = res_existing.get_json()
            self.assertFalse(payload_existing["is_new_user"])
            self.assertEqual(payload_existing["role"], "doctor")

        # 3. Invalid Google token returns 401
        with patch.object(
            backend_app.google_id_token,
            "verify_oauth2_token",
            side_effect=ValueError("Bad token"),
        ):
            res_bad = self.client.post(
                "/api/auth/google",
                json={"credential": "invalid-token", "role": "patient"},
            )
            self.assertEqual(res_bad.status_code, 401)

    def test_config_and_google_demo_quick_login(self):
        # 1. With placeholder or unset GOOGLE_CLIENT_ID, /api/config disables live OAuth
        with patch.dict(os.environ, {"GOOGLE_CLIENT_ID": "YOUR_GOOGLE_CLIENT_ID"}):
            cfg_off = self.client.get("/api/config").get_json()
            self.assertFalse(cfg_off["google_oauth_enabled"])
            self.assertIsNone(cfg_off["google_client_id"])

            # /api/auth/google-demo succeeds cleanly
            res_demo = self.client.post(
                "/api/auth/google-demo",
                json={
                    "email": "alex.morgan@gmail.com",
                    "name": "Alex Morgan",
                    "role": "patient",
                },
            )
            self.assertEqual(res_demo.status_code, 200)
            demo_data = res_demo.get_json()
            self.assertEqual(demo_data["role"], "patient")
            self.assertEqual(demo_data["name"], "Alex Morgan")
            self.assertTrue(demo_data["is_new_user"])
            self.assertIn("token", demo_data)

            # Repeat login returns existing user without duplicating
            res_repeat = self.client.post(
                "/api/auth/google-demo",
                json={"email": "alex.morgan@gmail.com", "role": "doctor"},
            )
            self.assertEqual(res_repeat.status_code, 200)
            self.assertFalse(res_repeat.get_json()["is_new_user"])
            self.assertEqual(res_repeat.get_json()["role"], "patient")

        # 2. With valid .apps.googleusercontent.com Client ID, /api/config enables OAuth
        with patch.dict(
            os.environ,
            {"GOOGLE_CLIENT_ID": "1234567890-abc.apps.googleusercontent.com"},
        ):
            cfg_on = self.client.get("/api/config").get_json()
            self.assertTrue(cfg_on["google_oauth_enabled"])
            self.assertEqual(
                cfg_on["google_client_id"],
                "1234567890-abc.apps.googleusercontent.com",
            )
            res_blocked = self.client.post(
                "/api/auth/google-demo",
                json={"email": "someone@gmail.com", "role": "patient"},
            )
            self.assertEqual(res_blocked.status_code, 403)


if __name__ == "__main__":
    unittest.main()
