"""The Resend channel: one JSON POST per message to a local stub of the Resend HTTP API (tests/test_webhook_channel.py's
Hook on port 0); synthetic data only. Mirrors the Mailgun tests in test_clients.py and test_notify_generic.py."""
from __future__ import annotations

import json
import os
import socket
import threading
import unittest

from _env import FW1_ENV, clean_env, restore
from test_webhook_channel import Hook

from leasewatch import notify
from leasewatch.config import Config

DEVICE = {"ip": "10.0.1.8", "mac": "02:00:00:00:00:07", "hostname": "evil\r\nBcc: x@example.com", "vendor": "",
          "vlan": "HomeNet", "lease_type": "dynamic"}
SUBJECT, TEXT = "fw1 is down", "fw1: connection refused (3 failed polls)"


def alert() -> notify.Message:
    return notify.Message(subject=SUBJECT, text=TEXT, event="source_down")


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.saved = clean_env({"no_proxy": "*", "NO_PROXY": "*", **FW1_ENV})  # a valid source: validate() checks it too
        self.addCleanup(restore, self.saved)

    def hook(self, status: int = 200, headers: dict | None = None) -> Hook:
        h = Hook(status=status, headers=headers)
        self.addCleanup(h.close)
        return h

    def cfg(self, base: str, **extra: str) -> Config:
        os.environ.update({"RESEND_KEY": "re_test_key_123", "RESEND_FROM": "watch@example.com", "MAIL_TO": "ops@example.com",
                           "RESEND_API_BASE": base, **extra})
        return Config()


class ResendChannelTests(Base):
    def test_post_body_and_headers(self) -> None:
        h = self.hook()
        cfg = self.cfg(h.url, MAIL_TO="ops@example.com, second@example.com", MAIL_FROM_NAME="Site watch")
        self.assertEqual(notify.send(cfg, alert()), ["resend"])
        self.assertEqual(len(h.requests), 1)
        path, headers, body = h.requests[0]
        self.assertEqual(path, "/emails")
        self.assertEqual(headers["authorization"], "Bearer re_test_key_123")
        self.assertEqual(headers["content-type"], "application/json")
        self.assertTrue(headers["user-agent"].startswith("leasewatch/"))
        self.assertEqual(json.loads(body), {"from": "Site watch <watch@example.com>", "to": ["ops@example.com", "second@example.com"],
                                            "subject": SUBJECT, "text": TEXT})

    def test_channel_on_only_with_all_three_settings(self) -> None:
        cfg = self.cfg("https://api.resend.com")
        self.assertEqual((cfg.mail_channels, cfg.validate()), (["resend"], []))  # the default base passes the URL checks
        for missing in ("RESEND_KEY", "RESEND_FROM", "MAIL_TO"):
            cfg = self.cfg("https://api.resend.com", **{missing: ""})
            self.assertNotIn("resend", cfg.mail_channels, missing)

    def test_new_devices_subject_is_sanitised(self) -> None:
        h = self.hook()
        notify.new_devices(self.cfg(h.url), [DEVICE])
        subject = json.loads(h.requests[0][2])["subject"]
        self.assertNotIn("\r", subject); self.assertNotIn("\n", subject)
        self.assertIn("evil  Bcc: x@example.com", subject)

    def test_http_error_names_the_status_only(self) -> None:
        for status in (401, 403, 422, 429, 500):
            h = self.hook(status)
            with self.assertRaises(notify.ResendError) as cm:
                notify.ResendChannel(self.cfg(h.url)).send(alert())
            self.assertEqual(str(cm.exception), f"resend: HTTP {status}")
            self.assertNotIn("re_test_key_123", str(cm.exception))

    def test_failure_is_counted_by_send_and_retried_later(self) -> None:
        h = self.hook(429)
        backoff = notify.Backoff(base=120)
        with self.assertRaises(notify.NotifyError):
            notify.send(self.cfg(h.url), alert(), backoff)
        self.assertFalse(backoff.due("resend"))
        self.assertEqual(backoff.states(), {"resend": False})

    def test_redirect_is_not_followed(self) -> None:
        # a 3xx would resend the Authorization header (the API key) to the redirect target
        target = self.hook()
        h = self.hook(302, {"Location": target.url + "/emails"})
        with self.assertRaises(notify.ResendError) as cm:
            notify.ResendChannel(self.cfg(h.url)).send(alert())
        self.assertEqual(str(cm.exception), "resend: HTTP 302 (redirect not followed)")
        self.assertEqual(target.requests, [])

    def test_connection_refused_is_resenderror(self) -> None:
        h = self.hook()
        url = h.url
        h.close()
        with self.assertRaises(notify.ResendError) as cm:
            notify.ResendChannel(self.cfg(url)).send(alert())
        self.assertTrue(str(cm.exception).startswith("resend: "))

    def test_malformed_status_line_is_bad_response(self) -> None:
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0)); srv.listen(1)
        self.addCleanup(srv.close)

        def answer() -> None:
            conn, _ = srv.accept()
            with conn:
                conn.recv(65536)
                conn.sendall(b"garbage\r\n\r\n")
        t = threading.Thread(target=answer, daemon=True); t.start()
        with self.assertRaises(notify.ResendError) as cm:
            notify.ResendChannel(self.cfg(f"http://127.0.0.1:{srv.getsockname()[1]}")).send(alert())
        t.join(5)
        self.assertEqual(str(cm.exception), "resend: bad response")

    def test_base_without_scheme_names_the_setting_not_the_url(self) -> None:
        cfg = Config(resend_key="re_k", resend_from="watch@example.com", mail_to="ops@example.com", resend_api_base="api.resend.com")
        with self.assertRaises(notify.ResendError) as cm:
            notify.ResendChannel(cfg).send(alert())
        self.assertEqual(str(cm.exception), "resend: bad RESEND_API_BASE")


class ResendConfigTests(Base):
    def problems(self, **env: str) -> list[str]:
        os.environ.update(env)
        return Config().validate()

    def test_from_and_to_checked_with_key(self) -> None:
        self.assertIn("RESEND_FROM must be an e-mail address (required with RESEND_KEY)",
                      self.problems(RESEND_KEY="re_k", MAIL_TO="ops@example.com"))
        self.assertIn("RESEND_FROM must be an e-mail address (required with RESEND_KEY)",
                      self.problems(RESEND_KEY="re_k", RESEND_FROM="wätch@example.com", MAIL_TO="ops@example.com"))
        self.assertIn("MAIL_TO must be one or more e-mail addresses, comma separated (required with RESEND_KEY)",
                      self.problems(RESEND_KEY="re_k", RESEND_FROM="watch@example.com", MAIL_TO="ops"))
        self.assertEqual(self.problems(RESEND_KEY="re_k", RESEND_FROM="watch@example.com", MAIL_TO="a@example.com, b@example.com"), [])
        self.assertEqual(self.problems(RESEND_KEY="", RESEND_FROM="nonsense"), [])  # without the key the channel is off and unchecked

    def test_api_base_checked(self) -> None:
        self.assertIn("RESEND_API_BASE must be a URL (https://api.resend.com)", self.problems(RESEND_API_BASE="api.resend.com"))
        self.assertIn("RESEND_API_BASE is not a valid URL", self.problems(RESEND_API_BASE="https://api.resend.com:0"))
        self.assertIn("RESEND_API_BASE must not contain credentials", self.problems(RESEND_API_BASE="https://user:pw@api.resend.com"))
        os.environ.pop("RESEND_API_BASE", None)
        self.assertEqual(Config().resend_api_base, "https://api.resend.com")  # the default when the variable is absent
        os.environ["RESEND_API_BASE"] = "https://api.resend.com/"
        self.assertEqual(Config().resend_api_base, "https://api.resend.com")  # a trailing slash is dropped


if __name__ == "__main__":
    unittest.main()
