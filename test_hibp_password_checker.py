import unittest
from unittest.mock import patch
from urllib.parse import urlparse

import hibp_password_checker as hibp


class FakeResponse:
    def __init__(self, text):
        self.data = text.encode()
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False
    def read(self):
        return self.data


class CheckerTests(unittest.TestCase):
    def test_sha1_parts(self):
        prefix, suffix = hibp.sha1_parts("password")
        self.assertEqual(prefix, "5BAA6")
        self.assertEqual(prefix + suffix, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8")

    def test_parse_found_and_not_found(self):
        self.assertEqual(hibp.parse_count("ABC:0\r\nDEF:42\r\n", "DEF"), 42)
        self.assertEqual(hibp.parse_count("ABC:1\r\n", "DEF"), 0)

    @patch("urllib.request.urlopen")
    def test_only_prefix_is_sent(self, mocked_open):
        mocked_open.return_value = FakeResponse("1E4C9B93F3F0682250B6CF8331B7EE68FD8:99\r\n")
        self.assertEqual(hibp.check_password("password"), 99)
        request = mocked_open.call_args.args[0]
        self.assertTrue(request.full_url.endswith("/5BAA6"))
        self.assertNotIn("password", urlparse(request.full_url).path.lower())
        self.assertEqual(request.get_header("Add-padding"), "true")


if __name__ == "__main__":
    unittest.main()
