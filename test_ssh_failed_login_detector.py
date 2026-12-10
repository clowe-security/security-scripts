import unittest
from ssh_failed_login_detector import ssh_failed_login_detector


class TestSSHDetector(unittest.TestCase):

    def test_three_failed_logins_same_ip_hits_threshold(self):
        logs = [
            "Sep 4 08:14:31 server01 sshd[1025]: Failed password for admin from 203.0.113.42 port 51444 ssh2",
            "Sep 4 08:14:22 server01 sshd[1023]: Failed password for root from 203.0.113.42 port 51442 ssh2",
            "Sep 4 08:14:26 server01 sshd[1024]: Failed password for root from 203.0.113.42 port 51443 ssh2",
        ]
        result = ssh_failed_login_detector(logs)
        self.assertEqual(
            result, {"203.0.113.42": {"count": 3, "users": {"admin", "root"}}}
        )

    def test_invalid_user_lines_capture_real_username(self):
        logs = [
            "Sep 4 08:15:01 server01 sshd[1030]: Failed password for invalid user admin from 198.51.100.7 port 50000 ssh2"
        ]
        result = ssh_failed_login_detector(logs)
        self.assertEqual(result["198.51.100.7"]["users"], {"admin"})

    def test_username_with_dot_captured_fully(self):
        logs = [
            "Sep 4 08:16:00 server01 sshd[1031]: Failed password for john.doe from 198.51.100.8 port 50001 ssh2"
        ]
        result = ssh_failed_login_detector(logs)
        self.assertEqual(result["198.51.100.8"]["users"], {"john.doe"})


if __name__ == "__main__":
    unittest.main()
