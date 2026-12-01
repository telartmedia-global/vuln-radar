import pytest

from app.security import UnsafeURLError, validate_feed_url


class TestRejects:
    @pytest.mark.parametrize(
        "url",
        [
            "",
            "   ",
            "ftp://feeds.example.org/rss",
            "file:///etc/passwd",
            "https://user:secret@feeds.example.org/rss",
            "https://feeds.example.org:notaport/rss",
            "http://localhost/rss",
            "http://localhost.localdomain/rss",
            "https://metadata.google.internal/computeMetadata",
            "http://feeds.internal/rss",
            "http://printer.local/rss",
            "http://127.0.0.1:8080/rss",
            "http://[::1]/rss",
            "http://10.1.2.3/rss",
            "http://192.168.1.5/rss",
            "http://169.254.169.254/latest/meta-data",
            "https://" + "a" * 1001 + "/rss",
        ],
    )
    def test_unsafe_urls(self, url):
        with pytest.raises(UnsafeURLError):
            validate_feed_url(url)


class TestAccepts:
    def test_public_ip(self):
        assert validate_feed_url("https://1.1.1.1/feed.xml") == "https://1.1.1.1/feed.xml"

    def test_public_ipv6(self):
        assert validate_feed_url("https://[2606:4700:4700::1111]/feed") == (
            "https://[2606:4700:4700::1111]/feed"
        )

    def test_private_allowed_when_enabled(self):
        assert validate_feed_url("http://192.168.1.5/rss", allow_private=True) == (
            "http://192.168.1.5/rss"
        )

    def test_strips_whitespace(self):
        assert validate_feed_url("  https://1.1.1.1/rss  ") == "https://1.1.1.1/rss"
