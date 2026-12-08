# test_hash_id.py
from hash_id import identify


def top(text):
    return identify(text)[0]


def test_md5_is_medium():
    result = top("098f6bcd4621d373cade4e832627b4f6")
    assert result.algorithm == "MD5"
    assert result.confidence == "medium"


def test_prefix_is_high():
    result = top("$argon2id$v=19$m=65536,t=3,p=4$abc$def")
    assert result.algorithm == "Argon2id"
    assert result.confidence == "high"


def test_mysql5_requires_uppercase():
    assert top("*94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29").algorithm == "MySQL5"
    assert identify("*94bdcebe19083ce2a1f959fd02f964c7af4cfc29") == []


def test_jwt_hint():
    assert top("eyJhbGciOiJIUzI1NiJ9.e30.abc").algorithm == "JWT (not a hash)"


def test_empty_and_garbage():
    assert identify("") == []
    assert identify("not a hash") == []
