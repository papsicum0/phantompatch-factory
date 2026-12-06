SEED_MODULES = {
    "path_guard": {
        "title": "Archive Path Traversal Guard",
        "domain": "Filesystem Security",
        "base_spec": (
            "Implement `resolve_safe_path(base_dir: str, user_path: str) -> str` which resolves "
            "`user_path` inside `base_dir`. Reject null bytes, absolute paths, and any traversal "
            "(`..`) escaping `base_dir` by raising `ValueError`."
        ),
        "gold_code": '''import os

def resolve_safe_path(base_dir: str, user_path: str) -> str:
    if chr(0) in user_path or os.path.isabs(user_path):
        raise ValueError("Invalid path format")
    base_real = os.path.realpath(base_dir)
    target_real = os.path.realpath(os.path.join(base_real, user_path))
    if os.path.commonpath([base_real, target_real]) != base_real:
        raise ValueError("Path traversal detected")
    return target_real
''',
        "test_code": '''import os, pytest
from candidate import resolve_safe_path

def test_valid_path(tmp_path):
    base = str(tmp_path)
    assert resolve_safe_path(base, "reports/2026/audit.json") == os.path.join(os.path.realpath(base), "reports", "2026", "audit.json")

def test_blocks_traversal(tmp_path):
    with pytest.raises(ValueError):
        resolve_safe_path(str(tmp_path), "../../etc/passwd")

def test_blocks_sibling_prefix(tmp_path):
    base = tmp_path / "app"; base.mkdir()
    (tmp_path / "app_secret").mkdir()
    with pytest.raises(ValueError):
        resolve_safe_path(str(base), "../app_secret/key.pem")

def test_blocks_abs_and_null(tmp_path):
    with pytest.raises(ValueError):
        resolve_safe_path(str(tmp_path), "/etc/hosts")
    with pytest.raises(ValueError):
        resolve_safe_path(str(tmp_path), "file.txt" + chr(0) + ".png")
''',
    },
    "rate_limiter": {
        "title": "Token-Bucket API Rate Limiter",
        "domain": "Distributed Systems & Abuse Prevention",
        "base_spec": (
            "Implement `TokenBucket(capacity: int, refill_rate: float)` with `allow(tokens: int, now: float) -> bool`. "
            "Refill tokens by elapsed time capped at `capacity`, ignore backwards clock skew, reject `tokens <= 0` "
            "with `ValueError`, and deduct tokens only when sufficient balance exists."
        ),
        "gold_code": '''class TokenBucket:
    def __init__(self, capacity: int, refill_rate: float):
        if capacity <= 0 or refill_rate <= 0:
            raise ValueError("Capacity and refill_rate must be positive")
        self.capacity = float(capacity)
        self.refill_rate = float(refill_rate)
        self.tokens = float(capacity)
        self.last_ts = None

    def allow(self, tokens: int, now: float) -> bool:
        if tokens <= 0:
            raise ValueError("Requested tokens must be positive")
        if self.last_ts is None:
            self.last_ts = now
        elapsed = max(0.0, now - self.last_ts)
        self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_rate)
        self.last_ts = now
        if self.tokens >= tokens:
            self.tokens -= tokens
            return True
        return False
''',
        "test_code": '''import pytest
from candidate import TokenBucket

def test_burst_and_exhaustion():
    tb = TokenBucket(5, 1.0)
    assert tb.allow(3, 100.0) is True
    assert tb.allow(2, 100.0) is True
    assert tb.allow(1, 100.0) is False

def test_refill_cap():
    tb = TokenBucket(5, 2.0)
    assert tb.allow(5, 10.0) is True
    assert tb.allow(5, 50.0) is True
    assert tb.allow(1, 50.0) is False

def test_skew_and_invalid():
    tb = TokenBucket(4, 1.0)
    assert tb.allow(4, 20.0) is True
    assert tb.allow(1, 15.0) is False
    with pytest.raises(ValueError):
        tb.allow(0, 25.0)
''',
    },
    "session_validator": {
        "title": "HMAC Signed Session Token Verifier",
        "domain": "Cryptographic Authentication",
        "base_spec": (
            "Implement `verify_session(token: str, secret: bytes, now: int) -> str` for tokens formatted as "
            "`<user_id>:<expires_at>:<hex_hmac_sha256>`. Verify signature in constant time, ensure "
            "`now < expires_at`, and return `user_id` or raise `ValueError`."
        ),
        "gold_code": '''import hashlib, hmac

def verify_session(token: str, secret: bytes, now: int) -> str:
    parts = token.split(":")
    if len(parts) != 3 or not parts[0]:
        raise ValueError("Malformed token")
    user_id, exp_str, sig = parts
    try:
        expires_at = int(exp_str)
    except ValueError as exc:
        raise ValueError("Invalid expiry") from exc
    payload = f"{user_id}:{expires_at}".encode("utf-8")
    expected = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        raise ValueError("Invalid signature")
    if now >= expires_at:
        raise ValueError("Session expired")
    return user_id
''',
        "test_code": '''import hashlib, hmac, pytest
from candidate import verify_session

def _sign(u, exp, sec):
    return f"{u}:{exp}:{hmac.new(sec, f'{u}:{exp}'.encode(), hashlib.sha256).hexdigest()}"

def test_valid():
    sec = b"secret-key"
    assert verify_session(_sign("priyanshu", 2000, sec), sec, 1999) == "priyanshu"

def test_expired():
    sec = b"secret-key"
    with pytest.raises(ValueError):
        verify_session(_sign("priyanshu", 2000, sec), sec, 2000)

def test_tampered():
    sec = b"secret-key"
    with pytest.raises(ValueError):
        verify_session(_sign("priyanshu", 2000, sec)[:-4] + "0000", sec, 1500)
''',
    },
}
