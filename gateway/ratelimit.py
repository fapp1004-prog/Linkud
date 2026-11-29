"""(A) ratelimit.py — 게이트웨이·대시보드가 같이 쓰는 속도 제한. 담당: A."""

import os
import threading
import time
from collections import deque


def _rate(env: str, default: str) -> tuple[int, float]:
    """'횟수/초' 문자열을 (횟수, 초)로. 잘못 쓰면 기본값."""
    try:
        n, w = os.environ.get(env, default).split("/")
        n, w = int(n), float(w)
        if n > 0 and w > 0:
            return n, w
    except ValueError:
        pass
    n, w = default.split("/")
    return int(n), float(w)


class RateLimiter:
    """최근 window초 동안의 횟수로 제한한다(슬라이딩 윈도). 메모리에만 두며 재시작하면 초기화된다."""

    def __init__(self, max_keys: int = 20000):
        self.hits: dict[str, deque] = {}
        self.lock = threading.Lock()
        self.max_keys = max_keys

    def _q(self, key: str, window: float, now: float) -> deque:
        q = self.hits.get(key)
        if q is None:
            if len(self.hits) >= self.max_keys:          # 키가 너무 많으면 빈 것부터 정리
                for k in [k for k, v in self.hits.items() if not v or now - v[-1] > 3600]:
                    del self.hits[k]
            q = self.hits.setdefault(key, deque())
        while q and now - q[0] > window:
            q.popleft()
        return q

    def hit(self, key: str, limit: int, window: float) -> int:
        """한 번 세고 허용되면 0, 넘었으면 다시 시도까지 남은 초(1 이상)."""
        now = time.monotonic()
        with self.lock:
            q = self._q(key, window, now)
            if len(q) >= limit:
                return max(1, int(window - (now - q[0])) + 1)
            q.append(now)
            return 0

    def blocked(self, key: str, limit: int, window: float) -> int:
        """세지 않고 막힌 상태인지만 본다 (오답 횟수 확인용)."""
        now = time.monotonic()
        with self.lock:
            q = self._q(key, window, now)
            return max(1, int(window - (now - q[0])) + 1) if len(q) >= limit else 0
