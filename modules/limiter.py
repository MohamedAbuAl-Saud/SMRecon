import threading
import time


class Limiter:
    def __init__(self, rate):
        self.rate = max(0.0, float(rate))
        self.interval = 1.0 / self.rate if self.rate else 0.0
        self.lock = threading.Lock()
        self.next_slot = time.monotonic()

    def wait(self):
        if not self.interval:
            return
        with self.lock:
            now = time.monotonic()
            if self.next_slot < now:
                self.next_slot = now
            delay = self.next_slot - now
            self.next_slot += self.interval
        if delay > 0:
            time.sleep(delay)
