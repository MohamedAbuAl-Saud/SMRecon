import threading
import time


class Governor:
    def __init__(self, rps=0.0, concurrency=1, delay=0.0):
        self.rps = max(0.0, float(rps))
        self.interval = 1.0 / self.rps if self.rps > 0 else 0.0
        self.concurrency = max(1, int(concurrency))
        self.delay = max(0.0, float(delay))
        self.requests = 0
        self._gate = threading.Lock()
        self._next = time.monotonic()
        self._registry = threading.Lock()
        self._hosts = {}

    def _state(self, host):
        with self._registry:
            state = self._hosts.get(host)
            if state is None:
                state = {
                    "gate": threading.Semaphore(self.concurrency),
                    "active": 0,
                    "peak": 0,
                    "requests": 0,
                    "next": time.monotonic(),
                }
                self._hosts[host] = state
            return state

    def _global_wait(self):
        if not self.interval:
            return
        with self._gate:
            now = time.monotonic()
            if self._next < now:
                self._next = now
            wait = self._next - now
            self._next += self.interval
        if wait > 0:
            time.sleep(wait)

    def slot(self, host):
        return Slot(self, host)

    def summary(self):
        return {
            "requests_per_second": self.rps,
            "host_concurrency": self.concurrency,
            "host_delay_seconds": self.delay,
            "requests_issued": self.requests,
            "hosts": {
                name: {"requests": state["requests"], "peak_concurrency": state["peak"]}
                for name, state in sorted(self._hosts.items())
            },
        }


class Slot:
    def __init__(self, governor, host):
        self.governor = governor
        self.host = host
        self.state = None

    def __enter__(self):
        governor = self.governor
        state = governor._state(self.host)
        state["gate"].acquire()
        try:
            wait = state["next"] - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            governor._global_wait()
            with governor._registry:
                state["active"] += 1
                state["peak"] = max(state["peak"], state["active"])
                state["requests"] += 1
                governor.requests += 1
            state["next"] = time.monotonic() + governor.delay
        except BaseException:
            state["gate"].release()
            raise
        self.state = state
        return self

    def __exit__(self, *exc):
        with self.governor._registry:
            self.state["active"] -= 1
        self.state["gate"].release()
        return False


GOVERNOR = Governor()


def configure(rps=0.0, concurrency=1, delay=0.0):
    global GOVERNOR
    GOVERNOR = Governor(rps, concurrency, delay)
    return GOVERNOR
