
from pynput import keyboard ## grunden för att övervaka tangenttryckningar
from collections import deque
import threading
import time
import statistics
import logging
import os




class KeystrokeMonitor:
    def __init__(self, window_seconds=1.0, normal_threshold=8.0, fast_threshold=20.0,
                 check_interval=0.1, log_file=None): 
        self.window_seconds = float(window_seconds)
        self.normal_threshold = float(normal_threshold)
        self.fast_threshold = float(fast_threshold)
        self.check_interval = float(check_interval)
        self.timestamps = deque()
        self._stop_event = threading.Event()
        self._alerted_state = None
        self._lock = threading.Lock()
        self.log_file = log_file or os.path.join(os.getcwd(), "keystroke_alerts.log")

        logging.basicConfig(level=logging.INFO,
                            format='%(asctime)s [%(levelname)s] %(message)s',
                            handlers=[logging.FileHandler(self.log_file, encoding='utf-8'),
                                      logging.StreamHandler()])

        self._listener = None
        self._checker_thread = None

    def _on_press(self, key):
        now = time.time()
        with self._lock:
            self.timestamps.append(now)
            cutoff = now - self.window_seconds
            while self.timestamps and self.timestamps[0] < cutoff:
                self.timestamps.popleft()

    def _maybe_alert(self, now):
        with self._lock:
            count = len(self.timestamps)
            if count == 0:
                self._alerted_state = None
                return
            rate = count / self.window_seconds
            first_ts = self.timestamps[0]
            inter_events = [t2 - t1 for t1, t2 in zip(self.timestamps, list(self.timestamps)[1:])]

        alert_type = None
        if rate >= self.fast_threshold:
            alert_type = 'snabb'
        elif rate >= self.normal_threshold:
            alert_type = 'normal'

        if alert_type is None:
            if self._alerted_state is not None:
                logging.info(f"Knapptryck avslutat (hastighet={rate:.2f} k/s)")
            self._alerted_state = None
            return

        if self._alerted_state != alert_type:
            detection_time = now
            latency = detection_time - first_ts
            possible_autorun = False
            if len(inter_events) >= 3:
                std = statistics.pstdev(inter_events)
                mean = statistics.mean(inter_events)
                if mean > 0 and (std / mean) < 0.05 and mean < 0.02:
                    possible_autorun = True

            logging.warning(
                f"VARNING: {alert_type} knapptryck — hastighet={count}/s, fördröjning={latency:.3f}s, självkörande={possible_autorun}"
            )
            self._alerted_state = alert_type

    def _checker(self):
        while not self._stop_event.is_set():
            now = time.time()
            try:
                self._maybe_alert(now)
            except Exception as e:
                logging.exception(f"Problem: {e}")
            time.sleep(self.check_interval)


    def start(self):
        if self._listener is not None:
            return

        self._stop_event.clear()
        self._listener = keyboard.Listener(on_press=lambda k: self._on_press(k))
        self._listener.daemon = True
        self._listener.start()

        self._checker_thread = threading.Thread(target=self._checker, daemon=True)
        self._checker_thread.start()

        logging.info("KeystrokeMonitor startat")

    def stop(self):
        self._stop_event.set()
        if self._listener:
            try:
                self._listener.stop()
            except Exception:
                pass
        logging.info("KeystrokeMonitor avslutat")


if __name__ == '__main__':
    m = KeystrokeMonitor()
    m.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        m.stop()
