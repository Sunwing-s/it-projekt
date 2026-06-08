
import time
from pynput.keyboard import Controller


def run(rate=5.0, count=0, text="a", delay=3, timeout=5):
    controller = Controller()
    interval = 1.0 / float(rate)
    seq = text if text else "a"
    try:
        for remaining in range(delay, 0, -1):
            print(f"{remaining}s till start", end='\r')
            time.sleep(1)
        print("Startar, CTRL+C för avslut.")
        sent = 0
        t0 = time.time()
        while count <= 0 or sent < count:
            if timeout > 0 and (time.time() - t0) >= timeout:
                print("\nTimeout")
                break
            ch = seq[sent % len(seq)]
            controller.press(ch)
            controller.release(ch)
            sent += 1
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nInterrupted by user")
    finally:
        elapsed = time.time() - t0
        actual_rate = sent / elapsed if elapsed > 0 else 0
        print(f"Skickade {sent} på {elapsed:.3f}s")


def main():
    rate = 50.0
    count = 0
    text = "a"
    delay = 3
    timeout = 5.0

    run(rate=rate, count=count, text=text, delay=delay, timeout=timeout)


if __name__ == '__main__':
    main()
