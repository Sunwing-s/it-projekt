import threading
import time
import port_listener
from keystroke_monitor import KeystrokeMonitor



def main():
    print("Startar...")
    port_listener_thread = threading.Thread(target=port_listener.monitor_usb, daemon=True)
    port_listener_thread.start()

    try:
        keystroke_monitor = KeystrokeMonitor()
        keystroke_monitor.start()
    except Exception as e:
        print(f"Lyckades inte starta: {e}")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nAvslutat.")
        if keystroke_monitor is not None:
            try:
                keystroke_monitor.stop()
            except Exception:
                pass
        exit()





if __name__ == "__main__":
    main()