#!/usr/bin/env python3
"""Pure Python 3 stdlib Apple `usbmuxd` direct client (zero `iproxy`, zero `idevice_id`).

Talks directly to Apple's local `usbmuxd` service:
  - macOS / Linux: Unix domain socket `/var/run/usbmuxd`
  - Windows:       Local TCP `127.0.0.1:27015` (Apple Mobile Device Service)

Capabilities:
  1. `list_usb_devices()` — enumerates all connected USB iPhones (`device_id`, `udid`, `product_id`)
     without needing `idevice_id` or `libimobiledevice`.
  2. `connect_device_port(udid, remote_port)` — opens a direct raw TCP tunnel straight to
     the iPhone's local port (e.g., `8099` for `ios-re-agent`), replacing `iproxy` completely.
  3. `UsbmuxBridgeManager` — lightweight in-process per-UDID loopback proxy (`127.0.0.1:<ephemeral>` ->
     direct `usbmuxd` socket) so HTTP/WebSocket/C clients can talk to N USB iPhones simultaneously
     with zero `iproxy` binary and zero port collisions.
"""
import atexit
import os
import platform
import plistlib
import select
import socket
import struct
import threading


USBMUX_PROTOCOL_PLIST = 1
USBMUX_MSG_PLIST = 8
USBMUX_UNIX_PATH = "/var/run/usbmuxd"
USBMUX_WIN_ADDR = ("127.0.0.1", 27015)

APPLE_PRODUCT_IDS = {
    0x12A8: "iPhone",
    0x12AB: "iPad",
    0x12AA: "iPod touch",
}


def _open_usbmux_socket(timeout=3.0):
    if platform.system() == "Windows":
        s = socket.create_connection(USBMUX_WIN_ADDR, timeout=timeout)
        s.settimeout(timeout)
        return s
    if not os.path.exists(USBMUX_UNIX_PATH):
        raise FileNotFoundError(f"usbmuxd socket not found at {USBMUX_UNIX_PATH}")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(USBMUX_UNIX_PATH)
    return s


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("usbmuxd closed connection")
        buf.extend(chunk)
    return bytes(buf)


def _send_plist(sock, payload_dict, tag=1):
    body = plistlib.dumps(payload_dict, fmt=plistlib.FMT_XML)
    header = struct.pack("<IIII", 16 + len(body), USBMUX_PROTOCOL_PLIST, USBMUX_MSG_PLIST, tag)
    sock.sendall(header + body)


def _recv_plist(sock):
    hdr = _recv_exact(sock, 16)
    total_len, _version, _msg_type, _tag = struct.unpack("<IIII", hdr)
    if total_len < 16 or total_len > 4 * 1024 * 1024:
        raise ValueError(f"Invalid usbmuxd packet length: {total_len}")
    body = _recv_exact(sock, total_len - 16)
    return plistlib.loads(body)


def is_usbmux_available():
    if platform.system() == "Windows":
        try:
            with socket.create_connection(USBMUX_WIN_ADDR, timeout=0.6):
                return True
        except OSError:
            return False
    return os.path.exists(USBMUX_UNIX_PATH)


def list_usb_devices(timeout=2.5):
    """Return list of dicts for all USB-attached iOS devices directly from `usbmuxd`."""
    sock = _open_usbmux_socket(timeout=timeout)
    try:
        _send_plist(
            sock,
            {
                "MessageType": "ListDevices",
                "ClientVersionString": "ios-scrcpy-usbmux",
                "ProgName": "ios-scrcpy",
                "kLibUSBMuxVersion": 3,
            },
            tag=1,
        )
        resp = _recv_plist(sock)
    finally:
        try:
            sock.close()
        except OSError:
            pass

    devices = []
    seen = set()
    for entry in resp.get("DeviceList", []) or []:
        props = entry.get("Properties") or {}
        conn = str(props.get("ConnectionType") or "USB")
        if conn.lower() != "usb":
            continue
        udid = str(props.get("SerialNumber") or "").strip()
        dev_id = entry.get("DeviceID", props.get("DeviceID"))
        if not udid or dev_id is None or udid in seen:
            continue
        seen.add(udid)
        pid = int(props.get("ProductID") or 0)
        devices.append(
            {
                "device_id": int(dev_id),
                "udid": udid,
                "product_id": pid,
                "family": APPLE_PRODUCT_IDS.get(pid, "iOS Device"),
                "connection_type": conn,
            }
        )
    return devices


def connect_device_port(remote_port, udid=None, device_id=None, timeout=4.0):
    """Open a direct raw socket to `remote_port` on a USB iPhone via `usbmuxd` (no `iproxy`!)."""
    target_id = device_id
    if target_id is None:
        devs = list_usb_devices(timeout=min(timeout, 2.5))
        if not devs:
            raise ConnectionError("No USB iOS device attached to usbmuxd")
        if udid:
            matched = [d for d in devs if d["udid"].lower() == str(udid).strip().lower()]
            if not matched:
                raise ConnectionError(f"USB iOS device not found in usbmuxd: {udid}")
            target_id = matched[0]["device_id"]
        else:
            target_id = devs[0]["device_id"]

    sock = _open_usbmux_socket(timeout=timeout)
    try:
        # usbmuxd expects PortNumber in network byte order (big-endian uint16 packed as int)
        port_be = socket.htons(int(remote_port))
        _send_plist(
            sock,
            {
                "MessageType": "Connect",
                "ClientVersionString": "ios-scrcpy-usbmux",
                "ProgName": "ios-scrcpy",
                "kLibUSBMuxVersion": 3,
                "DeviceID": int(target_id),
                "PortNumber": int(port_be),
            },
            tag=2,
        )
        resp = _recv_plist(sock)
        if resp.get("MessageType") != "Result" or int(resp.get("Number", -1)) != 0:
            code = resp.get("Number")
            raise ConnectionError(f"usbmuxd Connect to device {target_id}:{remote_port} failed (code={code})")
        sock.settimeout(None)
        return sock
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _pump_bidirectional(a, b):
    try:
        a.setblocking(False)
        b.setblocking(False)
        socks = [a, b]
        while socks:
            rlist, _, xlist = select.select(socks, [], socks, 5.0)
            if xlist:
                break
            for s in rlist:
                other = b if s is a else a
                try:
                    data = s.recv(65536)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    data = b""
                if not data:
                    return
                view = memoryview(data)
                sent = 0
                while sent < len(data):
                    try:
                        n = other.send(view[sent:])
                        if n <= 0:
                            return
                        sent += n
                    except BlockingIOError:
                        _, wlist, _ = select.select([], [other], [], 3.0)
                        if not wlist:
                            return
                    except OSError:
                        return
    finally:
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


class _SingleDeviceBridge:
    """In-process loopback TCP bridge (`127.0.0.1:<local_port>` -> `usbmuxd` `device:<remote_port>`)."""

    def __init__(self, udid, remote_port):
        self.udid = udid
        self.remote_port = int(remote_port)
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(32)
        self._srv.settimeout(0.5)
        self.local_port = self._srv.getsockname()[1]
        self._thread = threading.Thread(target=self._accept_loop, name=f"usbmux-{self.local_port}", daemon=True)
        self._thread.start()

    def alive(self):
        return not self._stop.is_set() and self._thread.is_alive()

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                cli, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                cli.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                cli.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 524288)
            except OSError:
                pass
            threading.Thread(target=self._handle_client, args=(cli,), daemon=True).start()

    def _handle_client(self, cli):
        try:
            remote = connect_device_port(self.remote_port, udid=self.udid, timeout=4.0)
        except Exception:
            try:
                cli.close()
            except OSError:
                pass
            return
        _pump_bidirectional(cli, remote)

    def close(self):
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass


class UsbmuxBridgeManager:
    """Drop-in zero-`iproxy` replacement managing per-(udid, remote_port) direct `usbmuxd` tunnels."""

    def __init__(self):
        self._lock = threading.Lock()
        self._bridges = {}
        atexit.register(self.cleanup)

    def resolve_endpoint(self, remote_port, udid=None):
        """Return (`127.0.0.1`, local_port, None) via direct `usbmuxd`, or `(None, None, err)`."""
        if not is_usbmux_available():
            return None, None, "usbmuxd not available"
        try:
            devs = list_usb_devices(timeout=1.5)
        except Exception as exc:
            return None, None, f"usbmuxd list failed: {exc}"
        if not devs:
            return None, None, "No USB iOS device connected"

        resolved_udid = udid
        if resolved_udid:
            if not any(d["udid"].lower() == resolved_udid.lower() for d in devs):
                return None, None, f"USB iOS device {resolved_udid} not connected"
        else:
            resolved_udid = devs[0]["udid"]

        key = (resolved_udid.lower(), int(remote_port))
        with self._lock:
            existing = self._bridges.get(key)
            if existing and existing.alive():
                return "127.0.0.1", existing.local_port, None
            bridge = _SingleDeviceBridge(resolved_udid, int(remote_port))
            self._bridges[key] = bridge
            return "127.0.0.1", bridge.local_port, None

    def cleanup(self):
        with self._lock:
            items = list(self._bridges.values())
            self._bridges.clear()
        for b in items:
            b.close()
