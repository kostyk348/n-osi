"""Проверка моста сцены: доходит ли payload от «хоста» к «зрителю» через капсулы.

  python scene_probe.py expect 127.0.0.1:7201 127.0.0.1:7202
  python scene_probe.py deny   127.0.0.1:7201 127.0.0.1:7202
"""
import socket
import sys
import time

mode, host_addr, view_addr = sys.argv[1], sys.argv[2], sys.argv[3]
host_ip, host_port = host_addr.split(":")
view_ip, view_port = view_addr.split(":")

host = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
host.bind(("127.0.0.1", 0))
view = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
view.bind(("127.0.0.1", 0))
view.settimeout(0.5)

payload = bytes(range(256)) * 8
view.sendto(b"\x02", (view_ip, int(view_port)))
got = False
for _ in range(12):
    host.sendto(payload, (host_ip, int(host_port)))
    try:
        data, _addr = view.recvfrom(65535)
        if data == payload:
            got = True
            break
    except socket.timeout:
        pass
    time.sleep(0.25)

if mode == "both":
    # один и тот же host-сокет: сначала сцена туда, потом ввод обратно
    import struct
    if not got:
        print("FAIL: scene payload did not arrive")
        sys.exit(1)
    ev = b"" + struct.pack(">ii", 640, 480)
    host.settimeout(0.5)
    for _ in range(24):
        view.sendto(ev, (view_ip, int(view_port)))
        try:
            data, _addr = host.recvfrom(65535)
            if data == ev:
                print("OK: scene forward and input backward over capsules")
                sys.exit(0)
        except socket.timeout:
            pass
        time.sleep(0.25)
    print("FAIL: input did not reach the host side")
    sys.exit(1)

if mode == "input":
    # обратное направление: ввод зрителя должен дойти до «хоста» ровно теми же байтами
    import struct
    ev = b"" + struct.pack(">ii", 400, 300)
    view.sendto(ev, (view_ip, int(view_port)))
    host.settimeout(0.5)
    for _ in range(24):
        try:
            data, _addr = host.recvfrom(65535)
            if data == ev:
                print("OK: input delivered to host side")
                sys.exit(0)
        except socket.timeout:
            pass
        view.sendto(ev, (view_ip, int(view_port)))
        time.sleep(0.25)
    print("FAIL: input did not reach the host side")
    sys.exit(1)

if mode == "expect" and got:
    print("OK: payload delivered through capsules")
    sys.exit(0)
if mode == "deny" and not got:
    print("OK: payload denied (no read right)")
    sys.exit(0)
print(f"FAIL: mode={mode}, delivered={got}")
sys.exit(1)
