"""Windows support for ShortPal: stats, fixed button actions and process lookup.

Standard library only (ctypes, winreg). Imported only when running on Windows.
Nothing here goes through a shell; user input reaches Windows only as an already
validated http(s)/mailto link or as an app name looked up in the Start menu list.
"""
import ctypes
import json
import os
import subprocess
import threading
import time
from ctypes import wintypes

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                                ctypes.POINTER(wintypes.DWORD)]
kernel32.GetTickCount64.restype = ctypes.c_ulonglong

CREATE_NO_WINDOW = 0x08000000


# ---------------------------------------------------------------- stats
def _filetime(ft):
    return (ft.dwHighDateTime << 32) | ft.dwLowDateTime


def _cpu_times():
    idle, kern, user = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
    if not kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kern), ctypes.byref(user)):
        return None
    return _filetime(idle), _filetime(kern) + _filetime(user)  # kernel time includes idle


_prev_cpu = None


def cpu():
    global _prev_cpu
    if _prev_cpu is None:
        _prev_cpu = _cpu_times()
        time.sleep(0.3)
    now, prev = _cpu_times(), _prev_cpu
    _prev_cpu = now
    if not now or not prev or now[1] <= prev[1]:
        return None
    return round(max(0.0, min(100.0, 100.0 * (1 - (now[0] - prev[0]) / (now[1] - prev[1])))), 1)


class _MemoryStatus(ctypes.Structure):
    _fields_ = [("dwLength", wintypes.DWORD), ("dwMemoryLoad", wintypes.DWORD)] + [
        (n, ctypes.c_ulonglong) for n in ("ullTotalPhys", "ullAvailPhys", "ullTotalPageFile", "ullAvailPageFile",
                                          "ullTotalVirtual", "ullAvailVirtual", "ullAvailExtendedVirtual")]


def ram():
    m = _MemoryStatus()
    m.dwLength = ctypes.sizeof(m)
    if not kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
        return None
    return {"used": m.ullTotalPhys - m.ullAvailPhys, "total": m.ullTotalPhys}


class _PowerStatus(ctypes.Structure):
    _fields_ = [("ACLineStatus", ctypes.c_ubyte), ("BatteryFlag", ctypes.c_ubyte), ("BatteryLifePercent", ctypes.c_ubyte),
                ("SystemStatusFlag", ctypes.c_ubyte), ("BatteryLifeTime", wintypes.DWORD),
                ("BatteryFullLifeTime", wintypes.DWORD)]


def parse_power(ac, flag, percent, seconds):
    if percent > 100 or flag == 255 or flag & 128:  # unknown, or no battery in this computer
        return None
    on_ac = ac == 1
    if flag & 8:
        state = "charging"
    elif on_ac:
        state = "charged" if percent >= 99 else "not charging"
    else:
        state = "discharging"
    remaining = None if on_ac or seconds == 0xFFFFFFFF else "%d:%02d" % (seconds // 3600, seconds % 3600 // 60)
    return {"percent": percent, "state": state, "on_ac": on_ac, "remaining": remaining}


def battery():
    p = _PowerStatus()
    if not kernel32.GetSystemPowerStatus(ctypes.byref(p)):
        return None
    return parse_power(p.ACLineStatus, p.BatteryFlag, p.BatteryLifePercent, p.BatteryLifeTime)


def uptime_seconds():
    return int(kernel32.GetTickCount64() // 1000)


# ---------------------------------------------------------------- apps
# English names that work on any Windows language, used when the Start menu has no exact match
BUILTIN_APPS = {"file explorer": "explorer.exe", "notepad": "notepad.exe", "terminal": "wt.exe",
                "calculator": "calc.exe", "microsoft edge": "msedge.exe"}
_apps = {}
_apps_at = 0
_apps_lock = threading.Lock()


def start_apps():
    """{app name: AppUserModelID} from the Start menu, cached for five minutes."""
    global _apps, _apps_at
    with _apps_lock:
        if _apps and time.time() - _apps_at < 300:
            return _apps
        ps = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; ConvertTo-Json -Compress @(Get-StartApps | Select-Object Name,AppID)"
        try:
            out = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True,
                                 timeout=30, stdin=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW).stdout
            items = json.loads(out.decode("utf-8-sig"))
            _apps = {i["Name"]: i["AppID"] for i in items if i.get("Name") and i.get("AppID")}
            _apps_at = time.time()
        except Exception:
            pass
        return _apps


def installed_app_names():
    return list(start_apps()) + [n.title() for n in BUILTIN_APPS]


def _app_target(name):
    wanted = name.strip().lower()
    for n, app_id in start_apps().items():
        if n.lower() == wanted:
            return "shell:AppsFolder\\" + app_id
    return BUILTIN_APPS.get(wanted)


# ---------------------------------------------------------------- button actions
KEYS = {
    "media_play_pause": (0xB3,), "media_next": (0xB0,), "media_prev": (0xB1,),
    "volume_mute": (0xAD,), "volume_down": (0xAE,), "volume_up": (0xAF,),
    "screenshot": (0x5B, 0x2C),  # Win+PrintScreen: Windows saves to Pictures\Screenshots
}


def _press(keys):
    for k in keys:
        user32.keybd_event(k, 0, 1, 0)
    for k in reversed(keys):
        user32.keybd_event(k, 0, 1 | 2, 0)


def _toggle_dark_mode():
    import winreg
    path = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
        try:
            light = winreg.QueryValueEx(key, "AppsUseLightTheme")[0]
        except FileNotFoundError:
            light = 1
        for name in ("AppsUseLightTheme", "SystemUsesLightTheme"):
            winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, 0 if light else 1)
    # tell open windows that the theme changed
    user32.SendMessageTimeoutW(wintypes.HWND(0xFFFF), 0x001A, wintypes.WPARAM(0),
                               ctypes.c_wchar_p("ImmersiveColorSet"), 2, 200, None)


def run_action(argv):
    """Run the list made by server.build_windows_command. Returns (ok, message)."""
    kind, value = argv
    if kind == "startfile":
        os.startfile(value)
    elif kind == "open_app":
        target = _app_target(value)
        if not target:
            return False, "app not found"
        os.startfile(target)
    elif kind == "keys":
        _press(KEYS[value])
    elif kind == "toggle_dark_mode":
        _toggle_dark_mode()
    elif kind == "lock_screen":
        if not user32.LockWorkStation():
            return False, "could not lock"
    else:
        return False, "unsupported action"
    return True, "ok"


# ---------------------------------------------------------------- processes
def process_image(pid):
    """Executable path of a running process, or None. (os.kill(pid, 0) is not a harmless probe on Windows.)"""
    h = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return None
    try:
        code = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(h, ctypes.byref(code)) or code.value != 259:  # STILL_ACTIVE
            return None
        size = wintypes.DWORD(1024)
        buf = ctypes.create_unicode_buffer(size.value)
        return buf.value if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)) else None
    finally:
        kernel32.CloseHandle(h)
