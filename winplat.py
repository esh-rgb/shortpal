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
user32.IsWindowVisible.argtypes = [wintypes.HWND]
user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.SetForegroundWindow.argtypes = [wintypes.HWND]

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
# Official Zoom Windows meeting shortcuts: Alt + letter, or Ctrl+Shift+Y for reactions.
ZOOM_CHORDS = {
    "zoom_mute": (0x12, 0x41),
    "zoom_video": (0x12, 0x56),
    "zoom_share": (0x12, 0x53),
    "zoom_share_pause": (0x12, 0x54),
    "zoom_chat": (0x12, 0x48),
    "zoom_participants": (0x12, 0x55),
    "zoom_hand": (0x12, 0x59),
    "zoom_view": (0x12, 0x70),  # Alt+F1 speaker view; Gallery is Alt+F2
    "zoom_reactions": (0x11, 0x10, 0x59),
    "zoom_invite": (0x12, 0x49),
    "zoom_camera": (0x12, 0x4E),
    "zoom_fullscreen": (0x12, 0x46),
    "zoom_record": (0x12, 0x52),  # Alt+R start/stop computer recording
}
# Official Keynote / PowerPoint / Zoom slide-control keys: Left / Right arrow.
ZOOM_SLIDE_KEYS = {
    "zoom_slide_next": (0x27,),
    "zoom_slide_prev": (0x25,),
}
# Official Teams Windows meeting shortcuts: Ctrl+Shift + letter.
TEAMS_CHORDS = {
    "teams_mute": (0x11, 0x10, 0x4D),
    "teams_video": (0x11, 0x10, 0x4F),
    "teams_share": (0x11, 0x10, 0x45),
    "teams_hand": (0x11, 0x10, 0x4B),
    "teams_lobby": (0x11, 0x10, 0x59),
}


def _press(keys):
    for k in keys:
        user32.keybd_event(k, 0, 1, 0)
    for k in reversed(keys):
        user32.keybd_event(k, 0, 1 | 2, 0)


def _press_chord(keys):
    for k in keys:
        user32.keybd_event(k, 0, 0, 0)
    for k in reversed(keys):
        user32.keybd_event(k, 0, 2, 0)


def _focus_zoom():
    found = []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def _enum(hwnd, _lp):
        if user32.IsWindowVisible(hwnd):
            n = user32.GetWindowTextLengthW(hwnd)
            if n:
                buf = ctypes.create_unicode_buffer(n + 1)
                user32.GetWindowTextW(hwnd, buf, n + 1)
                title = buf.value.lower()
                if "zoom" in title:
                    found.append(hwnd)
        return True

    user32.EnumWindows(_enum, 0)
    if not found:
        return False
    user32.SetForegroundWindow(found[0])
    return True


def _window_title_contains(needle):
    found = []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def _enum(hwnd, _lp):
        if user32.IsWindowVisible(hwnd):
            n = user32.GetWindowTextLengthW(hwnd)
            if n:
                buf = ctypes.create_unicode_buffer(n + 1)
                user32.GetWindowTextW(hwnd, buf, n + 1)
                if needle in buf.value.lower():
                    found.append(hwnd)
        return True

    user32.EnumWindows(_enum, 0)
    return found[0] if found else None


def _focus_powerpoint():
    hwnd = _window_title_contains("powerpoint")
    if not hwnd:
        return False
    user32.SetForegroundWindow(hwnd)
    return True


def _focus_teams():
    found = []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def _enum(hwnd, _lp):
        if user32.IsWindowVisible(hwnd):
            n = user32.GetWindowTextLengthW(hwnd)
            if n:
                buf = ctypes.create_unicode_buffer(n + 1)
                user32.GetWindowTextW(hwnd, buf, n + 1)
                title = buf.value.lower()
                if "microsoft teams" in title or title.endswith(" | teams") or title == "teams":
                    found.append(hwnd)
        return True

    user32.EnumWindows(_enum, 0)
    if not found:
        return False
    user32.SetForegroundWindow(found[0])
    return True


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
        if value in ZOOM_SLIDE_KEYS:
            if not _window_title_contains("zoom"):
                return False, "Zoom is not running"
            _focus_powerpoint()
            time.sleep(0.15)
            _press(ZOOM_SLIDE_KEYS[value])
        elif value in ZOOM_CHORDS:
            if not _focus_zoom():
                return False, "Zoom is not running"
            time.sleep(0.15)
            _press_chord(ZOOM_CHORDS[value])
        elif value in TEAMS_CHORDS:
            if not _focus_teams():
                return False, "Teams is not running"
            time.sleep(0.15)
            _press_chord(TEAMS_CHORDS[value])
        else:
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
