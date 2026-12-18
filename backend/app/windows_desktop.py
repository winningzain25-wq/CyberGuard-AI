
"""Native password dialog and Windows GUI actions."""
import ctypes as ct
from ctypes import wintypes as wt
import os
from pathlib import Path
import struct
import subprocess
import sys

from . import windows_launch as launch
from .windows_credentials import VaultError, WindowsVault

TITLE = "CyberGuard AI"
EDIT_ID = 101
IDOK, IDCANCEL = 1, 2
WM_INITDIALOG, WM_COMMAND, WM_CLOSE = 0x0110, 0x0111, 0x0010


def message(text, flags=0x10, window=None):
    box = ct.windll.user32.MessageBoxW
    box.argtypes = [wt.HWND, wt.LPCWSTR, wt.LPCWSTR, wt.UINT]
    return box(window, text, TITLE, flags)


def wide(value):
    return (value + "\0").encode("utf-16-le")


def password_dialog(vault):
    # DLGTEMPLATE with a native EDIT control using ES_PASSWORD.
    boxes = [
        (0x50000000, 12, 9, 242, 23, 0xFFFF, 0x82,
         "Save a Gemini API key for this Windows user on this PC. Restart CyberGuard to apply it."),
        (0x508100A0, 12, 34, 238, 14, EDIT_ID, 0x81, ""),
        (0x50010001, 147, 58, 48, 14, IDOK, 0x80, "Save"),
        (0x50010000, 202, 58, 48, 14, IDCANCEL, 0x80, "Cancel"),
    ]
    template = bytearray(struct.pack("<IIHhhhhHH", 0x90C808C0, 0, len(boxes), 0, 0, 262, 82, 0, 0))
    template.extend(wide("Configure Gemini"))
    template.extend(struct.pack("<H", 9) + wide("Segoe UI"))
    for style, x, y, width, height, identifier, klass, label in boxes:
        template.extend(bytes(-len(template) % 4))
        template.extend(struct.pack("<IIhhhhHHH", style, 0, x, y, width, height, identifier, 0xFFFF, klass))
        template.extend(wide(label) + b"\0\0")

    user = ct.windll.user32
    get_item = user.GetDlgItem
    get_item.argtypes = [wt.HWND, ct.c_int]
    get_item.restype = wt.HWND
    user.EndDialog.argtypes = [wt.HWND, ct.c_ssize_t]
    user.SendMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
    user.SendMessageW.restype = ct.c_ssize_t
    user.GetDlgItemTextW.argtypes = [wt.HWND, ct.c_int, wt.LPWSTR, ct.c_int]
    callback_type = ct.WINFUNCTYPE(ct.c_ssize_t, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)

    @callback_type
    def handle(window, event, wparam, _):
        if event == WM_INITDIALOG:
            user.SendMessageW(get_item(window, EDIT_ID), 0x00C5, 512, 0)  # EM_SETLIMITTEXT
            return 1
        if event == WM_CLOSE or (event == WM_COMMAND and wparam & 0xFFFF == IDCANCEL):
            user.EndDialog(window, IDCANCEL)
            return 1
        if event == WM_COMMAND and wparam & 0xFFFF == IDOK:
            value = ct.create_unicode_buffer(513)
            try:
                if not user.GetDlgItemTextW(window, EDIT_ID, value, len(value)) or not value.value.strip():
                    message("Enter a Gemini API key, or choose Cancel.", window=window)
                    return 1
                vault.save(value.value)
            except VaultError as error:
                message(str(error), window=window)
                return 1
            finally:
                ct.memset(value, 0, ct.sizeof(value))
            user.EndDialog(window, IDOK)
            return 1
        return 0

    dialog = user.DialogBoxIndirectParamW
    dialog.argtypes = [wt.HINSTANCE, ct.c_void_p, wt.HWND, callback_type, wt.LPARAM]
    dialog.restype = ct.c_ssize_t
    buffer = ct.create_string_buffer(bytes(template))
    if dialog(None, buffer, None, handle, 0) == -1:
        raise launch.LaunchError("Windows could not open the Gemini password dialog.")


def repair():
    launch.prerequisites()
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = launch.ROOT / "windows" / "Install-CyberGuardShortcut.ps1"
    result = subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                             "-File", str(script)],
                            cwd=launch.ROOT, creationflags=subprocess.CREATE_NO_WINDOW,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            timeout=30)
    if result.returncode:
        raise launch.LaunchError("The shortcut could not be installed. Check Desktop access and any existing CyberGuard AI shortcut.")


def main(args):
    action = args[0] if args else "open"
    try:
        if len(args) > 2:
            raise launch.LaunchError("The CyberGuard shortcut has invalid arguments. Run Repair CyberGuard.")
        port = int(args[1]) if len(args) == 2 else launch.DEFAULT_PORT
        if not 1 <= port <= 65535:
            raise launch.LaunchError("The CyberGuard shortcut port is invalid. Run Repair CyberGuard.")
        if action == "open":
            launch.open_dashboard(port)
        elif action == "serve":
            # Pythonw may have no streams, and server output must never reach a console.
            if sys.stderr is None:
                sys.stderr = open(os.devnull, "w", encoding="utf-8")
            launch.run_server(port, desktop=True)
        elif action == "stop":
            launch.stop_server(port)
        elif action == "configure":
            password_dialog(WindowsVault())
        elif action == "repair":
            repair()
        else:
            raise launch.LaunchError("The CyberGuard shortcut is invalid. Run Repair CyberGuard.")
        return 0
    except Exception as error:
        reason = str(error) if isinstance(error, launch.LaunchError) else "CyberGuard could not complete this action."
        try:
            launch.note(reason)
            location = str(launch.log_path())
        except OSError:
            location = r"%LOCALAPPDATA%\CyberGuardAI (launcher log unavailable)"
        if action != "serve":
            message(f"{reason}\n\nLauncher log: {location}")
        return 1
