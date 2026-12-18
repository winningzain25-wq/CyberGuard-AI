
"""Per-user Windows Credential Manager storage for the desktop launcher."""
import ctypes as ct
from ctypes import wintypes as wt
import sys

TARGET = "CyberGuardAI/GeminiAPIKey"
MAX_BYTES = 2560
GENERIC = 1
PERSIST_LOCAL_MACHINE = 2
NOT_FOUND = 1168


class VaultError(RuntimeError):
    pass


class Credential(ct.Structure):
    _fields_ = [
        ("Flags", wt.DWORD), ("Type", wt.DWORD), ("TargetName", wt.LPWSTR),
        ("Comment", wt.LPWSTR), ("LastWritten", wt.FILETIME),
        ("CredentialBlobSize", wt.DWORD), ("CredentialBlob", ct.POINTER(ct.c_ubyte)),
        ("Persist", wt.DWORD), ("AttributeCount", wt.DWORD), ("Attributes", ct.c_void_p),
        ("TargetAlias", wt.LPWSTR), ("UserName", wt.LPWSTR),
    ]


class WindowsVault:
    def __init__(self, target=TARGET):
        self.target = target

    @staticmethod
    def _api():
        if sys.platform != "win32":
            raise VaultError("Windows Credential Manager is unavailable.")
        try:
            api = ct.WinDLL("advapi32", use_last_error=True)
            pointer = ct.POINTER(Credential)
            for name, args, result in (
                ("CredReadW", [wt.LPCWSTR, wt.DWORD, wt.DWORD, ct.POINTER(pointer)], wt.BOOL),
                ("CredWriteW", [pointer, wt.DWORD], wt.BOOL),
                ("CredDeleteW", [wt.LPCWSTR, wt.DWORD, wt.DWORD], wt.BOOL),
                ("CredFree", [ct.c_void_p], None),
            ):
                method = getattr(api, name)
                method.argtypes, method.restype = args, result
            return api
        except (OSError, AttributeError):
            raise VaultError("Windows Credential Manager is unavailable.") from None

    def read(self):
        api = self._api()
        result = ct.POINTER(Credential)()
        if not api.CredReadW(self.target, GENERIC, 0, ct.byref(result)):
            if ct.get_last_error() == NOT_FOUND:
                return None
            raise VaultError("Windows Credential Manager could not read the CyberGuard credential.")
        try:
            item = result.contents
            if item.CredentialBlobSize > MAX_BYTES:
                raise VaultError("The saved CyberGuard credential is unreadable.")
            try:
                return ct.string_at(item.CredentialBlob, item.CredentialBlobSize).decode("utf-8").strip() or None
            except UnicodeError:
                raise VaultError("The saved CyberGuard credential is unreadable.") from None
        finally:
            api.CredFree(result)

    def save(self, key):
        payload = bytearray(key.strip(), "utf-8")
        try:
            if not payload or len(payload) > MAX_BYTES:
                raise VaultError("Enter a nonempty Gemini API key that fits the credential field.")
            api = self._api()
            buffer = (ct.c_ubyte * len(payload)).from_buffer(payload)
            item = Credential(Type=GENERIC, TargetName=self.target, CredentialBlobSize=len(payload),
                              CredentialBlob=buffer, Persist=PERSIST_LOCAL_MACHINE, UserName="CyberGuard AI")
            if not api.CredWriteW(ct.byref(item), 0):
                raise VaultError("Windows Credential Manager could not save the CyberGuard credential.")
        finally:
            payload[:] = bytes(len(payload))

    def forget(self):
        api = self._api()
        if not api.CredDeleteW(self.target, GENERIC, 0) and ct.get_last_error() != NOT_FOUND:
            raise VaultError("Windows Credential Manager could not remove the CyberGuard credential.")
