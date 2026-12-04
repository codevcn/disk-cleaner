"""
Windows DPAPI protection and restrictive ACL management for plan signing secrets.
Defense-in-depth: protects secrets at rest under the current Windows user context.
Not a privilege boundary against code running in the same user session.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import hmac
import os
import secrets
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

MIN_SECRET_BYTES = 32
CRYPTPROTECT_UI_FORBIDDEN = 0x1
_LOCK_TIMEOUT_SEC = 5.0


class SecretStorageError(RuntimeError):
    """Raised when plan signing secret storage is corrupt, inaccessible, or invalid (fail-closed)."""


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wt.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


class _EXPLICIT_ACCESS_W(ctypes.Structure):
    _fields_ = [
        ("grfAccessPermissions", wt.DWORD),
        ("grfAccessMode", wt.DWORD),
        ("grfInheritance", wt.DWORD),
        ("Trustee", ctypes.c_void_p * 4),  # sizeof(TRUSTEE_W) on x64 is 32 bytes; handled via helper
    ]


def _get_crypt32():
    if sys.platform != "win32" or not hasattr(ctypes, "windll"):
        raise SecretStorageError("DPAPI requires Windows platform.")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    crypt32.CryptProtectData.restype = wt.BOOL
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wt.LPCWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wt.BOOL
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(wt.LPWSTR),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    kernel32.LocalFree.restype = wt.HLOCAL
    kernel32.LocalFree.argtypes = [wt.HLOCAL]
    return crypt32, kernel32


def dpapi_protect(raw_secret: bytes, description: str = "disk_investigator_hmac") -> bytes:
    """Encrypts bytes using Windows DPAPI bound to the current Windows user."""
    if not raw_secret:
        raise SecretStorageError("Cannot protect an empty secret.")
    crypt32, kernel32 = _get_crypt32()
    buf = (ctypes.c_ubyte * len(raw_secret))(*raw_secret)
    in_blob = _DATA_BLOB(len(raw_secret), buf)
    out_blob = _DATA_BLOB()
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        description,
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise SecretStorageError(f"CryptProtectData failed with Win32 error {err}.")
    try:
        return bytes(ctypes.string_at(out_blob.pbData, out_blob.cbData))
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(protected_blob: bytes) -> bytes:
    """Decrypts a Windows DPAPI blob protected under the current Windows user."""
    if not protected_blob:
        raise SecretStorageError("DPAPI secret blob is empty.")
    crypt32, kernel32 = _get_crypt32()
    buf = (ctypes.c_ubyte * len(protected_blob))(*protected_blob)
    in_blob = _DATA_BLOB(len(protected_blob), buf)
    out_blob = _DATA_BLOB()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise SecretStorageError(f"CryptUnprotectData failed (corrupt or wrong user context, Win32 error {err}).")
    try:
        return bytes(ctypes.string_at(out_blob.pbData, out_blob.cbData))
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def apply_restrictive_user_acl(path: Path) -> None:
    """
    Restricts NTFS DACL on `path` to only the current Windows user SID (inherited ACLs disabled).
    Uses pure Win32 advapi32 APIs (zero shell invocation). Best-effort raises SecretStorageError only
    if Win32 security calls report explicit fatal error on Windows.
    """
    if sys.platform != "win32" or not hasattr(ctypes, "windll"):
        os.chmod(path, 0o600)
        return

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    PROCESS_QUERY_INFORMATION = 0x0400
    TOKEN_QUERY = 0x0008
    TokenUser = 1
    DACL_SECURITY_INFORMATION = 0x00000004
    PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
    SE_FILE_OBJECT = 1
    GRANT_ACCESS = 1
    NO_INHERITANCE = 0x0
    FILE_ALL_ACCESS = 0x001F01FF
    TRUSTEE_IS_SID = 0
    TRUSTEE_IS_USER = 1

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wt.DWORD)]

    class TOKEN_USER(ctypes.Structure):
        _fields_ = [("User", SID_AND_ATTRIBUTES)]

    class TRUSTEE_W(ctypes.Structure):
        _fields_ = [
            ("pMultipleTrustee", ctypes.c_void_p),
            ("MultipleTrusteeOperation", ctypes.c_int),
            ("TrusteeForm", ctypes.c_int),
            ("TrusteeType", ctypes.c_int),
            ("ptstrName", ctypes.c_void_p),
        ]

    class EXPLICIT_ACCESS_W(ctypes.Structure):
        _fields_ = [
            ("grfAccessPermissions", wt.DWORD),
            ("grfAccessMode", ctypes.c_int),
            ("grfInheritance", wt.DWORD),
            ("Trustee", TRUSTEE_W),
        ]

    advapi32.OpenProcessToken.restype = wt.BOOL
    advapi32.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
    advapi32.GetTokenInformation.restype = wt.BOOL
    advapi32.GetTokenInformation.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]
    advapi32.SetEntriesInAclW.restype = wt.DWORD
    advapi32.SetEntriesInAclW.argtypes = [wt.ULONG, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.SetNamedSecurityInfoW.restype = wt.DWORD
    advapi32.SetNamedSecurityInfoW.argtypes = [wt.LPWSTR, ctypes.c_int, wt.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    kernel32.GetCurrentProcess.restype = wt.HANDLE
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.CloseHandle.restype = wt.BOOL
    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    kernel32.LocalFree.restype = wt.HLOCAL
    kernel32.LocalFree.argtypes = [wt.HLOCAL]

    h_token = wt.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(h_token)):
        raise SecretStorageError(f"OpenProcessToken failed: Win32 error {ctypes.get_last_error()}")

    try:
        needed = wt.DWORD(0)
        advapi32.GetTokenInformation(h_token, TokenUser, None, 0, ctypes.byref(needed))
        buf = (ctypes.c_ubyte * needed.value)()
        if not advapi32.GetTokenInformation(h_token, TokenUser, buf, needed.value, ctypes.byref(needed)):
            raise SecretStorageError(f"GetTokenInformation failed: Win32 error {ctypes.get_last_error()}")

        tu = ctypes.cast(buf, ctypes.POINTER(TOKEN_USER)).contents
        user_sid = tu.User.Sid

        ea = EXPLICIT_ACCESS_W()
        ea.grfAccessPermissions = FILE_ALL_ACCESS
        ea.grfAccessMode = GRANT_ACCESS
        ea.grfInheritance = NO_INHERITANCE
        ea.Trustee.pMultipleTrustee = None
        ea.Trustee.MultipleTrusteeOperation = 0
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID
        ea.Trustee.TrusteeType = TRUSTEE_IS_USER
        ea.Trustee.ptstrName = user_sid

        p_new_dacl = ctypes.c_void_p()
        advapi32.SetEntriesInAclW.restype = wt.DWORD
        res = advapi32.SetEntriesInAclW(1, ctypes.byref(ea), None, ctypes.byref(p_new_dacl))
        if res != 0:
            raise SecretStorageError(f"SetEntriesInAclW failed with Win32 error {res}")
        try:
            advapi32.SetNamedSecurityInfoW.restype = wt.DWORD
            res2 = advapi32.SetNamedSecurityInfoW(
                str(path),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                p_new_dacl,
                None,
            )
            if res2 != 0:
                raise SecretStorageError(f"SetNamedSecurityInfoW failed with Win32 error {res2}")
        finally:
            if p_new_dacl.value:
                kernel32.LocalFree(p_new_dacl)
    finally:
        kernel32.CloseHandle(h_token)


@contextmanager
def _secret_init_lock(base_dir: Path) -> Iterator[None]:
    """Coordinates concurrent secret initialization safely without silent races."""
    base_dir.mkdir(parents=True, exist_ok=True)
    lock_path = base_dir / ".plan_secret.lock"
    deadline = time.monotonic() + _LOCK_TIMEOUT_SEC
    fd = None
    while True:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, str(os.getpid()).encode("ascii"))
            break
        except FileExistsError:
            if time.monotonic() >= deadline:
                raise SecretStorageError(
                    f"Timed out waiting for secret initialization lock '{lock_path}'."
                )
            time.sleep(0.05)
    try:
        yield
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            lock_path.unlink(missing_ok=True)
        except OSError:
            pass


def _get_current_user_sid_bytes() -> bytes:
    """Queries the current Windows process user SID bytes via OpenProcessToken/GetTokenInformation."""
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    PROCESS_QUERY_INFORMATION = 0x0400
    TOKEN_QUERY = 0x0008
    TokenUser = 1

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wt.DWORD)]

    class TOKEN_USER(ctypes.Structure):
        _fields_ = [("User", SID_AND_ATTRIBUTES)]

    advapi32.OpenProcessToken.restype = wt.BOOL
    advapi32.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
    advapi32.GetTokenInformation.restype = wt.BOOL
    advapi32.GetTokenInformation.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]
    advapi32.GetLengthSid.restype = wt.DWORD
    advapi32.GetLengthSid.argtypes = [ctypes.c_void_p]
    advapi32.IsValidSid.restype = wt.BOOL
    advapi32.IsValidSid.argtypes = [ctypes.c_void_p]
    kernel32.GetCurrentProcess.restype = wt.HANDLE
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.CloseHandle.restype = wt.BOOL
    kernel32.CloseHandle.argtypes = [wt.HANDLE]

    h_token = wt.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(h_token)):
        raise SecretStorageError(f"OpenProcessToken failed: Win32 error {ctypes.get_last_error()}")
    try:
        needed = wt.DWORD(0)
        advapi32.GetTokenInformation(h_token, TokenUser, None, 0, ctypes.byref(needed))
        buf = (ctypes.c_ubyte * needed.value)()
        if not advapi32.GetTokenInformation(h_token, TokenUser, buf, needed.value, ctypes.byref(needed)):
            raise SecretStorageError(f"GetTokenInformation failed: Win32 error {ctypes.get_last_error()}")
        tu = ctypes.cast(buf, ctypes.POINTER(TOKEN_USER)).contents
        sid_ptr = tu.User.Sid
        if not sid_ptr or not advapi32.IsValidSid(sid_ptr):
            raise SecretStorageError("Current process user SID is invalid.")
        sid_len = int(advapi32.GetLengthSid(sid_ptr))
        return ctypes.string_at(sid_ptr, sid_len)
    finally:
        kernel32.CloseHandle(h_token)


def _verify_restrictive_user_acl(path: Path) -> None:
    """Verifies that `path` has a protected DACL containing only a single non-inherited ACE for the current user SID."""
    if sys.platform != "win32" or not hasattr(ctypes, "windll"):
        mode = path.stat().st_mode & 0o777
        if mode != 0o600:
            raise SecretStorageError(f"POSIX mode on '{path}' is {oct(mode)}, expected 0o600.")
        return

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    SE_FILE_OBJECT = 1
    DACL_SECURITY_INFORMATION = 0x00000004
    SE_DACL_PROTECTED = 0x1000
    AclSizeInformation = 2
    ACCESS_ALLOWED_ACE_TYPE = 0
    INHERITED_ACE = 0x10
    FILE_ALL_ACCESS = 0x001F01FF

    class ACL_SIZE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("AceCount", wt.DWORD),
            ("AclBytesInUse", wt.DWORD),
            ("AclBytesFree", wt.DWORD),
        ]

    class ACE_HEADER(ctypes.Structure):
        _fields_ = [
            ("AceType", ctypes.c_ubyte),
            ("AceFlags", ctypes.c_ubyte),
            ("AceSize", wt.WORD),
        ]

    class ACCESS_ALLOWED_ACE(ctypes.Structure):
        _fields_ = [
            ("Header", ACE_HEADER),
            ("Mask", wt.DWORD),
            ("SidStart", wt.DWORD),
        ]

    advapi32.GetNamedSecurityInfoW.restype = wt.DWORD
    advapi32.GetNamedSecurityInfoW.argtypes = [
        wt.LPCWSTR, ctypes.c_int, wt.DWORD,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetSecurityDescriptorControl.restype = wt.BOOL
    advapi32.GetSecurityDescriptorControl.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.WORD), ctypes.POINTER(wt.DWORD)]
    advapi32.GetAclInformation.restype = wt.BOOL
    advapi32.GetAclInformation.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.c_int]
    advapi32.GetAce.restype = wt.BOOL
    advapi32.GetAce.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.EqualSid.restype = wt.BOOL
    advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel32.LocalFree.restype = wt.HLOCAL
    kernel32.LocalFree.argtypes = [wt.HLOCAL]

    p_dacl = ctypes.c_void_p()
    p_sd = ctypes.c_void_p()
    res = int(advapi32.GetNamedSecurityInfoW(
        str(path), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        None, None, ctypes.byref(p_dacl), None, ctypes.byref(p_sd),
    ))
    if res != 0 or not p_sd.value:
        raise SecretStorageError(f"GetNamedSecurityInfoW failed on '{path}' with Win32 error {res}.")
    try:
        ctrl = wt.WORD(0)
        rev = wt.DWORD(0)
        if not advapi32.GetSecurityDescriptorControl(p_sd, ctypes.byref(ctrl), ctypes.byref(rev)):
            raise SecretStorageError(f"GetSecurityDescriptorControl failed on '{path}': Win32 error {ctypes.get_last_error()}")
        if not (int(ctrl.value) & SE_DACL_PROTECTED):
            raise SecretStorageError(f"Secret file '{path}' DACL is not protected against inheritance.")
        if not p_dacl.value:
            raise SecretStorageError(f"Secret file '{path}' has a NULL DACL (grants universal access).")
        size_info = ACL_SIZE_INFORMATION()
        if not advapi32.GetAclInformation(p_dacl, ctypes.byref(size_info), ctypes.sizeof(size_info), AclSizeInformation):
            raise SecretStorageError(f"GetAclInformation failed on '{path}': Win32 error {ctypes.get_last_error()}")
        if int(size_info.AceCount) != 1:
            raise SecretStorageError(f"Secret file '{path}' expected exactly 1 owner ACE, found {size_info.AceCount}.")
        p_ace = ctypes.c_void_p()
        if not advapi32.GetAce(p_dacl, 0, ctypes.byref(p_ace)) or not p_ace.value:
            raise SecretStorageError(f"GetAce failed on '{path}': Win32 error {ctypes.get_last_error()}")
        ace = ctypes.cast(p_ace, ctypes.POINTER(ACCESS_ALLOWED_ACE)).contents
        if ace.Header.AceType != ACCESS_ALLOWED_ACE_TYPE or (ace.Header.AceFlags & INHERITED_ACE):
            raise SecretStorageError(f"Secret file '{path}' ACE is not a direct ACCESS_ALLOWED ACE.")
        if (int(ace.Mask) & FILE_ALL_ACCESS) != FILE_ALL_ACCESS:
            raise SecretStorageError(f"Secret file '{path}' owner ACE lacks expected access mask ({hex(ace.Mask)}).")
        ace_sid_addr = p_ace.value + ACCESS_ALLOWED_ACE.SidStart.offset
        user_sid_bytes = _get_current_user_sid_bytes()
        user_sid_buf = (ctypes.c_ubyte * len(user_sid_bytes)).from_buffer_copy(user_sid_bytes)
        if not advapi32.EqualSid(ctypes.c_void_p(ace_sid_addr), ctypes.cast(user_sid_buf, ctypes.c_void_p)):
            raise SecretStorageError(f"Secret file '{path}' ACE SID does not match current user SID.")
    finally:
        kernel32.LocalFree(p_sd)


def _write_protected_secret_atomic(secret_path: Path, raw_secret: bytes) -> None:
    protected = dpapi_protect(raw_secret)
    fd, tmp_name = tempfile.mkstemp(prefix=".plan_secret_", suffix=".tmp", dir=str(secret_path.parent))
    tmp_path = Path(tmp_name)
    try:
        # Close empty descriptor and enforce restrictive owner-only DACL BEFORE writing protected bytes
        os.close(fd)
        apply_restrictive_user_acl(tmp_path)
        _verify_restrictive_user_acl(tmp_path)

        wflags = os.O_WRONLY | getattr(os, "O_BINARY", 0)
        wfd = os.open(str(tmp_path), wflags)
        with os.fdopen(wfd, "wb") as f:
            f.write(protected)
            f.flush()
            os.fsync(f.fileno())
        apply_restrictive_user_acl(tmp_path)
        _verify_restrictive_user_acl(tmp_path)
        os.replace(str(tmp_path), str(secret_path))
        apply_restrictive_user_acl(secret_path)
        _verify_restrictive_user_acl(secret_path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def load_or_create_dpapi_secret(cache_dir: Path, filename: str = ".plan_secret.dpapi") -> bytes:
    """
    Loads existing DPAPI-protected HMAC secret or atomically creates a new 32-byte key.
    Fail-closed contract:
    - Does NOT consult environment variables.
    - Restrictive owner-only DACL applied before writing secret bytes and verified after atomic placement.
    - If DPAPI file exists but cannot be decrypted or is invalid -> raises SecretStorageError.
    - Handles both-files-exist state (interrupted migration or mismatch) fail-closed while preserving recovery.
    - Legacy migration verifies written DPAPI secret and fails closed if plaintext legacy file cannot be removed.
    """
    dpapi_path = cache_dir / filename
    legacy_path = cache_dir / ".plan_secret.key"

    with _secret_init_lock(cache_dir):
        if dpapi_path.exists():
            try:
                blob = dpapi_path.read_bytes()
            except OSError as exc:
                raise SecretStorageError(f"Unable to read DPAPI secret file '{dpapi_path}': {exc}") from exc
            raw = dpapi_unprotect(blob)
            if len(raw) < MIN_SECRET_BYTES:
                raise SecretStorageError(
                    f"Stored DPAPI secret '{dpapi_path}' is shorter than minimum {MIN_SECRET_BYTES} bytes."
                )
            _verify_restrictive_user_acl(dpapi_path)
            if legacy_path.exists():
                try:
                    legacy_raw = legacy_path.read_bytes().strip()
                except OSError as exc:
                    raise SecretStorageError(
                        f"Both DPAPI secret and unreadable legacy plaintext key exist in '{cache_dir}': {exc}"
                    ) from exc
                if not hmac.compare_digest(raw, legacy_raw):
                    raise SecretStorageError(
                        f"Conflicting DPAPI secret '{dpapi_path}' and legacy plaintext key '{legacy_path}' exist; "
                        f"refusing ambiguous key state."
                    )
                try:
                    legacy_path.unlink()
                except OSError as exc:
                    raise SecretStorageError(
                        f"Interrupted legacy migration detected for '{legacy_path}', and plaintext removal failed: {exc}"
                    ) from exc
            return raw

        if legacy_path.exists():
            try:
                legacy_raw = legacy_path.read_bytes().strip()
            except OSError as exc:
                raise SecretStorageError(
                    f"Legacy secret file '{legacy_path}' cannot be read during DPAPI migration: {exc}"
                ) from exc
            if len(legacy_raw) < MIN_SECRET_BYTES:
                raise SecretStorageError(
                    f"Legacy secret file '{legacy_path}' is corrupt or shorter than {MIN_SECRET_BYTES} bytes. Refusing silent key regeneration."
                )
            _write_protected_secret_atomic(dpapi_path, legacy_raw)
            try:
                verified = dpapi_unprotect(dpapi_path.read_bytes())
            except Exception as exc:
                raise SecretStorageError(
                    f"Written DPAPI secret verification failed during migration from '{legacy_path}': {exc}"
                ) from exc
            if not hmac.compare_digest(verified, legacy_raw):
                raise SecretStorageError("DPAPI migration round-trip verification mismatch.")
            try:
                legacy_path.unlink()
            except OSError as exc:
                raise SecretStorageError(
                    f"Migrated secret to '{dpapi_path}' cleanly, but failed to delete plaintext legacy key '{legacy_path}': {exc}"
                ) from exc
            return legacy_raw

        new_secret = secrets.token_bytes(MIN_SECRET_BYTES)
        _write_protected_secret_atomic(dpapi_path, new_secret)
        return new_secret
