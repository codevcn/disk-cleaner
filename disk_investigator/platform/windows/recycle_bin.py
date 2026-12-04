"""
Windows COM IFileOperation + IFileOperationProgressSink Recycle Bin safety backend
and read-only BitBucket eligibility/eviction checker.

CRITICAL SAFETY RULES:
- Uses pure ctypes COM (no external dependencies, explicit vtable bindings).
- NEVER uses FOF_NOCONFIRMATION or FOF_NOERRORUI.
- NEVER falls back to os.remove / shutil.rmtree or permanent delete.
- Enforces TSF_DELETE_RECYCLE_IF_POSSIBLE (0x0080) inside PreDeleteItem.
- Requires verified PostDeleteItem recycle destination evidence before returning SUCCESS.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import sys
import threading
import uuid
import winreg
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Protocol, Tuple

from ...models import ActionResult, ExecutionStatus
from ...path_policy import canonicalize_path
from .file_identity import (
    FileIdentitySnapshot,
    TreeFingerprint,
    check_ancestor_reparse_chain,
    compute_directory_fingerprint,
    query_file_identity,
)
from .filesystem import get_volume_info_for_path, validate_ntfs_destructive_target

S_OK = 0
S_FALSE = 1
E_ABORT = ctypes.c_int32(0x80004004).value
E_FAIL = ctypes.c_int32(0x80004005).value
E_NOINTERFACE = ctypes.c_int32(0x80004002).value
E_POINTER = ctypes.c_int32(0x80004003).value
RPC_E_CHANGED_MODE = ctypes.c_int32(0x80010106).value

COINIT_APARTMENTTHREADED = 0x2
COINIT_DISABLE_OLE1DDE = 0x4
CLSCTX_ALL = 0x17

FOF_SILENT = 0x0004
FOF_ALLOWUNDO = 0x0040
FOF_WANTNUKEWARNING = 0x4000
FOFX_RECYCLEONDELETE = 0x00080000
FOFX_ADDUNDORECORD = 0x20000000

# Forbidden flags preserved documented explicitly for audit assertions:
FORBIDDEN_FLAGS = {
    "FOF_NOCONFIRMATION": 0x0010,
    "FOF_NOERRORUI": 0x0400,
    "FOFX_NOSKIPJUNCTIONS": 0x00010000,
}

SAFE_RECYCLE_OPERATION_FLAGS = (
    FOFX_RECYCLEONDELETE
    | FOFX_ADDUNDORECORD
    | FOF_ALLOWUNDO
    | FOF_WANTNUKEWARNING
    | FOF_SILENT
)

SIGDN_FILESYSPATH = 0x80058000
TSF_DELETE_RECYCLE_IF_POSSIBLE = 0x0080


def normalize_hresult(value: int) -> int:
    """Normalizes a raw Win32 HRESULT into signed 32-bit integer space."""
    return ctypes.c_int32(value).value


def succeeded(value: int) -> bool:
    """True when signed 32-bit HRESULT is >= 0 (Win32 SUCCEEDED macro)."""
    return normalize_hresult(value) >= 0


def failed(value: int) -> bool:
    """True when signed 32-bit HRESULT is < 0 (Win32 FAILED macro)."""
    return normalize_hresult(value) < 0


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wt.DWORD),
        ("Data2", wt.WORD),
        ("Data3", wt.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_str(cls, s: str) -> "_GUID":
        u = uuid.UUID(s)
        g = cls()
        ctypes.memmove(ctypes.byref(g), u.bytes_le, 16)
        return g

    def to_str(self) -> str:
        return str(uuid.UUID(bytes_le=ctypes.string_at(ctypes.byref(self), 16)))


class _SHQUERYRBINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.DWORD),
        ("i64Size", ctypes.c_int64),
        ("i64NumItems", ctypes.c_int64),
    ]


@dataclass(frozen=True)
class RecycleBinEligibilityReport:
    eligible: bool
    reason_code: str
    message: str
    mount_point: Optional[str] = None
    volume_guid: Optional[str] = None
    filesystem: Optional[str] = None
    nuke_on_delete: Optional[int] = None
    no_recycle_files_policy: Optional[int] = None
    max_capacity_bytes: Optional[int] = None
    current_occupancy_bytes: Optional[int] = None
    current_num_items: Optional[int] = None
    target_bytes: int = 0
    batch_pending_bytes: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "eligible": self.eligible,
            "reason_code": self.reason_code,
            "message": self.message,
            "mount_point": self.mount_point,
            "volume_guid": self.volume_guid,
            "filesystem": self.filesystem,
            "nuke_on_delete": self.nuke_on_delete,
            "no_recycle_files_policy": self.no_recycle_files_policy,
            "max_capacity_bytes": self.max_capacity_bytes,
            "current_occupancy_bytes": self.current_occupancy_bytes,
            "current_num_items": self.current_num_items,
            "target_bytes": self.target_bytes,
            "batch_pending_bytes": self.batch_pending_bytes,
        }


def _default_bitbucket_policy_reader(volume_guid: Optional[str]) -> Dict[str, Any]:
    """Read-only inspection of Explorer NoRecycleFiles and per-volume BitBucket keys."""
    out: Dict[str, Any] = {
        "no_recycle_files": 0,
        "nuke_on_delete": None,
        "max_capacity_mb": None,
        "registry_error": None,
    }
    if sys.platform != "win32":
        out["registry_error"] = "non_windows"
        return out

    for root_hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        try:
            with winreg.OpenKey(
                root_hive, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
            ) as k:
                val, _ = winreg.QueryValueEx(k, "NoRecycleFiles")
                if int(val) == 1:
                    out["no_recycle_files"] = 1
        except OSError:
            pass

    if not volume_guid:
        out["registry_error"] = "missing_volume_guid"
        return out

    key_path = rf"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{volume_guid}"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as sk:
            try:
                out["nuke_on_delete"] = int(winreg.QueryValueEx(sk, "NukeOnDelete")[0])
            except OSError:
                out["nuke_on_delete"] = None
            try:
                out["max_capacity_mb"] = int(winreg.QueryValueEx(sk, "MaxCapacity")[0])
            except OSError:
                out["max_capacity_mb"] = None
    except OSError as exc:
        out["registry_error"] = str(exc)

    return out


def _default_recycle_bin_occupancy_reader(mount_point: str) -> Tuple[int, int, int]:
    """Queries live Recycle Bin size and item count via SHQueryRecycleBinW."""
    if sys.platform != "win32" or not hasattr(ctypes, "windll"):
        return -1, 0, 0
    shell32 = ctypes.WinDLL("shell32")
    shell32.SHQueryRecycleBinW.restype = ctypes.c_int32
    shell32.SHQueryRecycleBinW.argtypes = [wt.LPCWSTR, ctypes.POINTER(_SHQUERYRBINFO)]
    info = _SHQUERYRBINFO()
    info.cbSize = ctypes.sizeof(_SHQUERYRBINFO)
    hr = int(shell32.SHQueryRecycleBinW(mount_point, ctypes.byref(info)))
    return hr, int(info.i64Size), int(info.i64NumItems)


def check_recycle_bin_eligibility(
    path: str,
    target_bytes: int,
    batch_pending_bytes: int = 0,
    volume_info_provider: Optional[Callable[[str], Dict[str, Any]]] = None,
    bitbucket_reader: Optional[Callable[[Optional[str]], Dict[str, Any]]] = None,
    occupancy_reader: Optional[Callable[[str], Tuple[int, int, int]]] = None,
) -> RecycleBinEligibilityReport:
    """
    Fail-closed Recycle Bin eligibility and eviction-risk pre-check.
    Registry & SHQueryRecycleBinW are treated as non-atomic advisory safeguards in
    addition to IFileOperation + IFileOperationProgressSink post-delete verification.
    """
    canon = canonicalize_path(path)
    if volume_info_provider is None:
        fs_err = validate_ntfs_destructive_target(canon)
        if fs_err:
            return RecycleBinEligibilityReport(
                eligible=False,
                reason_code="UNSUPPORTED_VOLUME_OR_PATH",
                message=fs_err,
                target_bytes=target_bytes,
                batch_pending_bytes=batch_pending_bytes,
            )
        vol = get_volume_info_for_path(canon)
    else:
        vol = volume_info_provider(canon)
        if not vol.get("is_fixed") or (vol.get("filesystem") or "").upper() != "NTFS":
            return RecycleBinEligibilityReport(
                eligible=False,
                reason_code="UNSUPPORTED_VOLUME_OR_PATH",
                message=(
                    f"SECURITY REFUSAL: Volume '{vol.get('mount_point')}' is not a local fixed NTFS volume "
                    f"(is_fixed={vol.get('is_fixed')}, fs={vol.get('filesystem')})."
                ),
                mount_point=vol.get("mount_point"),
                volume_guid=vol.get("volume_guid"),
                filesystem=vol.get("filesystem"),
                target_bytes=target_bytes,
                batch_pending_bytes=batch_pending_bytes,
            )

    mount_point = vol.get("mount_point") or ""
    volume_guid = vol.get("volume_guid")
    bb_fn = bitbucket_reader or _default_bitbucket_policy_reader
    occ_fn = occupancy_reader or _default_recycle_bin_occupancy_reader

    policy = bb_fn(volume_guid)
    no_recycle_files = policy.get("no_recycle_files")
    nuke_on_delete = policy.get("nuke_on_delete")
    max_capacity_mb = policy.get("max_capacity_mb")

    if no_recycle_files == 1:
        return RecycleBinEligibilityReport(
            eligible=False,
            reason_code="RECYCLE_BIN_POLICY_DISABLED",
            message="SECURITY REFUSAL: Windows policy 'NoRecycleFiles' disables Recycle Bin.",
            mount_point=mount_point,
            volume_guid=volume_guid,
            filesystem=vol.get("filesystem"),
            no_recycle_files_policy=no_recycle_files,
            nuke_on_delete=nuke_on_delete,
            target_bytes=target_bytes,
            batch_pending_bytes=batch_pending_bytes,
        )

    if nuke_on_delete is None:
        return RecycleBinEligibilityReport(
            eligible=False,
            reason_code="RECYCLE_BIN_CONFIG_UNVERIFIED",
            message=(
                f"VERIFY_FAILED: Unable to confirm BitBucket configuration for volume '{volume_guid}'. "
                f"Refusing to avoid silent permanent deletion ({policy.get('registry_error')})."
            ),
            mount_point=mount_point,
            volume_guid=volume_guid,
            filesystem=vol.get("filesystem"),
            no_recycle_files_policy=no_recycle_files,
            nuke_on_delete=nuke_on_delete,
            target_bytes=target_bytes,
            batch_pending_bytes=batch_pending_bytes,
        )

    if int(nuke_on_delete) != 0:
        return RecycleBinEligibilityReport(
            eligible=False,
            reason_code="RECYCLE_BIN_DISABLED",
            message=(
                f"SECURITY REFUSAL: Per-volume Recycle Bin is disabled (NukeOnDelete={nuke_on_delete}) "
                f"on '{mount_point}'. Refusing deletion to prevent silent permanent loss."
            ),
            mount_point=mount_point,
            volume_guid=volume_guid,
            filesystem=vol.get("filesystem"),
            no_recycle_files_policy=no_recycle_files,
            nuke_on_delete=int(nuke_on_delete),
            target_bytes=target_bytes,
            batch_pending_bytes=batch_pending_bytes,
        )

    if max_capacity_mb is None or int(max_capacity_mb) <= 0:
        return RecycleBinEligibilityReport(
            eligible=False,
            reason_code="RECYCLE_BIN_CAPACITY_INVALID",
            message=(
                f"SECURITY REFUSAL: Recycle Bin MaxCapacity is invalid or zero ({max_capacity_mb} MB) on '{mount_point}'."
            ),
            mount_point=mount_point,
            volume_guid=volume_guid,
            filesystem=vol.get("filesystem"),
            no_recycle_files_policy=no_recycle_files,
            nuke_on_delete=int(nuke_on_delete),
            max_capacity_bytes=0,
            target_bytes=target_bytes,
            batch_pending_bytes=batch_pending_bytes,
        )

    max_cap_bytes = int(max_capacity_mb) * 1024 * 1024
    hr_occ, occ_bytes, occ_items = occ_fn(mount_point)
    if failed(hr_occ):
        return RecycleBinEligibilityReport(
            eligible=False,
            reason_code="RECYCLE_BIN_OCCUPANCY_UNVERIFIED",
            message=(
                f"VERIFY_FAILED: SHQueryRecycleBinW failed on '{mount_point}' (HRESULT {hr_occ}). "
                f"Refusing execution without Recycle Bin quota check."
            ),
            mount_point=mount_point,
            volume_guid=volume_guid,
            filesystem=vol.get("filesystem"),
            no_recycle_files_policy=no_recycle_files,
            nuke_on_delete=int(nuke_on_delete),
            max_capacity_bytes=max_cap_bytes,
            target_bytes=target_bytes,
            batch_pending_bytes=batch_pending_bytes,
        )

    combined_demand = int(target_bytes) + int(batch_pending_bytes)
    if combined_demand > max_cap_bytes:
        return RecycleBinEligibilityReport(
            eligible=False,
            reason_code="RECYCLE_BIN_QUOTA_EXCEEDED",
            message=(
                f"SECURITY REFUSAL: Cleanup demand ({combined_demand} bytes) exceeds volume Recycle Bin "
                f"MaxCapacity ({max_cap_bytes} bytes) on '{mount_point}'."
            ),
            mount_point=mount_point,
            volume_guid=volume_guid,
            filesystem=vol.get("filesystem"),
            no_recycle_files_policy=no_recycle_files,
            nuke_on_delete=int(nuke_on_delete),
            max_capacity_bytes=max_cap_bytes,
            current_occupancy_bytes=occ_bytes,
            current_num_items=occ_items,
            target_bytes=target_bytes,
            batch_pending_bytes=batch_pending_bytes,
        )

    if (occ_bytes + combined_demand) > max_cap_bytes:
        return RecycleBinEligibilityReport(
            eligible=False,
            reason_code="RECYCLE_BIN_EVICTION_RISK",
            message=(
                f"SECURITY REFUSAL: Existing Recycle Bin occupancy ({occ_bytes} bytes) + cleanup demand "
                f"({combined_demand} bytes) exceeds volume MaxCapacity ({max_cap_bytes} bytes) on '{mount_point}'. "
                f"Refusing to avoid evicting existing user items or permanent deletion."
            ),
            mount_point=mount_point,
            volume_guid=volume_guid,
            filesystem=vol.get("filesystem"),
            no_recycle_files_policy=no_recycle_files,
            nuke_on_delete=int(nuke_on_delete),
            max_capacity_bytes=max_cap_bytes,
            current_occupancy_bytes=occ_bytes,
            current_num_items=occ_items,
            target_bytes=target_bytes,
            batch_pending_bytes=batch_pending_bytes,
        )

    return RecycleBinEligibilityReport(
        eligible=True,
        reason_code="ELIGIBLE",
        message="Recycle Bin configuration and capacity verified.",
        mount_point=mount_point,
        volume_guid=volume_guid,
        filesystem=vol.get("filesystem"),
        no_recycle_files_policy=int(no_recycle_files or 0),
        nuke_on_delete=int(nuke_on_delete),
        max_capacity_bytes=max_cap_bytes,
        current_occupancy_bytes=occ_bytes,
        current_num_items=occ_items,
        target_bytes=target_bytes,
        batch_pending_bytes=batch_pending_bytes,
    )


RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION = "RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION"


class RecycleBackend(Protocol):
    """Protocol for executing verified Recycle Bin operations."""

    def recycle(
        self,
        path: str,
        expected_bytes: int = 0,
        pre_delete_validator: Optional[Callable[[str], Optional[str]]] = None,
    ) -> ActionResult:
        ...


class RestrictedPreviewRecycleBackend:
    """
    Production fail-closed recycle backend stub for v2.6.0 Restricted Preview.
    Refuses destructive Recycle Bin mutations until independent native Windows
    verification of disabled/full Recycle Bin policies (PV01/PV02) is completed.
    Contains no flag, environment variable, or configuration bypass.
    """

    def recycle(
        self,
        path: str,
        expected_bytes: int = 0,
        pre_delete_validator: Optional[Callable[[str], Optional[str]]] = None,
    ) -> ActionResult:
        _ = pre_delete_validator
        return ActionResult(
            status=ExecutionStatus.FAILED,
            reason_code=RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION,
            message=(
                f"Public preview refuses destructive recycle for '{path}' "
                f"({RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION}). "
                f"Pending independent native Windows verification (PV01/PV02)."
            ),
            operation_attempted=False,
            effect_verified=False,
            recycle_bin=True,
            recycled_bytes=0,
            estimated_bytes=int(expected_bytes or 0),
        )


def _com_method(ptr: ctypes.c_void_p, slot: int, restype, *argtypes):
    vtable_ptr = ctypes.cast(ptr, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
    fn_addr = vtable_ptr[slot]
    proto = ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)
    return proto(fn_addr)


def _com_release(ptr: Optional[ctypes.c_void_p]) -> None:
    if ptr and getattr(ptr, "value", None):
        rel = _com_method(ptr, 2, wt.ULONG)
        rel(ptr)
        ptr.value = None


def _verify_recycled_destination(
    dest_path: Optional[str],
    expected_source_vol_serial: Optional[str],
    expected_source_file_id: Optional[str] = None,
) -> Tuple[bool, Optional[str], str]:
    """
    Independently verifies that `dest_path` reported by PostDeleteItem.psiNewlyCreated
    is a real object inside an NTFS Recycle Bin ($Recycle.Bin) on the same volume,
    and matches the source NTFS File ID when captured.
    """
    if not dest_path:
        return False, None, "psiNewlyCreated was NULL (permanent delete or unverified destination)."

    canon_dest = canonicalize_path(dest_path)
    drive, rest = os.path.splitdrive(canon_dest)
    rest_norm = rest.lstrip("\\").lower()
    if not drive or not rest_norm.startswith("$recycle.bin\\"):
        return False, None, f"Destination '{canon_dest}' is outside $Recycle.Bin namespace."

    if not os.path.exists(canon_dest):
        return False, None, f"Reported Recycle Bin destination '{canon_dest}' does not exist."

    try:
        dest_id = query_file_identity(canon_dest)
    except OSError as exc:
        return False, None, f"Unable to inspect Recycle Bin destination identity '{canon_dest}': {exc}"

    if expected_source_vol_serial and dest_id.volume_serial != expected_source_vol_serial:
        return (
            False,
            dest_id.file_id,
            f"Destination volume serial '{dest_id.volume_serial}' differs from source '{expected_source_vol_serial}'.",
        )

    if expected_source_file_id and dest_id.file_id != expected_source_file_id:
        return (
            False,
            dest_id.file_id,
            f"Destination File ID '{dest_id.file_id}' does not match source File ID '{expected_source_file_id}'.",
        )

    return True, dest_id.file_id, "Recycle Bin destination and source NTFS File ID verified."


def _check_source_intact(
    canon: str,
    src_ident: Optional[FileIdentitySnapshot],
    pre_dir_fp: Optional[TreeFingerprint],
) -> Tuple[bool, str]:
    """Verifies whether a still-existing source target retained its pre-operation identity and tree state."""
    if not os.path.exists(canon):
        return False, "Source path does not exist."
    if src_ident is None:
        return True, "Pre-operation source snapshot unavailable for non-existent baseline."
    try:
        cur_ident = query_file_identity(canon)
    except OSError as exc:
        return False, f"Unable to re-verify source identity: {exc}"
    if cur_ident.file_id != src_ident.file_id or cur_ident.volume_serial != src_ident.volume_serial:
        return False, "Source NTFS file identity changed during shell operation."
    if src_ident.target_type == "file":
        if cur_ident.size_bytes != src_ident.size_bytes or cur_ident.last_write_time_100ns != src_ident.last_write_time_100ns:
            return False, "Source file size or mtime mutated during shell operation."
    if pre_dir_fp is not None:
        if not pre_dir_fp.complete:
            return False, "Pre-operation directory fingerprint was incomplete; intactness cannot be guaranteed."
        cur_fp = compute_directory_fingerprint(canon, max_entries=100_000, timeout_sec=10.0)
        if not cur_fp.complete:
            return False, f"Post-operation directory fingerprint incomplete ({cur_fp.incomplete_reason})."
        if cur_fp.digest != pre_dir_fp.digest:
            return False, "Directory tree contents/metadata partially mutated during aborted/failed shell operation."
    return True, "Source identity and metadata remained intact."


class WindowsIFileOperationBackend:
    """
    Production Windows 11 Recycle Bin backend using COM IFileOperation + IFileOperationProgressSink.
    Uses a fresh single-target IFileOperation instance per approved target on STA apartment.
    """

    def recycle(
        self,
        path: str,
        expected_bytes: int = 0,
        pre_delete_validator: Optional[Callable[[str], Optional[str]]] = None,
    ) -> ActionResult:
        canon = canonicalize_path(path)
        if not os.path.exists(canon):
            return ActionResult(
                status=ExecutionStatus.SKIPPED,
                reason_code="TARGET_NOT_FOUND",
                message=f"Target no longer exists before recycle operation: '{canon}'",
                operation_attempted=False,
                effect_verified=False,
                recycle_bin=True,
                recycled_bytes=0,
                estimated_bytes=expected_bytes,
            )

        if sys.platform != "win32" or not hasattr(ctypes, "windll"):
            return ActionResult(
                status=ExecutionStatus.FAILED,
                reason_code="PLATFORM_UNSUPPORTED",
                message="Windows COM IFileOperation is only available on Windows.",
                operation_attempted=False,
                effect_verified=False,
                recycle_bin=True,
                estimated_bytes=expected_bytes,
            )

        container: Dict[str, Any] = {}

        def _worker():
            try:
                container["result"] = self._recycle_on_sta(
                    canon=canon,
                    expected_bytes=expected_bytes,
                    pre_delete_validator=pre_delete_validator,
                )
            except Exception as exc:
                container["exception"] = exc

        ole32 = ctypes.WinDLL("ole32")
        ole32.CoInitializeEx.restype = ctypes.c_int32
        ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, wt.DWORD]
        ole32.CoUninitialize.restype = None

        hr_init = int(ole32.CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE))
        if hr_init == RPC_E_CHANGED_MODE:
            # Current thread is MTA; run Shell IFileOperation cleanly inside a dedicated STA thread
            t = threading.Thread(target=_worker, daemon=True)
            t.start()
            t.join()
            if "exception" in container:
                exc = container["exception"]
                return ActionResult(
                    status=ExecutionStatus.UNCERTAIN,
                    reason_code="STA_WORKER_EXCEPTION_UNCERTAIN",
                    message=(
                        f"Dedicated STA COM worker raised {type(exc).__name__}: {exc}. "
                        "Filesystem side effects cannot be ruled out; halting remaining batch."
                    ),
                    operation_attempted=True,
                    effect_verified=False,
                    recycle_bin=True,
                    recycled_bytes=0,
                    estimated_bytes=expected_bytes,
                )
            if "result" in container:
                return container["result"]
            return ActionResult(
                status=ExecutionStatus.UNCERTAIN,
                reason_code="STA_WORKER_NO_RESULT_UNCERTAIN",
                message=(
                    "Dedicated STA COM worker exited without returning a result. "
                    "Filesystem side effects cannot be ruled out; halting remaining batch."
                ),
                operation_attempted=True,
                effect_verified=False,
                recycle_bin=True,
                recycled_bytes=0,
                estimated_bytes=expected_bytes,
            )

        if failed(hr_init):
            return ActionResult(
                status=ExecutionStatus.FAILED,
                reason_code="COM_INIT_FAILED",
                message=f"CoInitializeEx(STA) failed with HRESULT 0x{hr_init & 0xFFFFFFFF:08x}",
                operation_attempted=False,
                effect_verified=False,
                recycle_bin=True,
                native_error_code=hr_init,
                estimated_bytes=expected_bytes,
            )

        try:
            return self._recycle_on_sta(
                canon=canon,
                expected_bytes=expected_bytes,
                pre_delete_validator=pre_delete_validator,
            )
        finally:
            if hr_init in (S_OK, S_FALSE):
                ole32.CoUninitialize()

    def _recycle_on_sta(
        self,
        canon: str,
        expected_bytes: int,
        pre_delete_validator: Optional[Callable[[str], Optional[str]]],
    ) -> ActionResult:
        # Must execute inside an STA thread when called recursively via _worker
        ole32 = ctypes.WinDLL("ole32")
        shell32 = ctypes.WinDLL("shell32")
        ole32.CoInitializeEx.restype = ctypes.c_int32
        ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, wt.DWORD]
        ole32.CoUninitialize.restype = None
        ole32.CoCreateInstance.restype = ctypes.c_int32
        ole32.CoCreateInstance.argtypes = [
            ctypes.POINTER(_GUID),
            ctypes.c_void_p,
            wt.DWORD,
            ctypes.POINTER(_GUID),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        ole32.CoTaskMemFree.restype = None
        ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
        shell32.SHCreateItemFromParsingName.restype = ctypes.c_int32
        shell32.SHCreateItemFromParsingName.argtypes = [
            wt.LPCWSTR,
            ctypes.c_void_p,
            ctypes.POINTER(_GUID),
            ctypes.POINTER(ctypes.c_void_p),
        ]

        hr_thread_init = int(ole32.CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE))
        if failed(hr_thread_init):
            return ActionResult(
                status=ExecutionStatus.FAILED,
                reason_code="COM_STA_INIT_FAILED",
                message=f"COM STA init failed: 0x{hr_thread_init & 0xFFFFFFFF:08x}",
                recycle_bin=True,
                native_error_code=hr_thread_init,
                estimated_bytes=expected_bytes,
            )

        try:
            # Capture pre-operation identity and directory tree fingerprint before COM queue
            try:
                src_ident = query_file_identity(canon)
                source_vol_serial = src_ident.volume_serial
                source_file_id = src_ident.file_id
            except OSError as exc:
                return ActionResult(
                    status=ExecutionStatus.SKIPPED,
                    reason_code="SOURCE_IDENTITY_LOST",
                    message=f"Target unavailable or unreadable prior to COM operation: {exc}",
                    operation_attempted=False,
                    effect_verified=False,
                    recycle_bin=True,
                    estimated_bytes=expected_bytes,
                )

            pre_dir_fp: Optional[TreeFingerprint] = None
            if src_ident.target_type == "directory":
                pre_dir_fp = compute_directory_fingerprint(canon, max_entries=100_000, timeout_sec=10.0)
                if not pre_dir_fp.complete:
                    return ActionResult(
                        status=ExecutionStatus.FAILED,
                        reason_code="PRE_OPERATION_FINGERPRINT_INCOMPLETE",
                        message=(
                            f"Cannot capture complete pre-operation directory baseline for '{canon}': "
                            f"{pre_dir_fp.incomplete_reason}"
                        ),
                        operation_attempted=False,
                        effect_verified=False,
                        recycle_bin=True,
                        estimated_bytes=expected_bytes,
                    )

            chain_err = check_ancestor_reparse_chain(canon)
            if chain_err:
                return ActionResult(
                    status=ExecutionStatus.SKIPPED,
                    reason_code="REPARSE_OR_BOUNDARY_VIOLATION",
                    message=chain_err,
                    operation_attempted=False,
                    effect_verified=False,
                    recycle_bin=True,
                    estimated_bytes=expected_bytes,
                )

            CLSID_FileOperation = _GUID.from_str("{3ad05575-8857-4850-9277-11b85bdb8e09}")
            IID_IFileOperation = _GUID.from_str("{947aab5f-0a5c-4c13-b4d6-4bf7836fc9f8}")
            IID_IFileOperationProgressSink = _GUID.from_str("{04b0f1a7-9490-44bc-96e1-4296a31252e2}")
            IID_IShellItem = _GUID.from_str("{43826d1e-e718-42ee-bc55-a1e261c37bfe}")
            IID_IUnknown = _GUID.from_str("{00000000-0000-0000-c000-000000000046}")

            def shell_item_path(psi_ptr: int) -> Optional[str]:
                if not psi_ptr:
                    return None
                p = ctypes.c_void_p(psi_ptr)
                get_name = _com_method(p, 5, ctypes.c_int32, wt.DWORD, ctypes.POINTER(wt.LPWSTR))
                psz = wt.LPWSTR()
                hr = int(get_name(p, SIGDN_FILESYSPATH, ctypes.byref(psz)))
                if failed(hr) or not psz:
                    return None
                try:
                    return psz.value
                finally:
                    ole32.CoTaskMemFree(psz)

            # Define sink C callback signatures
            QI_FN = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.POINTER(_GUID), ctypes.POINTER(ctypes.c_void_p))
            ADDREF_FN = ctypes.WINFUNCTYPE(wt.ULONG, ctypes.c_void_p)
            RELEASE_FN = ctypes.WINFUNCTYPE(wt.ULONG, ctypes.c_void_p)
            START_FN = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p)
            FINISH_FN = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.c_int32)
            PRE_RENAME_FN = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.LPCWSTR)
            POST_RENAME_FN = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.LPCWSTR, ctypes.c_int32, ctypes.c_void_p)
            PRE_MOVE_FN = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, ctypes.c_void_p, wt.LPCWSTR)
            POST_MOVE_FN = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, ctypes.c_void_p, wt.LPCWSTR, ctypes.c_int32, ctypes.c_void_p)
            PRE_COPY_FN = PRE_MOVE_FN
            POST_COPY_FN = POST_MOVE_FN
            PRE_DELETE_FN = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p)
            POST_DELETE_FN = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, ctypes.c_int32, ctypes.c_void_p)
            PRE_NEW_FN = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.LPCWSTR)
            POST_NEW_FN = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, ctypes.c_int32, ctypes.c_void_p)
            UPDATE_PROGRESS_FN = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, wt.UINT, wt.UINT)
            VOID_HR_FN = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p)

            class SinkVTable(ctypes.Structure):
                _fields_ = [
                    ("QueryInterface", QI_FN),
                    ("AddRef", ADDREF_FN),
                    ("Release", RELEASE_FN),
                    ("StartOperations", START_FN),
                    ("FinishOperations", FINISH_FN),
                    ("PreRenameItem", PRE_RENAME_FN),
                    ("PostRenameItem", POST_RENAME_FN),
                    ("PreMoveItem", PRE_MOVE_FN),
                    ("PostMoveItem", POST_MOVE_FN),
                    ("PreCopyItem", PRE_COPY_FN),
                    ("PostCopyItem", POST_COPY_FN),
                    ("PreDeleteItem", PRE_DELETE_FN),
                    ("PostDeleteItem", POST_DELETE_FN),
                    ("PreNewItem", PRE_NEW_FN),
                    ("PostNewItem", POST_NEW_FN),
                    ("UpdateProgress", UPDATE_PROGRESS_FN),
                    ("ResetTimer", VOID_HR_FN),
                    ("PauseTimer", VOID_HR_FN),
                    ("ResumeTimer", VOID_HR_FN),
                ]

            class SinkObj(ctypes.Structure):
                _fields_ = [("lpVtbl", ctypes.POINTER(SinkVTable))]

            state: Dict[str, Any] = {
                "refcount": 1,
                "pre_delete_seen": False,
                "post_delete_seen": False,
                "pre_flags": None,
                "post_flags": None,
                "hr_delete": None,
                "dest_path": None,
                "policy_guard_aborted": False,
                "policy_guard_reason": None,
                "unexpected_callbacks": [],
                "callback_exceptions": [],
            }

            expected_norm = canonicalize_path(canon).lower()

            def _safe_unexpected(name: str):
                state["unexpected_callbacks"].append(name)
                return E_ABORT

            def qi(this, riid, ppv):
                try:
                    if not ppv:
                        return E_POINTER
                    g = riid.contents.to_str()
                    if g in (IID_IUnknown.to_str(), IID_IFileOperationProgressSink.to_str()):
                        state["refcount"] += 1
                        ctypes.cast(ppv, ctypes.POINTER(ctypes.c_void_p))[0] = this
                        return S_OK
                    ctypes.cast(ppv, ctypes.POINTER(ctypes.c_void_p))[0] = None
                    return E_NOINTERFACE
                except Exception as exc:
                    state["callback_exceptions"].append(f"QI: {exc}")
                    return E_FAIL

            def addref(this):
                state["refcount"] += 1
                return state["refcount"]

            def release(this):
                state["refcount"] -= 1
                return max(0, state["refcount"])

            def pre_delete(this, dwFlags, psiItem):
                try:
                    src_raw = shell_item_path(psiItem)
                    src_norm = canonicalize_path(src_raw).lower() if src_raw else ""
                    state["pre_flags"] = int(dwFlags)

                    if src_norm != expected_norm:
                        state["unexpected_callbacks"].append(f"PreDeleteItem_wrong_target:{src_raw}")
                        state["policy_guard_aborted"] = True
                        state["policy_guard_reason"] = f"Target mismatch inside COM PreDeleteItem: '{src_raw}' != '{canon}'"
                        return E_ABORT

                    if not (int(dwFlags) & TSF_DELETE_RECYCLE_IF_POSSIBLE):
                        state["policy_guard_aborted"] = True
                        state["policy_guard_reason"] = (
                            f"TSF_DELETE_RECYCLE_IF_POSSIBLE (0x0080) missing in PreDeleteItem flags (got {hex(dwFlags)})."
                        )
                        return E_ABORT

                    if pre_delete_validator is not None:
                        err_msg = pre_delete_validator(canon)
                        if err_msg:
                            state["policy_guard_aborted"] = True
                            state["policy_guard_reason"] = err_msg
                            return E_ABORT

                    state["pre_delete_seen"] = True
                    return S_OK
                except Exception as exc:
                    state["callback_exceptions"].append(f"PreDeleteItem: {exc}")
                    state["policy_guard_aborted"] = True
                    state["policy_guard_reason"] = f"Exception in PreDeleteItem: {exc}"
                    return E_ABORT

            def post_delete(this, dwFlags, psiItem, hrDelete, psiNewlyCreated):
                try:
                    src_raw = shell_item_path(psiItem)
                    src_norm = canonicalize_path(src_raw).lower() if src_raw else ""
                    if src_norm and src_norm != expected_norm:
                        state["unexpected_callbacks"].append(f"PostDeleteItem_wrong_target:{src_raw}")
                    if state["post_delete_seen"]:
                        state["unexpected_callbacks"].append("Duplicate PostDeleteItem")
                    state["post_delete_seen"] = True
                    state["post_flags"] = int(dwFlags)
                    state["hr_delete"] = normalize_hresult(hrDelete)
                    state["dest_path"] = shell_item_path(psiNewlyCreated)
                    return S_OK
                except Exception as exc:
                    state["callback_exceptions"].append(f"PostDeleteItem: {exc}")
                    return E_FAIL

            vt = SinkVTable(
                QueryInterface=QI_FN(qi),
                AddRef=ADDREF_FN(addref),
                Release=RELEASE_FN(release),
                StartOperations=START_FN(lambda t: S_OK),
                FinishOperations=FINISH_FN(lambda t, hr: S_OK),
                PreRenameItem=PRE_RENAME_FN(lambda t, fl, psi, n: _safe_unexpected("PreRenameItem")),
                PostRenameItem=POST_RENAME_FN(lambda *a: S_OK),
                PreMoveItem=PRE_MOVE_FN(lambda t, fl, psi, d, n: _safe_unexpected("PreMoveItem")),
                PostMoveItem=POST_MOVE_FN(lambda *a: S_OK),
                PreCopyItem=PRE_COPY_FN(lambda t, fl, psi, d, n: _safe_unexpected("PreCopyItem")),
                PostCopyItem=POST_COPY_FN(lambda *a: S_OK),
                PreDeleteItem=PRE_DELETE_FN(pre_delete),
                PostDeleteItem=POST_DELETE_FN(post_delete),
                PreNewItem=PRE_NEW_FN(lambda t, fl, psi, n: _safe_unexpected("PreNewItem")),
                PostNewItem=POST_NEW_FN(lambda *a: S_OK),
                UpdateProgress=UPDATE_PROGRESS_FN(lambda *a: S_OK),
                ResetTimer=VOID_HR_FN(lambda *a: S_OK),
                PauseTimer=VOID_HR_FN(lambda *a: S_OK),
                ResumeTimer=VOID_HR_FN(lambda *a: S_OK),
            )
            sink_obj = SinkObj(ctypes.pointer(vt))
            keep_alive = (vt, sink_obj)

            p_fop = ctypes.c_void_p()
            p_item = ctypes.c_void_p()
            cookie = wt.DWORD(0)
            advised = False

            try:
                hr_create = int(
                    ole32.CoCreateInstance(
                        ctypes.byref(CLSID_FileOperation),
                        None,
                        CLSCTX_ALL,
                        ctypes.byref(IID_IFileOperation),
                        ctypes.byref(p_fop),
                    )
                )
                if failed(hr_create):
                    return ActionResult(
                        status=ExecutionStatus.FAILED,
                        reason_code="COM_CREATE_FAILED",
                        message=f"CoCreateInstance(IFileOperation) failed: 0x{hr_create & 0xFFFFFFFF:08x}",
                        recycle_bin=True,
                        native_error_code=hr_create,
                        estimated_bytes=expected_bytes,
                    )

                hr_item = int(
                    shell32.SHCreateItemFromParsingName(
                        canon, None, ctypes.byref(IID_IShellItem), ctypes.byref(p_item)
                    )
                )
                if failed(hr_item):
                    return ActionResult(
                        status=ExecutionStatus.FAILED,
                        reason_code="SHELL_ITEM_FAILED",
                        message=f"SHCreateItemFromParsingName failed: 0x{hr_item & 0xFFFFFFFF:08x}",
                        recycle_bin=True,
                        native_error_code=hr_item,
                        estimated_bytes=expected_bytes,
                    )

                advise = _com_method(p_fop, 3, ctypes.c_int32, ctypes.c_void_p, ctypes.POINTER(wt.DWORD))
                hr_adv = int(advise(p_fop, ctypes.byref(sink_obj), ctypes.byref(cookie)))
                if failed(hr_adv):
                    return ActionResult(
                        status=ExecutionStatus.FAILED,
                        reason_code="COM_ADVISE_FAILED",
                        message=f"IFileOperation.Advise failed: 0x{hr_adv & 0xFFFFFFFF:08x}",
                        recycle_bin=True,
                        native_error_code=hr_adv,
                        estimated_bytes=expected_bytes,
                    )
                advised = True

                set_flags = _com_method(p_fop, 5, ctypes.c_int32, wt.DWORD)
                hr_flags = int(set_flags(p_fop, SAFE_RECYCLE_OPERATION_FLAGS))
                if failed(hr_flags):
                    return ActionResult(
                        status=ExecutionStatus.FAILED,
                        reason_code="COM_SET_FLAGS_FAILED",
                        message=f"IFileOperation.SetOperationFlags failed: 0x{hr_flags & 0xFFFFFFFF:08x}",
                        recycle_bin=True,
                        native_error_code=hr_flags,
                        estimated_bytes=expected_bytes,
                    )

                del_item = _com_method(p_fop, 18, ctypes.c_int32, ctypes.c_void_p, ctypes.c_void_p)
                hr_del_queue = int(del_item(p_fop, p_item, None))
                if failed(hr_del_queue):
                    return ActionResult(
                        status=ExecutionStatus.FAILED,
                        reason_code="COM_DELETE_QUEUE_FAILED",
                        message=f"IFileOperation.DeleteItem failed: 0x{hr_del_queue & 0xFFFFFFFF:08x}",
                        recycle_bin=True,
                        native_error_code=hr_del_queue,
                        estimated_bytes=expected_bytes,
                    )

                perform = _com_method(p_fop, 21, ctypes.c_int32)
                hr_perf = normalize_hresult(int(perform(p_fop)))

                aborted_flag = wt.BOOL(0)
                get_aborted = _com_method(p_fop, 22, ctypes.c_int32, ctypes.POINTER(wt.BOOL))
                hr_abort_q = normalize_hresult(int(get_aborted(p_fop, ctypes.byref(aborted_flag))))
                aborted_state_known = succeeded(hr_abort_q)
                any_operations_aborted = bool(aborted_flag.value) if aborted_state_known else True

                if advised:
                    unadvise = _com_method(p_fop, 4, ctypes.c_int32, wt.DWORD)
                    unadvise(p_fop, cookie.value)
                    advised = False

                return self._classify_outcome(
                    canon=canon,
                    expected_bytes=expected_bytes,
                    source_vol_serial=source_vol_serial,
                    hr_perf=hr_perf,
                    aborted_state_known=aborted_state_known,
                    any_operations_aborted=any_operations_aborted,
                    state=state,
                    source_file_id=source_file_id,
                    src_ident=src_ident,
                    pre_dir_fp=pre_dir_fp,
                )
            finally:
                if advised and p_fop and p_fop.value:
                    try:
                        unadvise = _com_method(p_fop, 4, ctypes.c_int32, wt.DWORD)
                        unadvise(p_fop, cookie.value)
                    except Exception:
                        pass
                _com_release(p_item)
                _com_release(p_fop)
                del keep_alive
        finally:
            if hr_thread_init in (S_OK, S_FALSE):
                ole32.CoUninitialize()

    @staticmethod
    def _classify_outcome(
        canon: str,
        expected_bytes: int,
        source_vol_serial: str,
        hr_perf: int,
        aborted_state_known: bool,
        any_operations_aborted: bool,
        state: Dict[str, Any],
        source_file_id: Optional[str] = None,
        src_ident: Optional[FileIdentitySnapshot] = None,
        pre_dir_fp: Optional[TreeFingerprint] = None,
    ) -> ActionResult:
        source_still_exists = os.path.exists(canon)
        hr_del = state.get("hr_delete")
        dest_path = state.get("dest_path")
        pre_seen = bool(state.get("pre_delete_seen"))
        post_seen = bool(state.get("post_delete_seen"))
        unexpected = list(state.get("unexpected_callbacks") or [])
        cb_excs = list(state.get("callback_exceptions") or [])

        dest_verified, dest_file_id, dest_msg = _verify_recycled_destination(
            dest_path,
            expected_source_vol_serial=source_vol_serial,
            expected_source_file_id=source_file_id,
        )

        if source_still_exists:
            source_intact, intact_msg = _check_source_intact(canon, src_ident, pre_dir_fp)
        else:
            source_intact, intact_msg = False, "Source path removed from original location."

        ev = {
            "hr_perform": hex(hr_perf & 0xFFFFFFFF),
            "hr_delete": None if hr_del is None else hex(hr_del & 0xFFFFFFFF),
            "aborted_state_known": aborted_state_known,
            "any_operations_aborted": any_operations_aborted,
            "pre_delete_seen": pre_seen,
            "post_delete_seen": post_seen,
            "pre_flags": None if state.get("pre_flags") is None else hex(state["pre_flags"]),
            "post_flags": None if state.get("post_flags") is None else hex(state["post_flags"]),
            "source_file_id": source_file_id,
            "dest_msg": dest_msg,
            "unexpected_callbacks": unexpected,
            "callback_exceptions": cb_excs,
            "source_still_exists": source_still_exists,
            "source_intact": source_intact,
            "source_intact_msg": intact_msg,
        }

        if not aborted_state_known:
            return ActionResult(
                status=ExecutionStatus.UNCERTAIN,
                reason_code="ABORTED_STATE_QUERY_FAILED",
                message=(
                    f"UNCERTAIN OUTCOME: GetAnyOperationsAborted query failed on '{canon}' "
                    f"({intact_msg}). Halting further operations."
                ),
                operation_attempted=True,
                effect_verified=False,
                recycle_bin=True,
                recycled_bytes=0,
                estimated_bytes=expected_bytes,
                native_error_code=hr_del if hr_del is not None else hr_perf,
                recycled_destination_path=dest_path,
                recycled_destination_file_id=dest_file_id,
                evidence=ev,
            )

        if state.get("policy_guard_aborted") and source_still_exists and source_intact and not dest_verified:
            return ActionResult(
                status=ExecutionStatus.SKIPPED,
                reason_code="PRE_DELETE_GUARD_ABORTED",
                message=str(state.get("policy_guard_reason") or "Aborted by PreDeleteItem safety guard."),
                operation_attempted=True,
                effect_verified=False,
                recycle_bin=True,
                recycled_bytes=0,
                estimated_bytes=expected_bytes,
                native_error_code=hr_perf,
                evidence=ev,
            )

        verified_success = (
            succeeded(hr_perf)
            and aborted_state_known
            and not any_operations_aborted
            and pre_seen
            and post_seen
            and hr_del is not None
            and succeeded(hr_del)
            and dest_verified
            and not source_still_exists
            and not unexpected
            and not cb_excs
        )

        if verified_success:
            return ActionResult(
                status=ExecutionStatus.SUCCESS,
                reason_code="RECYCLED_VERIFIED",
                message=f"Verified move to Windows Recycle Bin: '{dest_path}'",
                operation_attempted=True,
                effect_verified=True,
                recycle_bin=True,
                recycled_bytes=expected_bytes,
                estimated_bytes=expected_bytes,
                native_error_code=hr_perf,
                recycled_destination_path=dest_path,
                recycled_destination_file_id=dest_file_id,
                evidence=ev,
            )

        # Partial mutation detected on existing source directory/file during failed/aborted COM run -> UNCERTAIN
        if source_still_exists and not source_intact:
            return ActionResult(
                status=ExecutionStatus.UNCERTAIN,
                reason_code="PARTIAL_OR_AMBIGUOUS_SOURCE_MUTATION",
                message=(
                    f"CRITICAL SAFETY VIOLATION / UNCERTAIN OUTCOME: Source '{canon}' still exists "
                    f"but mutated partially during shell operation ({intact_msg}). Halting further operations."
                ),
                operation_attempted=True,
                effect_verified=False,
                recycle_bin=True,
                recycled_bytes=0,
                estimated_bytes=expected_bytes,
                native_error_code=hr_del if hr_del is not None else hr_perf,
                recycled_destination_path=dest_path,
                recycled_destination_file_id=dest_file_id,
                evidence=ev,
            )

        # User cancellation inside Shell UI while source remained verified intact
        if (any_operations_aborted or hr_perf == E_ABORT or hr_del == E_ABORT) and source_still_exists and source_intact:
            return ActionResult(
                status=ExecutionStatus.CANCELLED,
                reason_code="SHELL_OPERATION_CANCELLED",
                message="Recycle operation cancelled cleanly before modifying source.",
                operation_attempted=True,
                effect_verified=False,
                recycle_bin=True,
                recycled_bytes=0,
                estimated_bytes=expected_bytes,
                native_error_code=hr_perf,
                evidence=ev,
            )

        # Critical ambiguity / unverified disappearance (e.g. psiNewlyCreated NULL or missing PreDeleteItem)
        if not source_still_exists:
            return ActionResult(
                status=ExecutionStatus.UNCERTAIN,
                reason_code="UNVERIFIED_RECYCLE_OUTCOME",
                message=(
                    f"CRITICAL SAFETY VIOLATION / UNCERTAIN OUTCOME: Source '{canon}' no longer exists "
                    f"but Recycle Bin / PreDeleteItem / callback evidence could not be verified ({dest_msg}). Halting further operations."
                ),
                operation_attempted=True,
                effect_verified=False,
                recycle_bin=True,
                recycled_bytes=0,
                estimated_bytes=expected_bytes,
                native_error_code=hr_del if hr_del is not None else hr_perf,
                recycled_destination_path=dest_path,
                recycled_destination_file_id=dest_file_id,
                evidence=ev,
            )

        return ActionResult(
            status=ExecutionStatus.FAILED,
            reason_code="RECYCLE_OPERATION_FAILED",
            message=(
                f"Recycle operation failed without modifying intact source '{canon}' "
                f"(hr_perf={ev['hr_perform']}, hr_delete={ev['hr_delete']})."
            ),
            operation_attempted=True,
            effect_verified=False,
            recycle_bin=True,
            recycled_bytes=0,
            estimated_bytes=expected_bytes,
            native_error_code=hr_del if hr_del is not None else hr_perf,
            evidence=ev,
        )


def restore_recycled_item(recycled_path: str, restore_dir: str, new_name: str) -> bool:
    """
    Restores a previously recycled item back to `restore_dir\\new_name` via COM IFileOperation.MoveItem.
    Used by Windows-native E2E tests to verify recoverability and keep Recycle Bin clean.
    """
    if sys.platform != "win32" or not os.path.exists(recycled_path):
        return False

    ole32 = ctypes.WinDLL("ole32")
    shell32 = ctypes.WinDLL("shell32")
    ole32.CoInitializeEx.restype = ctypes.c_int32
    ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, wt.DWORD]
    ole32.CoUninitialize.restype = None
    ole32.CoCreateInstance.restype = ctypes.c_int32
    ole32.CoCreateInstance.argtypes = [
        ctypes.POINTER(_GUID),
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(_GUID),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    shell32.SHCreateItemFromParsingName.restype = ctypes.c_int32
    shell32.SHCreateItemFromParsingName.argtypes = [
        wt.LPCWSTR,
        ctypes.c_void_p,
        ctypes.POINTER(_GUID),
        ctypes.POINTER(ctypes.c_void_p),
    ]

    hr_init = int(ole32.CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE))
    if failed(hr_init):
        return False

    CLSID_FileOperation = _GUID.from_str("{3ad05575-8857-4850-9277-11b85bdb8e09}")
    IID_IFileOperation = _GUID.from_str("{947aab5f-0a5c-4c13-b4d6-4bf7836fc9f8}")
    IID_IShellItem = _GUID.from_str("{43826d1e-e718-42ee-bc55-a1e261c37bfe}")

    p_fop = ctypes.c_void_p()
    p_src = ctypes.c_void_p()
    p_dst = ctypes.c_void_p()
    try:
        if failed(int(ole32.CoCreateInstance(ctypes.byref(CLSID_FileOperation), None, CLSCTX_ALL, ctypes.byref(IID_IFileOperation), ctypes.byref(p_fop)))):
            return False
        if failed(int(shell32.SHCreateItemFromParsingName(recycled_path, None, ctypes.byref(IID_IShellItem), ctypes.byref(p_src)))):
            return False
        if failed(int(shell32.SHCreateItemFromParsingName(restore_dir, None, ctypes.byref(IID_IShellItem), ctypes.byref(p_dst)))):
            return False
        _com_method(p_fop, 5, ctypes.c_int32, wt.DWORD)(p_fop, FOF_SILENT)
        move_item = _com_method(p_fop, 14, ctypes.c_int32, ctypes.c_void_p, ctypes.c_void_p, wt.LPCWSTR, ctypes.c_void_p)
        if failed(int(move_item(p_fop, p_src, p_dst, new_name, None))):
            return False
        hr_perf = int(_com_method(p_fop, 21, ctypes.c_int32)(p_fop))
        return succeeded(hr_perf) and os.path.exists(os.path.join(restore_dir, new_name))
    finally:
        _com_release(p_src)
        _com_release(p_dst)
        _com_release(p_fop)
        if hr_init in (S_OK, S_FALSE):
            ole32.CoUninitialize()
