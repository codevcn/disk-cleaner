"""
Windows NTFS filesystem identity, ancestor reparse validation, and deterministic
directory stat-tree fingerprinting using pure Win32 Handle APIs via ctypes.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import hashlib
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from ...path_policy import canonicalize_path, resolve_windows_aliases
from .filesystem import (
    FILE_ATTRIBUTE_REPARSE_POINT,
    DRIVE_FIXED,
    get_volume_info_for_path,
    has_alternate_data_stream,
    is_cloud_placeholder_attributes,
    validate_ntfs_destructive_target,
)

DEFAULT_MAX_TREE_ENTRIES = 250_000
DEFAULT_FINGERPRINT_TIMEOUT_SEC = 120.0

FILE_READ_ATTRIBUTES = 0x0080
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

_FileBasicInfo = 0
_FileStandardInfo = 1
_FileAttributeTagInfo = 9
_FileIdInfo = 18


class FileIdentityError(OSError):
    """Raised when Win32 filesystem identity cannot be safely queried."""


class _FILE_BASIC_INFO(ctypes.Structure):
    _fields_ = [
        ("CreationTime", ctypes.c_int64),
        ("LastAccessTime", ctypes.c_int64),
        ("LastWriteTime", ctypes.c_int64),
        ("ChangeTime", ctypes.c_int64),
        ("FileAttributes", wt.DWORD),
    ]


class _FILE_STANDARD_INFO(ctypes.Structure):
    _fields_ = [
        ("AllocationSize", ctypes.c_int64),
        ("EndOfFile", ctypes.c_int64),
        ("NumberOfLinks", wt.DWORD),
        ("DeletePending", wt.BOOLEAN),
        ("Directory", wt.BOOLEAN),
    ]


class _FILE_ATTRIBUTE_TAG_INFO(ctypes.Structure):
    _fields_ = [
        ("FileAttributes", wt.DWORD),
        ("ReparseTag", wt.DWORD),
    ]


class _FILE_ID_128(ctypes.Structure):
    _fields_ = [("Identifier", ctypes.c_ubyte * 16)]


class _FILE_ID_INFO(ctypes.Structure):
    _fields_ = [
        ("VolumeSerialNumber", ctypes.c_uint64),
        ("FileId", _FILE_ID_128),
    ]


def _win32_apis():
    if sys.platform != "win32" or not hasattr(ctypes, "windll"):
        raise FileIdentityError("Win32 file identity APIs require Windows platform.")
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = wt.HANDLE
    k32.CreateFileW.argtypes = [
        wt.LPCWSTR,
        wt.DWORD,
        wt.DWORD,
        ctypes.c_void_p,
        wt.DWORD,
        wt.DWORD,
        wt.HANDLE,
    ]
    k32.GetFileInformationByHandleEx.restype = wt.BOOL
    k32.GetFileInformationByHandleEx.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
    k32.GetFinalPathNameByHandleW.restype = wt.DWORD
    k32.GetFinalPathNameByHandleW.argtypes = [wt.HANDLE, wt.LPWSTR, wt.DWORD, wt.DWORD]
    k32.GetVolumeInformationByHandleW.restype = wt.BOOL
    k32.GetVolumeInformationByHandleW.argtypes = [
        wt.HANDLE,
        wt.LPWSTR,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(wt.DWORD),
        wt.LPWSTR,
        wt.DWORD,
    ]
    k32.CloseHandle.restype = wt.BOOL
    k32.CloseHandle.argtypes = [wt.HANDLE]
    return k32


def _strip_extended_prefix(p: Optional[str]) -> Optional[str]:
    if not p:
        return p
    if p.startswith("\\\\?\\UNC\\"):
        return "\\\\" + p[8:]
    if p.startswith("\\\\?\\"):
        return p[4:]
    return p


@dataclass(frozen=True)
class TreeFingerprint:
    algorithm: str
    digest: str
    entry_count: int
    total_bytes: int
    complete: bool
    incomplete_reason: Optional[str] = None
    truncated: bool = False
    has_reparse_descendant: bool = False
    has_hardlinked_descendant: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "digest": self.digest,
            "entry_count": self.entry_count,
            "total_bytes": self.total_bytes,
            "complete": self.complete,
            "incomplete_reason": self.incomplete_reason,
            "truncated": self.truncated,
            "has_reparse_descendant": self.has_reparse_descendant,
            "has_hardlinked_descendant": self.has_hardlinked_descendant,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> TreeFingerprint:
        if not isinstance(data, dict):
            raise ValueError("TreeFingerprint must be a JSON object.")
        alg = data.get("algorithm")
        dig = data.get("digest")
        ec = data.get("entry_count")
        tb = data.get("total_bytes")
        comp = data.get("complete")
        if not isinstance(alg, str) or not alg or not isinstance(dig, str) or not dig:
            raise ValueError("TreeFingerprint algorithm and digest must be non-empty strings.")
        if not isinstance(ec, int) or isinstance(ec, bool) or ec < 0:
            raise ValueError("TreeFingerprint entry_count must be a non-negative integer.")
        if not isinstance(tb, int) or isinstance(tb, bool) or tb < 0:
            raise ValueError("TreeFingerprint total_bytes must be a non-negative integer.")
        if not isinstance(comp, bool):
            raise ValueError("TreeFingerprint complete must be a boolean.")
        trunc = data.get("truncated", False)
        rep = data.get("has_reparse_descendant", False)
        hl = data.get("has_hardlinked_descendant", False)
        if not all(isinstance(v, bool) for v in (trunc, rep, hl)):
            raise ValueError("TreeFingerprint boolean flags must be booleans.")
        inc_reason = data.get("incomplete_reason")
        if inc_reason is not None and not isinstance(inc_reason, str):
            raise ValueError("TreeFingerprint incomplete_reason must be a string or null.")
        return cls(
            algorithm=alg,
            digest=dig,
            entry_count=ec,
            total_bytes=tb,
            complete=comp,
            incomplete_reason=inc_reason,
            truncated=trunc,
            has_reparse_descendant=rep,
            has_hardlinked_descendant=hl,
        )


@dataclass(frozen=True)
class FileIdentitySnapshot:
    target_type: str  # "file" | "directory" | "reparse"
    filesystem: str
    volume_serial: str
    file_id: str
    creation_time_100ns: int
    last_write_time_100ns: int
    change_time_100ns: int
    size_bytes: int
    attributes: int
    link_count: int
    reparse_tag: Optional[int] = None
    final_path: Optional[str] = None
    complete: bool = True
    incomplete_reason: Optional[str] = None
    tree_fingerprint: Optional[TreeFingerprint] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_type": self.target_type,
            "filesystem": self.filesystem,
            "volume_serial": self.volume_serial,
            "file_id": self.file_id,
            "creation_time_100ns": self.creation_time_100ns,
            "last_write_time_100ns": self.last_write_time_100ns,
            "change_time_100ns": self.change_time_100ns,
            "size_bytes": self.size_bytes,
            "attributes": self.attributes,
            "link_count": self.link_count,
            "reparse_tag": self.reparse_tag,
            "final_path": self.final_path,
            "complete": self.complete,
            "incomplete_reason": self.incomplete_reason,
            "tree_fingerprint": self.tree_fingerprint.to_dict() if self.tree_fingerprint else None,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> FileIdentitySnapshot:
        if not isinstance(data, dict):
            raise ValueError("FileIdentitySnapshot must be a JSON object.")
        for str_field in ("target_type", "filesystem", "volume_serial", "file_id"):
            val = data.get(str_field)
            if not isinstance(val, str) or not val:
                raise ValueError(f"FileIdentitySnapshot.{str_field} must be a non-empty string.")
        int_vals: Dict[str, int] = {}
        for int_field in (
            "creation_time_100ns",
            "last_write_time_100ns",
            "change_time_100ns",
            "size_bytes",
            "attributes",
            "link_count",
        ):
            val = data.get(int_field)
            if not isinstance(val, int) or isinstance(val, bool) or val < 0:
                raise ValueError(f"FileIdentitySnapshot.{int_field} must be a non-negative integer.")
            int_vals[int_field] = val
        comp = data.get("complete")
        if not isinstance(comp, bool):
            raise ValueError("FileIdentitySnapshot.complete must be a boolean.")
        reparse_tag = data.get("reparse_tag")
        if reparse_tag is not None and (not isinstance(reparse_tag, int) or isinstance(reparse_tag, bool)):
            raise ValueError("FileIdentitySnapshot.reparse_tag must be an integer or null.")
        final_path = data.get("final_path")
        if final_path is not None and not isinstance(final_path, str):
            raise ValueError("FileIdentitySnapshot.final_path must be a string or null.")
        inc_reason = data.get("incomplete_reason")
        if inc_reason is not None and not isinstance(inc_reason, str):
            raise ValueError("FileIdentitySnapshot.incomplete_reason must be a string or null.")
        tf_raw = data.get("tree_fingerprint")
        if tf_raw is not None and not isinstance(tf_raw, dict):
            raise ValueError("FileIdentitySnapshot.tree_fingerprint must be an object or null.")
        tf = TreeFingerprint.from_dict(tf_raw) if tf_raw is not None else None
        return cls(
            target_type=data["target_type"],
            filesystem=data["filesystem"],
            volume_serial=data["volume_serial"],
            file_id=data["file_id"],
            creation_time_100ns=int_vals["creation_time_100ns"],
            last_write_time_100ns=int_vals["last_write_time_100ns"],
            change_time_100ns=int_vals["change_time_100ns"],
            size_bytes=int_vals["size_bytes"],
            attributes=int_vals["attributes"],
            link_count=int_vals["link_count"],
            reparse_tag=reparse_tag,
            final_path=final_path,
            complete=comp,
            incomplete_reason=inc_reason,
            tree_fingerprint=tf,
        )


def _query_handle_info(path: str, include_paths: bool = True) -> Tuple[FileIdentitySnapshot, bool]:
    k32 = _win32_apis()
    flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
    handle = k32.CreateFileW(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None,
        OPEN_EXISTING,
        flags,
        None,
    )
    if handle == INVALID_HANDLE_VALUE or not handle:
        err = ctypes.get_last_error()
        raise FileIdentityError(f"CreateFileW failed for '{path}' (Win32 error {err})", None, None, err)
    try:
        basic = _FILE_BASIC_INFO()
        if not k32.GetFileInformationByHandleEx(handle, _FileBasicInfo, ctypes.byref(basic), ctypes.sizeof(basic)):
            err = ctypes.get_last_error()
            raise FileIdentityError(f"GetFileInformationByHandleEx(FileBasicInfo) failed for '{path}' ({err})", None, None, err)

        std = _FILE_STANDARD_INFO()
        if not k32.GetFileInformationByHandleEx(handle, _FileStandardInfo, ctypes.byref(std), ctypes.sizeof(std)):
            err = ctypes.get_last_error()
            raise FileIdentityError(f"GetFileInformationByHandleEx(FileStandardInfo) failed for '{path}' ({err})", None, None, err)

        tag = _FILE_ATTRIBUTE_TAG_INFO()
        if not k32.GetFileInformationByHandleEx(handle, _FileAttributeTagInfo, ctypes.byref(tag), ctypes.sizeof(tag)):
            err = ctypes.get_last_error()
            raise FileIdentityError(f"GetFileInformationByHandleEx(FileAttributeTagInfo) failed for '{path}' ({err})", None, None, err)

        fid = _FILE_ID_INFO()
        if not k32.GetFileInformationByHandleEx(handle, _FileIdInfo, ctypes.byref(fid), ctypes.sizeof(fid)):
            err = ctypes.get_last_error()
            raise FileIdentityError(f"GetFileInformationByHandleEx(FileIdInfo) failed for '{path}' ({err})", None, None, err)

        is_reparse = bool(tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
        reparse_tag = int(tag.ReparseTag) if is_reparse else None

        final_path = None
        fs_name = ""
        if include_paths:
            path_buf = ctypes.create_unicode_buffer(1024)
            n = k32.GetFinalPathNameByHandleW(handle, path_buf, 1024, 0)
            if n and n < 1024:
                final_path = _strip_extended_prefix(path_buf.value)
            elif n >= 1024:
                big_buf = ctypes.create_unicode_buffer(n + 2)
                if k32.GetFinalPathNameByHandleW(handle, big_buf, n + 2, 0):
                    final_path = _strip_extended_prefix(big_buf.value)

            fs_buf = ctypes.create_unicode_buffer(64)
            vol_ser_dw = wt.DWORD(0)
            if k32.GetVolumeInformationByHandleW(handle, None, 0, ctypes.byref(vol_ser_dw), None, None, fs_buf, 64):
                fs_name = fs_buf.value or ""

        target_type = "reparse" if is_reparse else ("directory" if std.Directory else "file")
        snap = FileIdentitySnapshot(
            target_type=target_type,
            filesystem=fs_name,
            volume_serial=f"{fid.VolumeSerialNumber:016x}",
            file_id=bytes(fid.FileId.Identifier).hex(),
            creation_time_100ns=int(basic.CreationTime),
            last_write_time_100ns=int(basic.LastWriteTime),
            change_time_100ns=int(basic.ChangeTime),
            size_bytes=int(std.EndOfFile),
            attributes=int(basic.FileAttributes),
            link_count=int(std.NumberOfLinks),
            reparse_tag=reparse_tag,
            final_path=final_path,
            complete=True,
        )
        return snap, bool(std.DeletePending)
    finally:
        k32.CloseHandle(handle)


def query_file_identity(path: str) -> FileIdentitySnapshot:
    """Queries full Win32 handle identity metadata without following reparse points."""
    snap, delete_pending = _query_handle_info(path, include_paths=True)
    if delete_pending:
        raise FileIdentityError(f"Target '{path}' has DeletePending=True.")
    return snap


def check_ancestor_reparse_chain(path: str) -> Optional[str]:
    """
    Walks target and every ancestor directory below drive root opening handles with
    FILE_FLAG_OPEN_REPARSE_POINT. Rejects any reparse point, junction, symlink, mount point,
    cloud placeholder, or final-path divergence.
    Returns None if chain is clean, or a string describing the security violation.
    """
    canon = canonicalize_path(path)
    if has_alternate_data_stream(canon):
        return f"SECURITY REFUSAL: Alternate data stream or device path forbidden: '{canon}'"

    drive, _ = os.path.splitdrive(canon)
    drive_root = f"{drive}\\" if drive else ""

    # Inspect ancestors from drive root child down to target
    curr = canon
    chain: List[str] = []
    while curr and curr.lower() != drive_root.lower():
        chain.append(curr)
        parent = os.path.dirname(curr)
        if parent == curr:
            break
        curr = parent

    for node in reversed(chain):
        try:
            info = query_file_identity(node)
        except OSError as exc:
            return f"VERIFY_FAILED: Unable to inspect path identity along ancestor '{node}': {exc}"

        if info.target_type == "reparse" or (info.attributes & FILE_ATTRIBUTE_REPARSE_POINT):
            return (
                f"SECURITY REFUSAL: Reparse point / junction / mount point detected at '{node}' "
                f"(tag={hex(info.reparse_tag) if info.reparse_tag is not None else 'unknown'})."
            )
        if is_cloud_placeholder_attributes(info.attributes, info.reparse_tag):
            return f"SECURITY REFUSAL: Cloud placeholder attribute detected at '{node}'."

        # Verify handle final path matches long resolved form (catches silent namespace redirects)
        if info.final_path:
            expected_long = resolve_windows_aliases(node)
            if info.final_path.lower() != expected_long.lower():
                return (
                    f"SECURITY REFUSAL: Handle final path '{info.final_path}' disagrees with "
                    f"resolved path '{expected_long}' for '{node}'."
                )

    return None


def _hash_entry_record(h: "hashlib._Hash", rel_path: str, snap: FileIdentitySnapshot) -> None:
    parts = [
        rel_path.replace("/", "\\").lower(),
        snap.target_type,
        snap.volume_serial,
        snap.file_id,
        str(snap.size_bytes),
        str(snap.creation_time_100ns),
        str(snap.last_write_time_100ns),
        str(snap.change_time_100ns),
        str(snap.attributes),
        str(snap.link_count),
        "" if snap.reparse_tag is None else str(snap.reparse_tag),
    ]
    line = "|".join(parts) + "\n"
    h.update(line.encode("utf-8", errors="surrogateescape"))


def compute_directory_fingerprint(
    root_path: str,
    max_entries: int = DEFAULT_MAX_TREE_ENTRIES,
    timeout_sec: float = DEFAULT_FINGERPRINT_TIMEOUT_SEC,
    on_entry_hook: Optional[Callable[[str, int], None]] = None,
) -> TreeFingerprint:
    """
    Computes deterministic streaming SHA-256 metadata fingerprint ('sha256-stat-tree-v1')
    without following reparse points or reading file contents.
    Marks complete=False (fail-closed) on access-denied, timeout, max_entries,
    nested reparse point, or unsafe multi-link hardlinked files.
    """
    start_mono = time.monotonic()
    canon_root = canonicalize_path(root_path)
    hasher = hashlib.sha256()

    try:
        root_snap = query_file_identity(canon_root)
    except OSError as exc:
        return TreeFingerprint(
            algorithm="sha256-stat-tree-v1",
            digest="",
            entry_count=0,
            total_bytes=0,
            complete=False,
            incomplete_reason=f"ROOT_IDENTITY_ERROR: {exc}",
        )

    if root_snap.target_type != "directory":
        return TreeFingerprint(
            algorithm="sha256-stat-tree-v1",
            digest="",
            entry_count=0,
            total_bytes=0,
            complete=False,
            incomplete_reason=f"ROOT_NOT_DIRECTORY: target_type={root_snap.target_type}",
            has_reparse_descendant=(root_snap.target_type == "reparse"),
        )

    _hash_entry_record(hasher, ".", root_snap)
    entry_count = 0
    total_bytes = 0
    root_vol = root_snap.volume_serial

    stack: List[Tuple[str, str]] = [(canon_root, "")]

    while stack:
        curr_dir, rel_dir = stack.pop()
        if (time.monotonic() - start_mono) > timeout_sec:
            return TreeFingerprint(
                algorithm="sha256-stat-tree-v1",
                digest=hasher.hexdigest(),
                entry_count=entry_count,
                total_bytes=total_bytes,
                complete=False,
                incomplete_reason=f"FINGERPRINT_TIMEOUT: Exceeded {timeout_sec}s limit.",
                truncated=True,
            )

        try:
            with os.scandir(curr_dir) as it:
                children = sorted(list(it), key=lambda e: (e.name.casefold(), e.name))
        except (OSError, PermissionError) as exc:
            return TreeFingerprint(
                algorithm="sha256-stat-tree-v1",
                digest=hasher.hexdigest(),
                entry_count=entry_count,
                total_bytes=total_bytes,
                complete=False,
                incomplete_reason=f"SCAN_ACCESS_DENIED: Cannot read directory '{curr_dir}': {exc}",
            )

        subdirs: List[Tuple[str, str]] = []
        for entry in children:
            if (time.monotonic() - start_mono) > timeout_sec:
                return TreeFingerprint(
                    algorithm="sha256-stat-tree-v1",
                    digest=hasher.hexdigest(),
                    entry_count=entry_count,
                    total_bytes=total_bytes,
                    complete=False,
                    incomplete_reason=f"FINGERPRINT_TIMEOUT: Exceeded {timeout_sec}s limit.",
                    truncated=True,
                )

            entry_count += 1
            if entry_count > max_entries:
                return TreeFingerprint(
                    algorithm="sha256-stat-tree-v1",
                    digest=hasher.hexdigest(),
                    entry_count=entry_count - 1,
                    total_bytes=total_bytes,
                    complete=False,
                    incomplete_reason=f"ENTRY_BUDGET_EXCEEDED: Tree exceeds {max_entries} entries.",
                    truncated=True,
                )

            rel_child = f"{rel_dir}\\{entry.name}" if rel_dir else entry.name
            child_path = entry.path

            if on_entry_hook is not None:
                on_entry_hook(child_path, entry_count)

            try:
                child_snap, del_pending = _query_handle_info(child_path, include_paths=False)
                if del_pending:
                    return TreeFingerprint(
                        algorithm="sha256-stat-tree-v1",
                        digest=hasher.hexdigest(),
                        entry_count=entry_count,
                        total_bytes=total_bytes,
                        complete=False,
                        incomplete_reason=f"ENTRY_DELETE_PENDING: '{child_path}'",
                    )
            except OSError as exc:
                return TreeFingerprint(
                    algorithm="sha256-stat-tree-v1",
                    digest=hasher.hexdigest(),
                    entry_count=entry_count,
                    total_bytes=total_bytes,
                    complete=False,
                    incomplete_reason=f"ENTRY_IDENTITY_ERROR: Cannot inspect '{child_path}': {exc}",
                )

            if child_snap.volume_serial != root_vol:
                return TreeFingerprint(
                    algorithm="sha256-stat-tree-v1",
                    digest=hasher.hexdigest(),
                    entry_count=entry_count,
                    total_bytes=total_bytes,
                    complete=False,
                    incomplete_reason=f"CROSS_VOLUME_BOUNDARY: '{child_path}' moved across volume serials.",
                )

            if child_snap.target_type == "reparse" or (child_snap.attributes & FILE_ATTRIBUTE_REPARSE_POINT):
                return TreeFingerprint(
                    algorithm="sha256-stat-tree-v1",
                    digest=hasher.hexdigest(),
                    entry_count=entry_count,
                    total_bytes=total_bytes,
                    complete=False,
                    incomplete_reason=f"NESTED_REPARSE_POINT: '{child_path}' is a junction/symlink/reparse point.",
                    has_reparse_descendant=True,
                )

            if is_cloud_placeholder_attributes(child_snap.attributes, child_snap.reparse_tag):
                return TreeFingerprint(
                    algorithm="sha256-stat-tree-v1",
                    digest=hasher.hexdigest(),
                    entry_count=entry_count,
                    total_bytes=total_bytes,
                    complete=False,
                    incomplete_reason=f"CLOUD_PLACEHOLDER_DESCENDANT: '{child_path}'",
                )

            if child_snap.target_type == "file" and child_snap.link_count > 1:
                return TreeFingerprint(
                    algorithm="sha256-stat-tree-v1",
                    digest=hasher.hexdigest(),
                    entry_count=entry_count,
                    total_bytes=total_bytes,
                    complete=False,
                    incomplete_reason=f"HARDLINK_DESCENDANT: '{child_path}' has {child_snap.link_count} hard links.",
                    has_hardlinked_descendant=True,
                )

            if child_snap.target_type == "file":
                total_bytes += child_snap.size_bytes
            else:
                subdirs.append((child_path, rel_child))

            _hash_entry_record(hasher, rel_child, child_snap)

        # Push in reverse order so depth-first order visits subdirs in ascending sorted order
        for sd in reversed(subdirs):
            stack.append(sd)

    return TreeFingerprint(
        algorithm="sha256-stat-tree-v1",
        digest=hasher.hexdigest(),
        entry_count=entry_count,
        total_bytes=total_bytes,
        complete=True,
    )


def capture_target_snapshot(
    path: str,
    max_entries: int = DEFAULT_MAX_TREE_ENTRIES,
    timeout_sec: float = DEFAULT_FINGERPRINT_TIMEOUT_SEC,
) -> FileIdentitySnapshot:
    """
    Captures complete v3 filesystem snapshot for a file or directory target.
    Marks snapshot complete=False if volume/NTFS/reparse/hardlink/budget checks fail.
    """
    canon = canonicalize_path(path)

    fs_err = validate_ntfs_destructive_target(canon)
    if fs_err:
        return FileIdentitySnapshot(
            target_type="unknown",
            filesystem="UNSUPPORTED",
            volume_serial="",
            file_id="",
            creation_time_100ns=0,
            last_write_time_100ns=0,
            change_time_100ns=0,
            size_bytes=0,
            attributes=0,
            link_count=0,
            complete=False,
            incomplete_reason=fs_err,
        )

    chain_err = check_ancestor_reparse_chain(canon)
    if chain_err:
        return FileIdentitySnapshot(
            target_type="reparse",
            filesystem="NTFS",
            volume_serial="",
            file_id="",
            creation_time_100ns=0,
            last_write_time_100ns=0,
            change_time_100ns=0,
            size_bytes=0,
            attributes=0,
            link_count=0,
            complete=False,
            incomplete_reason=chain_err,
        )

    try:
        base = query_file_identity(canon)
    except OSError as exc:
        return FileIdentitySnapshot(
            target_type="unknown",
            filesystem="UNKNOWN",
            volume_serial="",
            file_id="",
            creation_time_100ns=0,
            last_write_time_100ns=0,
            change_time_100ns=0,
            size_bytes=0,
            attributes=0,
            link_count=0,
            complete=False,
            incomplete_reason=f"IDENTITY_QUERY_FAILED: {exc}",
        )

    if base.filesystem.upper() != "NTFS":
        return FileIdentitySnapshot(
            target_type=base.target_type,
            filesystem=base.filesystem,
            volume_serial=base.volume_serial,
            file_id=base.file_id,
            creation_time_100ns=base.creation_time_100ns,
            last_write_time_100ns=base.last_write_time_100ns,
            change_time_100ns=base.change_time_100ns,
            size_bytes=base.size_bytes,
            attributes=base.attributes,
            link_count=base.link_count,
            reparse_tag=base.reparse_tag,
            final_path=base.final_path,
            complete=False,
            incomplete_reason=f"UNSUPPORTED_FILESYSTEM: '{base.filesystem}'",
        )

    if base.target_type == "file" and base.link_count > 1:
        return FileIdentitySnapshot(
            target_type=base.target_type,
            filesystem=base.filesystem,
            volume_serial=base.volume_serial,
            file_id=base.file_id,
            creation_time_100ns=base.creation_time_100ns,
            last_write_time_100ns=base.last_write_time_100ns,
            change_time_100ns=base.change_time_100ns,
            size_bytes=base.size_bytes,
            attributes=base.attributes,
            link_count=base.link_count,
            reparse_tag=base.reparse_tag,
            final_path=base.final_path,
            complete=False,
            incomplete_reason=f"UNSAFE_HARDLINK: Regular file has {base.link_count} hard links.",
        )

    tree_fp = None
    if base.target_type == "directory":
        tree_fp = compute_directory_fingerprint(canon, max_entries=max_entries, timeout_sec=timeout_sec)
        if not tree_fp.complete:
            return FileIdentitySnapshot(
                target_type=base.target_type,
                filesystem=base.filesystem,
                volume_serial=base.volume_serial,
                file_id=base.file_id,
                creation_time_100ns=base.creation_time_100ns,
                last_write_time_100ns=base.last_write_time_100ns,
                change_time_100ns=base.change_time_100ns,
                size_bytes=base.size_bytes,
                attributes=base.attributes,
                link_count=base.link_count,
                reparse_tag=base.reparse_tag,
                final_path=base.final_path,
                complete=False,
                incomplete_reason=tree_fp.incomplete_reason,
                tree_fingerprint=tree_fp,
            )

    return FileIdentitySnapshot(
        target_type=base.target_type,
        filesystem=base.filesystem,
        volume_serial=base.volume_serial,
        file_id=base.file_id,
        creation_time_100ns=base.creation_time_100ns,
        last_write_time_100ns=base.last_write_time_100ns,
        change_time_100ns=base.change_time_100ns,
        size_bytes=base.size_bytes,
        attributes=base.attributes,
        link_count=base.link_count,
        reparse_tag=base.reparse_tag,
        final_path=base.final_path,
        complete=True,
        tree_fingerprint=tree_fp,
    )


def verify_target_snapshot(
    path: str,
    expected: Optional[FileIdentitySnapshot],
    max_entries: int = DEFAULT_MAX_TREE_ENTRIES,
    timeout_sec: float = DEFAULT_FINGERPRINT_TIMEOUT_SEC,
) -> Optional[str]:
    """
    Strictly validates current filesystem state against `expected` v3 snapshot.
    Zero tolerance for timestamp/size/File ID drift, ancestor reparse injection,
    incomplete snapshots, hardlinks, or tree modifications.
    """
    if expected is None:
        return "VERIFY_FAILED: Missing required v3 filesystem snapshot."

    if not expected.complete:
        return f"INCOMPLETE_SNAPSHOT: {expected.incomplete_reason or 'Snapshot marked incomplete'}"

    if expected.filesystem.upper() != "NTFS" or not expected.volume_serial or not expected.file_id:
        return "VERIFY_FAILED: Snapshot lacks valid NTFS identity fields."

    canon = canonicalize_path(path)
    fs_err = validate_ntfs_destructive_target(canon)
    if fs_err:
        return fs_err

    chain_err = check_ancestor_reparse_chain(canon)
    if chain_err:
        return chain_err

    try:
        curr = query_file_identity(canon)
    except OSError as exc:
        return f"VERIFY_FAILED: Unable to verify current filesystem identity ({exc})."

    if curr.filesystem.upper() != "NTFS":
        return f"SECURITY REFUSAL: Current filesystem '{curr.filesystem}' is not NTFS."

    if curr.volume_serial != expected.volume_serial:
        return (
            f"STALE_PLAN: Volume serial changed from '{expected.volume_serial}' to '{curr.volume_serial}'."
        )

    if curr.file_id != expected.file_id:
        return (
            f"STALE_PLAN: NTFS File ID changed from '{expected.file_id}' to '{curr.file_id}' "
            f"(target replaced or recreated at same path)."
        )

    if curr.target_type != expected.target_type:
        return f"STALE_PLAN: Target kind changed from '{expected.target_type}' to '{curr.target_type}'."

    if curr.creation_time_100ns != expected.creation_time_100ns:
        return "STALE_PLAN: CreationTime (100ns integer) changed since plan creation."

    if curr.target_type == "file":
        if curr.last_write_time_100ns != expected.last_write_time_100ns:
            return "STALE_PLAN: File LastWriteTime (100ns integer) changed since plan creation."
        if curr.change_time_100ns != expected.change_time_100ns:
            return "STALE_PLAN: File ChangeTime (100ns integer) changed since plan creation."
        if curr.size_bytes != expected.size_bytes:
            return (
                f"STALE_PLAN: File size changed from {expected.size_bytes} to {curr.size_bytes} bytes."
            )
        if curr.link_count > 1:
            return f"SECURITY REFUSAL: Hard-linked file detected (link_count={curr.link_count})."

    if curr.attributes != expected.attributes or curr.reparse_tag != expected.reparse_tag:
        return "STALE_PLAN: File attributes or reparse tag changed since plan creation."

    if curr.target_type == "directory":
        exp_fp = expected.tree_fingerprint
        if exp_fp is None or not exp_fp.complete:
            return "VERIFY_FAILED: Directory snapshot lacks a complete tree fingerprint."

        curr_fp = compute_directory_fingerprint(canon, max_entries=max_entries, timeout_sec=timeout_sec)
        if not curr_fp.complete:
            return f"VERIFY_FAILED: Directory fingerprint incomplete ({curr_fp.incomplete_reason})."

        if (
            curr_fp.digest != exp_fp.digest
            or curr_fp.entry_count != exp_fp.entry_count
            or curr_fp.total_bytes != exp_fp.total_bytes
        ):
            return (
                f"STALE_PLAN: Directory stat-tree fingerprint mismatch "
                f"(expected {exp_fp.digest[:12]} / {exp_fp.entry_count} entries, "
                f"got {curr_fp.digest[:12]} / {curr_fp.entry_count} entries)."
            )

    return None
