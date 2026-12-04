"""
Windows filesystem scope and safety primitives.
Enforces local fixed NTFS scope for destructive operations and rejects ADS,
UNC shares, cloud placeholders, and non-NTFS volumes.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import sys
from typing import Any, Dict, Optional

from ...path_policy import canonicalize_path, is_network_share

DRIVE_UNKNOWN = 0
DRIVE_NO_ROOT_DIR = 1
DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
DRIVE_REMOTE = 4
DRIVE_CDROM = 5
DRIVE_RAMDISK = 6

FILE_ATTRIBUTE_READONLY = 0x00000001
FILE_ATTRIBUTE_HIDDEN = 0x00000002
FILE_ATTRIBUTE_SYSTEM = 0x00000004
FILE_ATTRIBUTE_DIRECTORY = 0x00000010
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_PINNED = 0x00080000
FILE_ATTRIBUTE_UNPINNED = 0x00100000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000

CLOUD_REPARSE_TAGS = frozenset({
    0x9000001A,  # IO_REPARSE_TAG_CLOUD
    0x9000101A,  # IO_REPARSE_TAG_CLOUD_1
    0x9000201A,  # IO_REPARSE_TAG_CLOUD_2
    0x9000301A,  # IO_REPARSE_TAG_CLOUD_3
    0x9000401A,  # IO_REPARSE_TAG_CLOUD_4
    0x9000501A,  # IO_REPARSE_TAG_CLOUD_5
    0x9000601A,  # IO_REPARSE_TAG_CLOUD_6
    0x9000701A,  # IO_REPARSE_TAG_CLOUD_7
    0x9000801A,  # IO_REPARSE_TAG_CLOUD_8
    0x9000901A,  # IO_REPARSE_TAG_CLOUD_9
    0x9000A01A,  # IO_REPARSE_TAG_CLOUD_A
    0x9000B01A,  # IO_REPARSE_TAG_CLOUD_B
    0x9000C01A,  # IO_REPARSE_TAG_CLOUD_C
    0x9000D01A,  # IO_REPARSE_TAG_CLOUD_D
    0x9000E01A,  # IO_REPARSE_TAG_CLOUD_E
    0x9000F01A,  # IO_REPARSE_TAG_CLOUD_F
    0x80000018,  # IO_REPARSE_TAG_ONEDRIVE
})


def has_alternate_data_stream(raw_path: str) -> bool:
    """
    Detects NTFS Alternate Data Streams (ADS) such as 'file.txt:hidden' or 'dir\\file.txt:Zone.Identifier:$DATA',
    as well as device namespace prefixes like '\\\\.\\' or '\\\\?\\'.
    """
    if not raw_path or not isinstance(raw_path, str):
        return False
    cleaned = raw_path.strip().replace("/", "\\")
    if cleaned.startswith("\\\\.\\") or cleaned.startswith("\\\\?\\"):
        return True
    drive, rest = os.path.splitdrive(cleaned)
    return ":" in rest


def is_cloud_placeholder_attributes(attributes: int, reparse_tag: Optional[int] = None) -> bool:
    """Returns True if Windows file attributes or reparse tag indicate a cloud placeholder."""
    if attributes & (
        FILE_ATTRIBUTE_OFFLINE
        | FILE_ATTRIBUTE_RECALL_ON_OPEN
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
    ):
        return True
    if reparse_tag is not None:
        tag_u32 = reparse_tag & 0xFFFFFFFF
        if tag_u32 in CLOUD_REPARSE_TAGS or (tag_u32 & 0xF000FFFF) == 0x9000001A:
            return True
    return False


def get_volume_info_for_path(path: str) -> Dict[str, Any]:
    """
    Queries Windows volume mount point, GUID, drive type, filesystem name, and volume serial.
    Fail-closed on non-Windows or inaccessible volumes.
    """
    canon = canonicalize_path(path)
    drive, _ = os.path.splitdrive(canon)
    drive_root = f"{drive}\\" if drive else ""

    if sys.platform != "win32" or not hasattr(ctypes, "windll"):
        return {
            "drive_root": drive_root,
            "mount_point": drive_root,
            "volume_guid": None,
            "drive_type": DRIVE_UNKNOWN,
            "filesystem": None,
            "volume_serial": None,
            "is_fixed": False,
            "is_ntfs": False,
        }

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.GetVolumePathNameW.restype = wt.BOOL
    k32.GetVolumePathNameW.argtypes = [wt.LPCWSTR, wt.LPWSTR, wt.DWORD]
    k32.GetVolumeNameForVolumeMountPointW.restype = wt.BOOL
    k32.GetVolumeNameForVolumeMountPointW.argtypes = [wt.LPCWSTR, wt.LPWSTR, wt.DWORD]
    k32.GetDriveTypeW.restype = wt.UINT
    k32.GetDriveTypeW.argtypes = [wt.LPCWSTR]
    k32.GetVolumeInformationW.restype = wt.BOOL
    k32.GetVolumeInformationW.argtypes = [
        wt.LPCWSTR,
        wt.LPWSTR,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(wt.DWORD),
        wt.LPWSTR,
        wt.DWORD,
    ]

    mount_buf = ctypes.create_unicode_buffer(520)
    if k32.GetVolumePathNameW(canon, mount_buf, 520) and mount_buf.value:
        mount_point = mount_buf.value
    else:
        mount_point = drive_root

    drive_type = int(k32.GetDriveTypeW(mount_point)) if mount_point else DRIVE_UNKNOWN

    guid = None
    if mount_point:
        vol_buf = ctypes.create_unicode_buffer(260)
        if k32.GetVolumeNameForVolumeMountPointW(mount_point, vol_buf, 260) and vol_buf.value:
            raw_vol = vol_buf.value.rstrip("\\")
            if "Volume{" in raw_vol:
                guid = "{" + raw_vol.split("Volume{", 1)[1]

    fs_buf = ctypes.create_unicode_buffer(64)
    serial = wt.DWORD(0)
    filesystem = None
    volume_serial = None
    if mount_point and k32.GetVolumeInformationW(
        mount_point, None, 0, ctypes.byref(serial), None, None, fs_buf, 64
    ):
        filesystem = fs_buf.value or None
        volume_serial = f"{serial.value:08x}"

    return {
        "drive_root": drive_root,
        "mount_point": mount_point,
        "volume_guid": guid,
        "drive_type": drive_type,
        "filesystem": filesystem,
        "volume_serial": volume_serial,
        "is_fixed": drive_type == DRIVE_FIXED,
        "is_ntfs": (filesystem or "").upper() == "NTFS",
    }


def validate_ntfs_destructive_target(path: str) -> Optional[str]:
    """
    Validates that `path` is within local fixed NTFS scope (v2.6.0 requirement) and has no ADS or UNC form.
    Returns None when valid, or an error string describing the security refusal.
    """
    if has_alternate_data_stream(path):
        return f"SECURITY REFUSAL: Alternate Data Stream or device namespace path is unsupported: '{path}'"

    if is_network_share(path):
        return f"SECURITY REFUSAL: Network/UNC share paths are outside supported local NTFS scope: '{path}'"

    vol = get_volume_info_for_path(path)
    if not vol.get("is_fixed"):
        return (
            f"SECURITY REFUSAL: Volume '{vol.get('mount_point')}' (drive_type={vol.get('drive_type')}) "
            f"is not a local fixed drive."
        )
    if not vol.get("is_ntfs"):
        return (
            f"SECURITY REFUSAL: Filesystem '{vol.get('filesystem') or 'UNKNOWN'}' on '{vol.get('mount_point')}' "
            f"is unsupported for destructive cleanup (local fixed NTFS only in v2.6.0)."
        )
    return None
