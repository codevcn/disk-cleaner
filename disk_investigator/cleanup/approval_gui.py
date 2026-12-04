"""
Native Windows Human Approval Gate (Tkinter Confirmation Dialog).
No production bypass via stdin, CLI flags, env vars, or test providers.
Stdout must remain clean for JSON output.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import sys
import time
import unicodedata
from typing import Iterable, Optional

from .execution_contract import ApprovalGrant, ApprovalItemSummary, ApprovalRequest

APPROVAL_TTL_SECONDS = 300.0
DIALOG_TITLE = "Disk Investigator - Cleanup Authorization"


def sanitize_display_text(value: str) -> str:
    """
    Sanitizes paths and labels rendered in the GUI so control or bidi characters
    cannot disguise targets or forge multi-line prompts (D09).
    """
    if not isinstance(value, str):
        value = str(value)
    cleaned_chars = []
    for ch in value:
        code = ord(ch)
        cat = unicodedata.category(ch)
        # Replace ASCII/C1 control chars, newlines, tabs, and bidi/format chars cleanly
        if code < 32 or code == 127 or (0x7F <= code <= 0x9F) or cat in ("Cc", "Cf"):
            cleaned_chars.append(f"\\x{code:02x}" if code < 256 else f"\\u{code:04x}")
        else:
            cleaned_chars.append(ch)
    return "".join(cleaned_chars)


def compute_selection_hash(
    plan_id: str,
    plan_hash: str,
    items: Iterable[ApprovalItemSummary],
) -> str:
    """Computes cryptographic binding over selected plan_id, plan_hash, and item details."""
    payload = {
        "plan_id": plan_id,
        "plan_hash": plan_hash,
        "items": [
            {
                "item_id": i.item_id,
                "path": i.path,
                "action_type": i.action_type,
                "expected_kind": i.expected_kind,
                "estimated_bytes": i.estimated_bytes,
                "irreversible": i.irreversible,
                "owner_app": i.owner_app,
            }
            for i in sorted(items, key=lambda x: x.item_id)
        ],
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def verify_approval_grant(
    grant: Optional[ApprovalGrant],
    request: ApprovalRequest,
    now_mono: Optional[float] = None,
) -> Optional[str]:
    """
    Validates an ApprovalGrant against its exact ApprovalRequest.
    Returns None if valid, or a denial reason string if invalid/expired/mismatched.
    """
    if grant is None:
        return "APPROVAL_DENIED: Human approval was declined, closed, or unavailable."
    if grant.decision != "APPROVED":
        return f"APPROVAL_DENIED: Invalid approval decision '{grant.decision}'."
    if not hmac.compare_digest(grant.plan_id, request.plan_id):
        return "APPROVAL_MISMATCH: Grant plan_id does not match."
    if not hmac.compare_digest(grant.plan_hash, request.plan_hash):
        return "APPROVAL_MISMATCH: Grant plan_hash does not match verified plan."
    if not hmac.compare_digest(grant.selection_hash, request.selection_hash):
        return "APPROVAL_MISMATCH: Grant selection_hash does not match exact selected items."
    if not hmac.compare_digest(grant.session_nonce, request.session_nonce):
        return "APPROVAL_MISMATCH: Grant session_nonce does not match current invocation."
    if grant.selected_item_ids != request.selected_item_ids:
        return "APPROVAL_MISMATCH: Selected item_ids differ from approved selection."

    curr = time.monotonic() if now_mono is None else now_mono
    if curr > grant.expires_at_mono or curr > request.expires_at_mono:
        return "APPROVAL_EXPIRED: Human approval grant has expired."
    if grant.approved_at_mono < request.created_at_mono:
        return "APPROVAL_INVALID: Approval timestamp predates request creation."
    if (grant.expires_at_mono - grant.approved_at_mono) > (APPROVAL_TTL_SECONDS + 0.001):
        return "APPROVAL_INVALID: Approval lifetime exceeds permitted TTL."
    return None


def is_interactive_windows_desktop() -> bool:
    """
    Checks whether current process is connected to an interactive Windows window station (desktop).
    Fail-closed: headless/service sessions return False.
    """
    if sys.platform != "win32" or not hasattr(ctypes, "windll"):
        return False
    try:
        import ctypes.wintypes as wt
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.GetProcessWindowStation.restype = wt.HANDLE
        user32.GetProcessWindowStation.argtypes = []
        h_winsta = user32.GetProcessWindowStation()
        if not h_winsta:
            return False

        class USEROBJECTFLAGS(ctypes.Structure):
            _fields_ = [
                ("fInherit", ctypes.c_int),
                ("fReserved", ctypes.c_int),
                ("dwFlags", ctypes.c_uint32),
            ]

        UOI_FLAGS = 1
        WSF_VISIBLE = 0x0001
        user32.GetUserObjectInformationW.restype = wt.BOOL
        user32.GetUserObjectInformationW.argtypes = [
            wt.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wt.DWORD,
            ctypes.POINTER(wt.DWORD),
        ]
        flags = USEROBJECTFLAGS()
        needed = wt.DWORD(0)
        ok = user32.GetUserObjectInformationW(
            h_winsta, UOI_FLAGS, ctypes.byref(flags), ctypes.sizeof(flags), ctypes.byref(needed)
        )
        if not ok:
            return False
        return bool(flags.dwFlags & WSF_VISIBLE)
    except Exception:
        return False


class NativeApprovalProvider:
    """
    Production human authorization dialog rendered via Tkinter on Windows interactive desktop.
    - Ignores stdin completely.
    - Never writes anything to stdout.
    - Defaults focus to Cancel; Enter does not accidentally approve.
    - Closing window, GUI error, headless session, or timeout strictly denies execution.
    """

    def __init__(self, timeout_seconds: float = APPROVAL_TTL_SECONDS):
        self.timeout_seconds = max(1.0, float(timeout_seconds))

    def request_approval(self, request: ApprovalRequest) -> Optional[ApprovalGrant]:
        if sys.platform == "win32" and not is_interactive_windows_desktop():
            return None

        try:
            import tkinter as tk
            from tkinter import ttk
        except Exception:
            return None

        approved = False
        try:
            root = tk.Tk()
        except Exception:
            return None

        try:
            root.title(DIALOG_TITLE)
            root.geometry("760x520")
            root.minsize(640, 420)
            root.attributes("-topmost", True)

            container = ttk.Frame(root, padding=14)
            container.pack(fill="both", expand=True)

            ttk.Label(
                container,
                text="Disk Investigator — Cleanup Authorization Required",
                font=("Segoe UI", 12, "bold"),
            ).pack(anchor="w")

            total_mb = request.total_estimated_bytes / (1024 * 1024)
            summary_txt = (
                f"Plan ID: {sanitize_display_text(request.plan_id)}  |  "
                f"Items: {len(request.items)}  |  "
                f"Estimated total: {total_mb:.2f} MB ({request.total_estimated_bytes:,} bytes)"
            )
            ttk.Label(container, text=summary_txt).pack(anchor="w", pady=(4, 6))

            if request.has_irreversible_actions:
                warn_lbl = tk.Label(
                    container,
                    text=(
                        "WARNING: This selection includes IRREVERSIBLE permanent cache purge CLI actions. "
                        "Those items cannot be restored from the Windows Recycle Bin."
                    ),
                    fg="#8b0000",
                    bg="#fff0f0",
                    padx=8,
                    pady=6,
                    wraplength=710,
                    justify="left",
                    relief="solid",
                    borderwidth=1,
                )
                warn_lbl.pack(fill="x", pady=(0, 8))

            ttk.Label(
                container,
                text=(
                    "Recycled targets move to Windows Recycle Bin and continue occupying disk space until emptied.\n"
                    "Verify the exact full target paths below before clicking 'Approve & Execute'."
                ),
            ).pack(anchor="w", pady=(0, 6))

            # Scrollable full-path list of verified targets
            list_frame = ttk.Frame(container)
            list_frame.pack(fill="both", expand=True, pady=(0, 10))

            text_widget = tk.Text(
                list_frame,
                wrap="none",
                height=14,
                font=("Consolas", 9),
                relief="solid",
                borderwidth=1,
            )
            yscroll = ttk.Scrollbar(list_frame, orient="vertical", command=text_widget.yview)
            xscroll = ttk.Scrollbar(list_frame, orient="horizontal", command=text_widget.xview)
            text_widget.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)

            yscroll.pack(side="right", fill="y")
            xscroll.pack(side="bottom", fill="x")
            text_widget.pack(side="left", fill="both", expand=True)

            text_widget.tag_configure("irrev", foreground="#a00000", font=("Consolas", 9, "bold"))
            text_widget.tag_configure("recycle", foreground="#0b5394")

            for itm in request.items:
                mode_label = (
                    "IRREVERSIBLE PERMANENT PURGE" if itm.irreversible else "WINDOWS RECYCLE BIN"
                )
                mb = itm.estimated_bytes / (1024 * 1024)
                line = (
                    f"[#{itm.item_id}] [{mode_label}] ({itm.expected_kind}, {mb:.2f} MB / {itm.estimated_bytes:,} B) "
                    f"action={sanitize_display_text(itm.action_type)}\n"
                    f"    Path: {sanitize_display_text(itm.path)}\n\n"
                )
                tag = "irrev" if itm.irreversible else "recycle"
                text_widget.insert("end", line, tag)

            text_widget.configure(state="disabled")

            def do_cancel(_event=None):
                nonlocal approved
                approved = False
                root.destroy()

            def do_approve():
                nonlocal approved
                approved = True
                root.destroy()

            btn_bar = ttk.Frame(container)
            btn_bar.pack(fill="x", side="bottom")

            cancel_btn = ttk.Button(btn_bar, text="Cancel (Safe Default)", command=do_cancel)
            cancel_btn.pack(side="right", padx=(6, 0))

            approve_btn = ttk.Button(btn_bar, text="Approve & Execute", command=do_approve)
            approve_btn.pack(side="right")

            # D09 GUI safety invariants:
            # - Cancel gets initial focus
            # - Window close or Escape denies
            # - Timeout strictly denies
            # - Pressing Enter outside focused Approve button does NOT approve
            cancel_btn.focus_set()
            root.protocol("WM_DELETE_WINDOW", do_cancel)
            root.bind("<Escape>", do_cancel)

            def on_return(_event):
                if root.focus_get() is approve_btn:
                    do_approve()
                return "break"

            root.bind("<Return>", on_return)

            remaining_ms = max(
                1000,
                int(min(self.timeout_seconds, max(1.0, request.expires_at_mono - time.monotonic())) * 1000),
            )
            root.after(remaining_ms, do_cancel)
            root.mainloop()
        except Exception:
            try:
                root.destroy()
            except Exception:
                pass
            return None

        if not approved:
            return None

        now_m = time.monotonic()
        if now_m > request.expires_at_mono:
            return None

        return ApprovalGrant(
            plan_id=request.plan_id,
            plan_hash=request.plan_hash,
            selected_item_ids=request.selected_item_ids,
            selection_hash=request.selection_hash,
            session_nonce=request.session_nonce,
            approved_at_mono=now_m,
            expires_at_mono=min(request.expires_at_mono, now_m + APPROVAL_TTL_SECONDS),
            decision="APPROVED",
        )
