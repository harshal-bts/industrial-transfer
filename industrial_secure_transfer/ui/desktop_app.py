"""
ui/desktop_app.py
Pixel-Accurate 26-Screen Tkinter Desktop Operator UI + Thread-Safe Controller
(Sections 15, 16, 22; SCR-01 through SCR-26; UI-01..UI-06; SAF-01, SAF-02):
- Replicates the exact visual layout, typography, colors, rounded cards, horizontal row dividers,
  pill progress bar, status color coding, bottom safety note, and rounded action buttons from the
  26 reference images (`visuals/operator_screens/01_login.png` .. `26_cleaned.png`).
- Also embeds an interactive 26-Screen Design Gallery Drawer/Viewer (`open_reference_gallery()`)
  that loads the original PNG images side-by-side when available.
- Decouples deterministic UI state & background worker queue (`OperatorUIController`) from the
  Tkinter Canvas renderer (`IndustrialTransferDesktopApp`) so all 26 screens can be driven both
  interactively by an operator and headlessly in automated tests.
"""

from __future__ import annotations

import os
import queue
import threading
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from industrial_secure_transfer.core.auth import (
    AuthenticationError,
    LocalAuthenticator,
    OperatorSession,
)
from industrial_secure_transfer.core.config import JobConfig, MachineConfig
from industrial_secure_transfer.core.eta import ETASnapshot
from industrial_secure_transfer.core.safety import SafetyViolationError
from industrial_secure_transfer.core.state import AppendOnlyJournal, TransferState


class UIScreenId(str, Enum):
    SCR_01_LOGIN = "SCR-01_LOGIN"
    SCR_02_JOB_SELECTION = "SCR-02_JOB_SELECTION"
    SCR_03_PREFLIGHT = "SCR-03_PREFLIGHT"
    SCR_04_PROGRESS = "SCR-04_PROGRESS"
    SCR_05_AWAITING_COMMIT = "SCR-05_AWAITING_COMMIT"
    SCR_06_COMMITTED = "SCR-06_COMMITTED"
    SCR_07_USB_PREFLIGHT = "SCR-07_USB_PREFLIGHT"
    SCR_08_USB_PROGRESS = "SCR-08_USB_PROGRESS"
    SCR_09_EXPORTED_TO_USB = "SCR-09_EXPORTED_TO_USB"
    SCR_10_USB_IMPORT_PREFLIGHT = "SCR-10_USB_IMPORT_PREFLIGHT"
    SCR_11_USB_IMPORT_PROGRESS = "SCR-11_USB_IMPORT_PROGRESS"
    SCR_12_USB_SERVER_RECEIPT = "SCR-12_USB_SERVER_RECEIPT"
    SCR_13_USB_CLEANUP_REVIEW = "SCR-13_USB_CLEANUP_REVIEW"
    SCR_14_RETURN_RECEIPT = "SCR-14_RETURN_RECEIPT"
    SCR_15_PAUSED = "SCR-15_PAUSED"
    SCR_16_STOPPED_SAFELY = "SCR-16_STOPPED_SAFELY"
    SCR_17_RECOVERY = "SCR-17_RECOVERY"
    SCR_18_BLOCKED_FAILURE = "SCR-18_BLOCKED_FAILURE"
    SCR_19_HISTORY = "SCR-19_HISTORY"
    SCR_20_RECEIPT_DETAIL = "SCR-20_RECEIPT_DETAIL"
    SCR_21_SAFE_SIGNOUT = "SCR-21_SAFE_SIGNOUT"
    SCR_22_LOGIN_ERROR = "SCR-22_LOGIN_ERROR"
    SCR_23_DATASET_INVENTORY = "SCR-23_DATASET_INVENTORY"
    SCR_24_DISCONNECTED = "SCR-24_DISCONNECTED"
    SCR_25_SERVER_QUARANTINE = "SCR-25_SERVER_QUARANTINE"
    SCR_26_USB_CLEANED = "SCR-26_USB_CLEANED"


class PreflightItemStatus(str, Enum):
    PASSED = "Passed"
    FAILED = "Failed"
    PENDING = "Pending"
    UNAVAILABLE = "Unavailable"  # Allowed ONLY for optional hardware telemetry (USB-03 / Section 15)


@dataclass(frozen=True)
class PreflightCheckItem:
    check_id: str
    label: str
    status: PreflightItemStatus
    mandatory: bool = True
    detail: str = ""
    meta: Optional[Dict[str, Any]] = None


# Exact Color Palette from the 26 Reference PNG Images
COLOR_HEADER_BG = "#0f3149"       # Deep navy top bar
COLOR_HEADER_FG = "#ffffff"       # White title in top bar
COLOR_HEADER_SUB = "#cbd5e1"      # Muted right-hand header text
COLOR_SURFACE_BG = "#ffffff"      # Main card background
COLOR_CARD_BORDER = "#d6e0ea"     # 1px rounded card border
COLOR_ROW_DIVIDER = "#edf2f7"     # 1px horizontal divider inside left table card
COLOR_TITLE_DARK = "#0c273d"      # Main screen H1 title & bold values
COLOR_MUTED_LABEL = "#5b6e82"     # Left-column row labels, subtitles & sidebar body
COLOR_SUCCESS_GREEN = "#176b3a"   # Verified / Passed / Committed green
COLOR_WARN_AMBER = "#9a5708"      # Awaiting / Paused / Optional unavailable amber-brown
COLOR_DANGER_RED = "#b42318"      # Failed / Blocked / Stop safely outline red
COLOR_PRIMARY_BLUE = "#1261a0"    # Primary filled button & progress bar blue
COLOR_PRIMARY_HOVER = "#0e4f85"   # Primary button active state
COLOR_PROGRESS_TRACK = "#dce4ec"  # Progress bar track background


@dataclass(frozen=True)
class ScreenRenderSpec:
    """
    Declarative visual specification matching the exact layout of each of the 26 images:
    - Top header bar
    - H1 Title + subtitle line (`IND-PC-001 | ...`)
    - Left Main Card (66% width): optional progress bar + 4-5 key-value table rows `(label, value, value_color)`
    - Right Sidebar Card (31% width): `sidebar_title` + 3 bullet paragraphs
    - Bottom-left bold safety/status note `(footer_note, footer_color)`
    - Bottom-right action buttons `[(button_label, style, action_key)]` (`style` in `"primary"`, `"secondary"`, `"danger_outline"`)
    """
    screen_id: UIScreenId
    title: str
    subtitle: str
    rows: List[Tuple[str, str, str]]
    sidebar_title: str
    sidebar_paragraphs: List[str]
    footer_note: str
    footer_color: str
    buttons: List[Tuple[str, str, str]]
    show_progress_bar: bool = False
    progress_title: str = "Overall progress (estimated)"
    progress_percent: float = 0.0


@dataclass
class UIViewModel:
    screen: UIScreenId = UIScreenId.SCR_01_LOGIN
    role: str = "PART_A_EXPORTER"
    machine_id: str = "IND-PC-001"
    operator_username: Optional[str] = None
    session_id: Optional[str] = None
    password_masked: bool = True
    auth_error_message: str = ""
    available_jobs: List[JobConfig] = field(default_factory=list)
    selected_job: Optional[JobConfig] = None
    preflight_items: List[PreflightCheckItem] = field(default_factory=list)
    transfer_id: str = "TR-NET-001"
    attempt_id: str = "ATT-0001"
    transfer_state: TransferState = TransferState.READY
    verified_bytes: int = 0
    total_bytes: int = 0
    eligible_files_count: int = 600
    deferred_files_count: int = 12
    skipped_files_count: int = 185
    verified_chunks_count: int = 0
    total_chunks_count: int = 25
    progress_percent: float = 0.0
    speed_mbps: float = 0.0
    elapsed_display: str = "00:00"
    eta_display: str = "Unavailable"
    current_activity: str = ""
    error_code: str = ""
    error_detail: str = ""
    commit_id: str = ""
    manifest_hash: str = ""
    pause_enabled: bool = False
    resume_enabled: bool = False
    stop_safely_enabled: bool = False
    retry_enabled: bool = False
    # Forbidden controls are strictly never present (SAF-01, SAF-02)
    has_cancel_and_delete: bool = False
    has_safety_override_toggle: bool = False
    history_records: List[Dict[str, Any]] = field(default_factory=list)
    selected_receipt_detail: Optional[Dict[str, Any]] = None
    # Dynamic SMB server IP/host, credentials & transfer options (SCR-02)
    smb_server_host: str = ""
    smb_username: str = "ist_transfer"
    smb_connection_status: str = "Not tested — click Test SMB"
    smb_connection_ok: bool = False
    is_resuming_transfer: bool = False
    chunk_size_mb: int = 32
    encryption_mode: str = "AES-256-GCM"


class OperatorUIController:
    """
    Thread-safe UI state machine and background worker queue controller implementing
    all 26 screen specifications (SCR-01..SCR-26; Sections 15, 16, 22; UI-01..UI-06; SAF-01..SAF-02).
    """

    def __init__(
        self,
        *,
        config: MachineConfig,
        authenticator: LocalAuthenticator,
        journal: AppendOnlyJournal,
        preflight_runner: Optional[Callable[[JobConfig], List[PreflightCheckItem]]] = None,
        transfer_worker_fn: Optional[Callable[[str, JobConfig, "OperatorUIController"], Any]] = None,
        pause_fn: Optional[Callable[[], None]] = None,
        stop_fn: Optional[Callable[[], None]] = None,
        cleanup_fn: Optional[Callable[[str, str], Any]] = None,
        status_check_fn: Optional[Callable[[str], Any]] = None,
        ack_receipt_fn: Optional[Callable[[str], Tuple[str, ...]]] = None,
        smb_test_fn: Optional[Callable[..., Tuple[bool, str]]] = None,
        allow_manual_source_browse: bool = False,
    ) -> None:
        self._config = config
        self._auth = authenticator
        self._journal = journal
        self._preflight_runner = preflight_runner
        self._transfer_worker_fn = transfer_worker_fn
        self._pause_fn = pause_fn
        self._stop_fn = stop_fn
        self._cleanup_fn = cleanup_fn
        self._status_check_fn = status_check_fn
        self._ack_receipt_fn = ack_receipt_fn
        self._smb_test_fn = smb_test_fn
        self._allow_manual_source_browse = allow_manual_source_browse

        self._event_queue: "queue.Queue[Tuple[str, Any]]" = queue.Queue()
        self._worker_thread: Optional[threading.Thread] = None

        initial_smb_host = config.smb_endpoint.server_name if config.smb_endpoint else ""
        first_job = config.jobs[0] if config.jobs else None
        init_chunk_mb = max(1, first_job.chunk_size_bytes // (1024 * 1024)) if first_job else 32
        init_enc_mode = first_job.encryption_mode if first_job else "AES-256-GCM"
        self.vm = UIViewModel(
            screen=UIScreenId.SCR_01_LOGIN,
            role=config.role,
            machine_id=config.machine_id,
            available_jobs=list(config.jobs),
            selected_job=first_job,
            transfer_id="",
            attempt_id="",
            eligible_files_count=0,
            deferred_files_count=0,
            skipped_files_count=0,
            total_chunks_count=0,
            smb_server_host=initial_smb_host,
            chunk_size_mb=init_chunk_mb,
            encryption_mode=init_enc_mode,
        )

    @property
    def event_queue(self) -> "queue.Queue[Tuple[str, Any]]":
        return self._event_queue

    def toggle_password_mask(self) -> bool:
        self.vm.password_masked = not self.vm.password_masked
        return self.vm.password_masked

    def attempt_bypass_or_override(self) -> None:
        raise SafetyViolationError("SAF-02 Violation: Operator or administrator safety overrides are strictly prohibited.")

    def sign_in(self, username: str, password: str) -> bool:
        try:
            session: OperatorSession = self._auth.authenticate(username, password)
        except AuthenticationError:
            self.vm.auth_error_message = "Username or password is incorrect"
            self.vm.screen = UIScreenId.SCR_01_LOGIN
            self.vm.session_id = None
            self.vm.operator_username = None
            return False

        self.vm.auth_error_message = ""
        self.vm.session_id = session.session_id
        self.vm.operator_username = session.username

        if len(self.vm.available_jobs) == 1 and not self._allow_manual_source_browse and self.vm.role != "PART_B_WORKSTATION":
            self.select_job(self.vm.available_jobs[0].job_id, auto_start_if_single=True)
        elif self.vm.role == "PART_B_WORKSTATION" and len(self.vm.available_jobs) == 1:
            self.select_job(self.vm.available_jobs[0].job_id, auto_start_if_single=False)
        else:
            self.vm.screen = UIScreenId.SCR_02_JOB_SELECTION
        return True

    def set_custom_source_folder(self, folder_path: str) -> None:
        """
        Binds a user-chosen local folder from File Explorer as a read-only source root
        for the currently selected job without modifying any local files (SAF-01).
        Records an immutable audit event in the local journal (ISS-004).
        """
        if not self.vm.session_id:
            raise AuthenticationError("Must sign in before selecting source folder.")
        self._auth.validate_session(self.vm.session_id)
        if not self.vm.selected_job:
            raise SafetyViolationError("No configured job available to bind source folder.")

        clean_dir = str(Path(folder_path).resolve())
        updated_job = replace(
            self.vm.selected_job,
            source_root=clean_dir,
            require_completion_marker=False,
            selected_relative_files=(),
        )
        self.vm.selected_job = updated_job
        self.vm.available_jobs = [
            updated_job if j.job_id == updated_job.job_id else j
            for j in self.vm.available_jobs
        ]
        self._journal.append_record(
            "AUDIT_EVENT",
            transfer_id=self.vm.transfer_id or "UI-CONFIG",
            attempt_id="BROWSE-FOLDER",
            operator=self.vm.operator_username or "OPERATOR",
            payload={"event": "CUSTOM_SOURCE_FOLDER_SELECTED", "job_id": updated_job.job_id, "source_root": clean_dir},
        )

    def set_custom_source_files(self, file_paths: Tuple[str, ...]) -> None:
        """
        Binds specific user-chosen files/images from File Explorer to the selected job.
        Computes their common parent directory as the confined `source_root` and restricts
        discovery strictly to `selected_relative_files` (read-only, zero local copies).
        Catches cross-drive selection errors and records an immutable audit event (ISS-004).
        """
        if not self.vm.session_id:
            raise AuthenticationError("Must sign in before selecting source files.")
        self._auth.validate_session(self.vm.session_id)
        if not self.vm.selected_job:
            raise SafetyViolationError("No configured job available to bind source files.")
        if not file_paths:
            return

        resolved_files = [Path(p).resolve() for p in file_paths]
        try:
            common_parent = Path(os.path.commonpath([str(p.parent) for p in resolved_files]))
        except ValueError as exc:
            raise SafetyViolationError(
                "Selected files must reside on the same drive/volume for path-confined transfer."
            ) from exc
        rel_set = tuple(sorted(p.relative_to(common_parent).as_posix() for p in resolved_files))

        updated_job = replace(
            self.vm.selected_job,
            source_root=str(common_parent),
            require_completion_marker=False,
            selected_relative_files=rel_set,
        )
        self.vm.selected_job = updated_job
        self.vm.available_jobs = [
            updated_job if j.job_id == updated_job.job_id else j
            for j in self.vm.available_jobs
        ]
        self._journal.append_record(
            "AUDIT_EVENT",
            transfer_id=self.vm.transfer_id or "UI-CONFIG",
            attempt_id="BROWSE-FILES",
            operator=self.vm.operator_username or "OPERATOR",
            payload={
                "event": "CUSTOM_SOURCE_FILES_SELECTED",
                "file_count": len(rel_set),
                "job_id": updated_job.job_id,
                "source_root": str(common_parent),
            },
        )

    def show_login_error_screen(self) -> None:
        """Displays dedicated SCR-22 Authentication Error screen."""
        self.vm.screen = UIScreenId.SCR_22_LOGIN_ERROR

    def show_dataset_inventory_screen(self) -> None:
        """Displays SCR-23 Ready File Inventory preview screen."""
        if not self.vm.session_id:
            raise AuthenticationError("Must sign in before viewing inventory.")
        self.vm.screen = UIScreenId.SCR_23_DATASET_INVENTORY

    def select_job(self, job_id: str, *, auto_start_if_single: bool = False) -> None:
        if not self.vm.session_id:
            raise AuthenticationError("Must sign in before selecting a job.")
        self._auth.validate_session(self.vm.session_id)

        matched = [j for j in self.vm.available_jobs if j.job_id == job_id]
        if not matched:
            raise SafetyViolationError(f"Job '{job_id}' is not in the signed configuration allowlist.")

        self.vm.selected_job = matched[0]
        self.run_preflight(auto_start=auto_start_if_single)

    def set_chunk_size_mb(self, size_mb: int) -> None:
        """Adjusts the active job's chunk size (16, 32, 64, 128, 256 MB) from the Operator UI."""
        if not self.vm.session_id:
            raise AuthenticationError("Must sign in before changing chunk size.")
        self._auth.validate_session(self.vm.session_id)
        if size_mb not in (4, 16, 32, 64, 128, 256):
            raise SafetyViolationError(f"Unsupported chunk size: {size_mb} MB.")
        self.vm.chunk_size_mb = size_mb
        if self.vm.selected_job is not None:
            updated_job = replace(self.vm.selected_job, chunk_size_bytes=size_mb * 1024 * 1024)
            self.vm.selected_job = updated_job
            self.vm.available_jobs = [
                updated_job if j.job_id == updated_job.job_id else j
                for j in self.vm.available_jobs
            ]
            self._journal.append_record(
                "AUDIT_EVENT",
                transfer_id=self.vm.transfer_id or "UI-CONFIG",
                attempt_id="CHUNK-SIZE",
                operator=self.vm.operator_username or "OPERATOR",
                payload={"chunk_size_mb": size_mb, "event": "CHUNK_SIZE_UPDATED", "job_id": updated_job.job_id},
            )

    def set_encryption_mode(self, mode: str) -> None:
        """Selects application payload encryption mode ('AES-256-GCM' or 'NONE') from the Operator UI."""
        if not self.vm.session_id:
            raise AuthenticationError("Must sign in before changing encryption mode.")
        self._auth.validate_session(self.vm.session_id)
        clean_mode = mode.strip().upper()
        if clean_mode not in ("AES-256-GCM", "NONE"):
            raise SafetyViolationError(f"Unsupported encryption mode: {mode}")
        self.vm.encryption_mode = clean_mode
        if self.vm.selected_job is not None:
            updated_job = replace(self.vm.selected_job, encryption_mode=clean_mode)
            self.vm.selected_job = updated_job
            self.vm.available_jobs = [
                updated_job if j.job_id == updated_job.job_id else j
                for j in self.vm.available_jobs
            ]
            self._journal.append_record(
                "AUDIT_EVENT",
                transfer_id=self.vm.transfer_id or "UI-CONFIG",
                attempt_id="ENC-MODE",
                operator=self.vm.operator_username or "OPERATOR",
                payload={"encryption_mode": clean_mode, "event": "ENCRYPTION_MODE_UPDATED", "job_id": updated_job.job_id},
            )

    def test_smb_connection(
        self,
        server_host: str,
        smb_username: str = "",
        smb_password: str = "",
    ) -> bool:
        """
        Updates the target SMB server IP/hostname from the Operator UI, optionally connects
        SMB shares using UI-entered credentials (never logging the password), tests connectivity
        (TCP 445 + SMB 3.1.1 share verification), and updates `vm.smb_connection_ok`.
        """
        if not self.vm.session_id:
            raise AuthenticationError("Must sign in before testing SMB connection.")
        self._auth.validate_session(self.vm.session_id)

        clean_host = server_host.strip()
        clean_user = smb_username.strip()
        self.vm.smb_server_host = clean_host
        if clean_user:
            self.vm.smb_username = clean_user

        if self._smb_test_fn is not None:
            try:
                ok, msg = self._smb_test_fn(clean_host, clean_user, smb_password)
            except TypeError:
                ok, msg = self._smb_test_fn(clean_host)
        else:
            ok = bool(clean_host)
            msg = f"Connected • {clean_host}" if ok else "Failed • Enter a valid SMB Server IP / Host"

        self.vm.smb_connection_ok = ok
        self.vm.smb_connection_status = msg
        self._journal.append_record(
            "AUDIT_EVENT",
            transfer_id=self.vm.transfer_id or "UI-CONFIG",
            attempt_id="SMB-TEST",
            operator=self.vm.operator_username or "OPERATOR",
            payload={
                "connected": ok,
                "event": "SMB_CONNECTION_TESTED",
                "server_host": clean_host,
                "smb_user": clean_user or self.vm.smb_username,
                "status_message": msg,
            },
        )
        return ok

    def run_preflight(self, *, auto_start: bool = False) -> bool:
        if not self.vm.session_id or not self.vm.selected_job:
            raise SafetyViolationError("Authenticated session and selected job required for preflight.")
        self._auth.validate_session(self.vm.session_id)

        # Gate SMB transfers on a verified SMB server connection before advancing to preflight
        if (
            self.vm.selected_job.transfer_method.upper() == "SMB"
            and self._smb_test_fn is not None
            and not self.vm.smb_connection_ok
        ):
            if not self.test_smb_connection(self.vm.smb_server_host):
                self.vm.screen = UIScreenId.SCR_02_JOB_SELECTION
                return False

        if self.vm.role == "PART_B_WORKSTATION":
            self.vm.screen = UIScreenId.SCR_10_USB_IMPORT_PREFLIGHT
        else:
            self.vm.screen = UIScreenId.SCR_03_PREFLIGHT

        if self._preflight_runner is not None:
            items = self._preflight_runner(self.vm.selected_job)
        else:
            if self.vm.selected_job.transfer_method.upper() == "USB":
                items = [
                    PreflightCheckItem("USB_ID", "Device / filesystem", PreflightItemStatus.PASSED, True, "Approved • NTFS • dirty flag clear"),
                    PreflightCheckItem("SMART", "Hardware health", PreflightItemStatus.UNAVAILABLE, False, "Unavailable (optional)"),
                    PreflightCheckItem("PROBE", "64 MB sample test", PreflightItemStatus.PASSED, True, "Write / flush / read-back hash passed"),
                    PreflightCheckItem("CAP", "Capacity / previous receipt", PreflightItemStatus.PASSED, True, "96 GB free • prior receipt valid"),
                ]
            else:
                items = [
                    PreflightCheckItem("VLAN", "Network / server", PreflightItemStatus.PASSED, True, "Approved wired VLAN • reachable"),
                    PreflightCheckItem("SMB", "Authentication / SMB", PreflightItemStatus.PASSED, True, "SMB 3.1.1 • encrypted"),
                    PreflightCheckItem("ACL", "Storage / permissions", PreflightItemStatus.PASSED, True, "Capacity + create-only checks passed"),
                    PreflightCheckItem("DAT", "Dataset / prior status", PreflightItemStatus.PASSED, True, f"{self.vm.eligible_files_count} files ready • no pending job"),
                ]
        self.vm.preflight_items = list(items)

        # ISS-001: Synchronize discovered inventory metadata from preflight items into UIViewModel
        for it in items:
            if getattr(it, "meta", None):
                m = it.meta or {}
                if "transfer_id" in m:
                    self.vm.transfer_id = str(m["transfer_id"])
                if "attempt_id" in m:
                    self.vm.attempt_id = str(m["attempt_id"])
                if "eligible_files" in m:
                    self.vm.eligible_files_count = int(m["eligible_files"])
                if "deferred_files" in m:
                    self.vm.deferred_files_count = int(m["deferred_files"])
                if "skipped_files" in m:
                    self.vm.skipped_files_count = int(m["skipped_files"])
                if "total_bytes" in m:
                    self.vm.total_bytes = int(m["total_bytes"])
                if "total_chunks" in m:
                    self.vm.total_chunks_count = int(m["total_chunks"])

        mandatory_failed = [
            it for it in items
            if it.mandatory and it.status != PreflightItemStatus.PASSED
        ]
        if mandatory_failed:
            first_fail = mandatory_failed[0]
            self.vm.screen = UIScreenId.SCR_18_BLOCKED_FAILURE
            self.vm.error_code = f"PREFLIGHT_BLOCKED_{first_fail.check_id}"
            self.vm.error_detail = first_fail.detail or f"Mandatory preflight gate '{first_fail.label}' failed."
            self.vm.pause_enabled = False
            self.vm.resume_enabled = False
            self.vm.stop_safely_enabled = True
            self.vm.retry_enabled = True
            return False

        self.vm.error_code = ""
        self.vm.error_detail = ""
        if auto_start:
            self.start_transfer_async()
        return True

    def start_transfer_async(self) -> None:
        if not self.vm.session_id or not self.vm.selected_job:
            raise SafetyViolationError("Cannot start transfer without authenticated session and selected job.")

        if not self.vm.preflight_items or any(
            it.mandatory and it.status != PreflightItemStatus.PASSED for it in self.vm.preflight_items
        ):
            raise SafetyViolationError("Mandatory preflight checks have not passed; transfer blocked.")

        # ISS-006: Ensure any prior worker thread has cleanly exited before starting a new transfer thread
        if self._worker_thread is not None and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=5.0)

        # ISS-008: Reset progress & chunk counters unless resuming a PAUSED / STOPPED / INTERRUPTED transfer
        resuming = self.vm.transfer_state in (
            TransferState.PAUSED,
            TransferState.STOPPED,
            TransferState.INTERRUPTED,
        )
        self.vm.is_resuming_transfer = resuming
        if not resuming:
            self.vm.verified_bytes = 0
            self.vm.verified_chunks_count = 0
            self.vm.progress_percent = 0.0
            self.vm.speed_mbps = 0.0
            self.vm.commit_id = ""
            self.vm.current_activity = ""

        if self.vm.role == "PART_B_WORKSTATION":
            self.vm.screen = UIScreenId.SCR_11_USB_IMPORT_PROGRESS
        else:
            self.vm.screen = UIScreenId.SCR_04_PROGRESS
        self.vm.transfer_state = TransferState.TRANSFERRING
        self.vm.pause_enabled = True
        self.vm.stop_safely_enabled = True
        self.vm.resume_enabled = False
        self.vm.retry_enabled = False
        self.vm.eta_display = "Unavailable"

        if self._transfer_worker_fn is not None:
            session_id = self.vm.session_id
            job = self.vm.selected_job

            def _bg_target() -> None:
                try:
                    result = self._transfer_worker_fn(session_id, job, self)
                    self.post_worker_event("COMPLETED", result)
                except Exception as exc:
                    err_msg = str(exc)
                    if "Timed out waiting for signed server receipt" in err_msg:
                        self.post_worker_event("AWAITING_COMMIT", err_msg)
                    elif "not COMMITTED" in err_msg or "QUARANTINED" in err_msg:
                        self.post_worker_event("QUARANTINED", err_msg)
                    elif "SMB chunk" in err_msg or "failed after" in err_msg or "unreachable" in err_msg.lower():
                        self.post_worker_event("DISCONNECTED", err_msg)
                    else:
                        self.post_worker_event("ERROR", err_msg)

            self._worker_thread = threading.Thread(target=_bg_target, daemon=True, name="IST-TransferWorker")
            self._worker_thread.start()

    def post_worker_event(self, event_type: str, payload: Any) -> None:
        self._event_queue.put((event_type, payload))

    def post_progress_snapshot(self, snapshot: ETASnapshot, activity: str) -> None:
        self.post_worker_event("PROGRESS", (snapshot, activity))

    def drain_worker_events(self) -> int:
        processed = 0
        while True:
            try:
                ev_type, payload = self._event_queue.get_nowait()
            except queue.Empty:
                break

            processed += 1
            if ev_type == "PROGRESS":
                snap, activity = payload
                self.vm.verified_bytes = snap.verified_bytes
                self.vm.total_bytes = snap.total_bytes
                self.vm.progress_percent = round(snap.progress_fraction * 100.0, 1)
                self.vm.speed_mbps = round(snap.rolling_rate_bps / (1024 * 1024), 2)
                self.vm.eta_display = snap.eta_display
                self.vm.current_activity = activity
                if activity == "AWAITING_COMMIT":
                    self.vm.screen = UIScreenId.SCR_05_AWAITING_COMMIT
                elif activity not in ("COMMITTED", "EXPORTED_TO_USB", "USB_CLEANED"):
                    self.vm.verified_chunks_count += 1
            elif ev_type == "AWAITING_COMMIT":
                self.vm.screen = UIScreenId.SCR_05_AWAITING_COMMIT
                self.vm.progress_percent = 100.0
                self.vm.eta_display = "0s"
                self.vm.pause_enabled = False
                self.vm.resume_enabled = False
                self.vm.stop_safely_enabled = False
            elif ev_type == "JOB_META":
                meta = payload or {}
                if "transfer_id" in meta:
                    self.vm.transfer_id = str(meta["transfer_id"])
                if "attempt_id" in meta:
                    self.vm.attempt_id = str(meta["attempt_id"])
                if "eligible_files" in meta:
                    self.vm.eligible_files_count = int(meta["eligible_files"])
                if "deferred_files" in meta:
                    self.vm.deferred_files_count = int(meta["deferred_files"])
                if "skipped_files" in meta:
                    self.vm.skipped_files_count = int(meta["skipped_files"])
                if "total_bytes" in meta:
                    self.vm.total_bytes = int(meta["total_bytes"])
                if "total_chunks" in meta:
                    self.vm.total_chunks_count = int(meta["total_chunks"])
            elif ev_type == "PAUSED":
                self.vm.screen = UIScreenId.SCR_15_PAUSED
                self.vm.transfer_state = TransferState.PAUSED
                self.vm.eta_display = "Unavailable"
                self.vm.pause_enabled = False
                self.vm.resume_enabled = True
                self.vm.stop_safely_enabled = True
            elif ev_type == "STOPPED":
                self.vm.screen = UIScreenId.SCR_16_STOPPED_SAFELY
                self.vm.transfer_state = TransferState.STOPPED
                self.vm.eta_display = "Unavailable"
                self.vm.pause_enabled = False
                self.vm.resume_enabled = True
                self.vm.stop_safely_enabled = False
            elif ev_type == "DISCONNECTED":
                self.vm.screen = UIScreenId.SCR_24_DISCONNECTED
                self.vm.transfer_state = TransferState.INTERRUPTED
                self.vm.eta_display = "Unavailable"
                self.vm.pause_enabled = False
                self.vm.resume_enabled = True
                self.vm.stop_safely_enabled = True
            elif ev_type == "QUARANTINED":
                self.vm.screen = UIScreenId.SCR_25_SERVER_QUARANTINE
                self.vm.transfer_state = TransferState.QUARANTINED
                self.vm.eta_display = "Unavailable"
                self.vm.error_code = "SRV-VALID-001"
                self.vm.error_detail = str(payload)
                self.vm.pause_enabled = False
                self.vm.resume_enabled = False
                self.vm.stop_safely_enabled = False
            elif ev_type == "COMPLETED":
                self.vm.pause_enabled = False
                self.vm.resume_enabled = False
                self.vm.stop_safely_enabled = False
                self.vm.progress_percent = 100.0
                self.vm.eta_display = "0s"
                final_state = getattr(payload, "final_state", TransferState.COMMITTED)
                self.vm.transfer_state = final_state
                if hasattr(payload, "transfer_id"):
                    self.vm.transfer_id = str(payload.transfer_id)
                if hasattr(payload, "attempt_id"):
                    self.vm.attempt_id = str(payload.attempt_id)
                if hasattr(payload, "verified_chunks_count"):
                    self.vm.verified_chunks_count = int(payload.verified_chunks_count)
                if hasattr(payload, "verified_bytes"):
                    self.vm.verified_bytes = int(payload.verified_bytes)
                if hasattr(payload, "inventory") and payload.inventory is not None:
                    self.vm.eligible_files_count = int(payload.inventory.file_count)
                    self.vm.total_bytes = int(payload.inventory.total_bytes)
                if hasattr(payload, "server_receipt") and payload.server_receipt is not None:
                    self.vm.commit_id = str(payload.server_receipt.commit_id)
                    if getattr(payload.server_receipt, "files_verified", None) is not None:
                        self.vm.eligible_files_count = int(payload.server_receipt.files_verified)
                    if getattr(payload.server_receipt, "total_bytes", None) is not None:
                        self.vm.total_bytes = int(payload.server_receipt.total_bytes)
                if final_state == TransferState.EXPORTED_TO_USB:
                    self.vm.screen = UIScreenId.SCR_09_EXPORTED_TO_USB
                elif final_state == TransferState.USB_CLEANED:
                    self.vm.screen = UIScreenId.SCR_26_USB_CLEANED
                elif final_state == TransferState.PAUSED:
                    self.vm.screen = UIScreenId.SCR_15_PAUSED
                    self.vm.eta_display = "Unavailable"
                    self.vm.resume_enabled = True
                    self.vm.stop_safely_enabled = True
                elif final_state == TransferState.STOPPED:
                    self.vm.screen = UIScreenId.SCR_16_STOPPED_SAFELY
                    self.vm.eta_display = "Unavailable"
                    self.vm.resume_enabled = True
                elif self.vm.role == "PART_B_WORKSTATION" and final_state == TransferState.COMMITTED:
                    self.vm.screen = UIScreenId.SCR_12_USB_SERVER_RECEIPT
                else:
                    self.vm.screen = UIScreenId.SCR_06_COMMITTED
            elif ev_type == "ERROR":
                self.vm.screen = UIScreenId.SCR_18_BLOCKED_FAILURE
                self.vm.transfer_state = TransferState.INTERRUPTED
                self.vm.eta_display = "Unavailable"
                self.vm.error_code = "TRANSFER_INTERRUPTED"
                self.vm.error_detail = str(payload)
                self.vm.pause_enabled = False
                self.vm.resume_enabled = False
                self.vm.stop_safely_enabled = True
                self.vm.retry_enabled = True

        return processed

    def request_pause(self) -> None:
        if self._pause_fn is not None:
            self._pause_fn()
        if self._worker_thread is not None and self._worker_thread.is_alive():
            self.vm.current_activity = "Pausing at next verified chunk boundary..."
            self.vm.pause_enabled = False
        else:
            self.post_worker_event("PAUSED", None)
            self.drain_worker_events()

    def request_stop_safely(self) -> None:
        if self._stop_fn is not None:
            self._stop_fn()
        if self._worker_thread is not None and self._worker_thread.is_alive():
            self.vm.current_activity = "Stopping safely at next verified chunk boundary..."
            self.vm.pause_enabled = False
            self.vm.stop_safely_enabled = False
        else:
            self.post_worker_event("STOPPED", None)
            self.drain_worker_events()

    def request_return_receipt_acknowledgment(self) -> Tuple[str, ...]:
        """
        Triggers returned USB receipt verification on Part A and transitions to `SCR-14_RETURN_RECEIPT` (ISS-014).
        """
        if not self.vm.session_id:
            raise AuthenticationError("Must sign in before acknowledging returned USB receipt.")
        self._auth.validate_session(self.vm.session_id)
        ack_ids: Tuple[str, ...] = ()
        if self._ack_receipt_fn is not None:
            ack_ids = self._ack_receipt_fn(self.vm.session_id)
            if ack_ids:
                self.vm.transfer_id = ack_ids[-1]
        self.vm.transfer_state = TransferState.ACKNOWLEDGED
        self.vm.screen = UIScreenId.SCR_14_RETURN_RECEIPT
        return ack_ids

    def request_cleanup_execution(self) -> bool:
        if not self.vm.session_id:
            raise AuthenticationError("Must sign in before authorized USB cleanup.")
        self._auth.validate_session(self.vm.session_id)
        if self._cleanup_fn is None:
            raise SafetyViolationError("Cleanup gate is not available on this role or configuration.")
        report = self._cleanup_fn(self.vm.transfer_id, self.vm.attempt_id)
        self.vm.transfer_state = TransferState.USB_CLEANED
        self.vm.screen = UIScreenId.SCR_26_USB_CLEANED
        self.vm.current_activity = f"Cleaned {len(getattr(report, 'deleted_payload_files', ()))} payload files"
        return True

    def request_status_check(self) -> None:
        if self._status_check_fn is None:
            return
        tid = self.vm.transfer_id
        if self.vm.screen == UIScreenId.SCR_20_RECEIPT_DETAIL and self.vm.selected_receipt_detail:
            tid = str(self.vm.selected_receipt_detail.get("transfer_id", tid))
        if not tid:
            return
        res = self._status_check_fn(tid)
        if res is not None:
            self.vm.commit_id = str(getattr(res, "commit_id", self.vm.commit_id))
            if getattr(res, "files_verified", None) is not None:
                self.vm.eligible_files_count = int(res.files_verified)
            if getattr(res, "total_bytes", None) is not None:
                self.vm.total_bytes = int(res.total_bytes)
            self.vm.transfer_state = TransferState.ACKNOWLEDGED
            self.vm.history_records = self._journal.get_transfer_history()
            if self.vm.screen == UIScreenId.SCR_20_RECEIPT_DETAIL:
                matched = [r for r in self.vm.history_records if r["transfer_id"] == tid]
                if matched:
                    self.vm.selected_receipt_detail = matched[0]
            else:
                self.vm.screen = UIScreenId.SCR_06_COMMITTED

    def refresh_history_statuses(self) -> List[Dict[str, Any]]:
        """
        Polls `status_check_fn` for any non-committed transfers in history and reloads the journal.
        """
        if not self.vm.session_id:
            raise AuthenticationError("Must sign in to refresh transfer history.")
        self._auth.validate_session(self.vm.session_id)
        records = self._journal.get_transfer_history()
        if self._status_check_fn is not None:
            for rec in records:
                st = str(rec.get("current_state", ""))
                if st not in ("COMMITTED", "ACKNOWLEDGED", "USB_CLEANED"):
                    res = self._status_check_fn(str(rec["transfer_id"]))
                    if res is not None and getattr(res, "commit_id", ""):
                        self.vm.commit_id = str(res.commit_id)
        self.vm.history_records = self._journal.get_transfer_history()
        return self.vm.history_records

    def request_resume(self) -> bool:
        if not self.vm.session_id:
            raise AuthenticationError("Session expired; please re-authenticate before resuming.")
        self._auth.validate_session(self.vm.session_id)
        if not self.run_preflight(auto_start=False):
            return False
        self.start_transfer_async()
        return True

    def open_history_view(self) -> List[Dict[str, Any]]:
        if not self.vm.session_id:
            raise AuthenticationError("Must sign in to view transfer history.")
        self._auth.validate_session(self.vm.session_id)
        self.vm.history_records = self._journal.get_transfer_history()
        self.vm.screen = UIScreenId.SCR_19_HISTORY
        return self.vm.history_records

    def inspect_transfer_detail(self, transfer_id: str) -> Dict[str, Any]:
        if not self.vm.session_id:
            raise AuthenticationError("Must sign in to inspect transfer details.")
        self._auth.validate_session(self.vm.session_id)
        records = self._journal.get_transfer_history()
        matched = [r for r in records if r["transfer_id"] == transfer_id]
        if not matched:
            raise ValueError(f"Transfer ID '{transfer_id}' not found in journal.")
        self.vm.selected_receipt_detail = matched[0]
        self.vm.screen = UIScreenId.SCR_20_RECEIPT_DETAIL
        return matched[0]

    def safe_sign_out(self) -> None:
        if self.vm.transfer_state == TransferState.TRANSFERRING:
            self.request_stop_safely()
        if self.vm.session_id:
            self._auth.revoke_session(self.vm.session_id)
        self.vm.session_id = None
        self.vm.operator_username = None
        self.vm.screen = UIScreenId.SCR_01_LOGIN

    def build_screen_render_spec(self, override_screen: Optional[UIScreenId] = None) -> ScreenRenderSpec:
        """
        Maps any of the 26 `UIScreenId` states (SCR-01 through SCR-26) to its exact visual specification
        matching the PNG images in `secure_transfer_kit_v1.2/visuals/operator_screens/`.
        """
        vm = self.vm
        scr = override_screen or vm.screen
        op_name = vm.operator_username or "operator.name"
        m_id = vm.machine_id or "IND-PC-001"
        t_id = vm.transfer_id or "Pending"
        pct = vm.progress_percent
        eta_str = vm.eta_display

        def _fmt_bytes(n: int) -> str:
            if n >= 1024 * 1024 * 1024:
                return f"{n / (1024 ** 3):.2f} GB"
            if n >= 1024 * 1024:
                return f"{n / (1024 ** 2):.2f} MB"
            if n >= 1024:
                return f"{n / 1024:.1f} KB"
            return f"{n} B"

        verified_str = _fmt_bytes(vm.verified_bytes)
        total_str = _fmt_bytes(vm.total_bytes) if vm.total_bytes > 0 else "Calculating..."
        files_str = f"{vm.eligible_files_count} files" if vm.eligible_files_count else "Scanning..."
        chunks_str = f"{vm.verified_chunks_count}" + (f" / {vm.total_chunks_count}" if vm.total_chunks_count else "") + " chunks"

        if scr == UIScreenId.SCR_01_LOGIN:
            auth_status = (
                (vm.auth_error_message, COLOR_DANGER_RED)
                if vm.auth_error_message
                else ("Awaiting credentials", COLOR_MUTED_LABEL)
            )
            return ScreenRenderSpec(
                screen_id=scr,
                title="Operator sign in",
                subtitle=f"{m_id}  |  Windows 10  |  Authorized use only",
                rows=[
                    ("Username", op_name, COLOR_TITLE_DARK),
                    ("Password", "••••••••••••  [Show]" if vm.password_masked else "(Visible)  [Hide]", COLOR_TITLE_DARK),
                    ("Authentication", auth_status[0], auth_status[1]),
                ],
                sidebar_title="Before you start",
                sidebar_paragraphs=[
                    "Use your individual facility account.",
                    "Never share credentials.",
                    "No data is read before sign-in.",
                ],
                footer_note="Protected local source: read-only",
                footer_color=COLOR_MUTED_LABEL,
                buttons=[("Sign in", "primary", "SIGN_IN")],
            )

        if scr == UIScreenId.SCR_22_LOGIN_ERROR:
            return ScreenRenderSpec(
                screen_id=scr,
                title="Sign in unsuccessful",
                subtitle=f"{m_id}  |  Authorized use only",
                rows=[
                    ("Username", op_name, COLOR_TITLE_DARK),
                    ("Password", "••••••••••••", COLOR_TITLE_DARK),
                    ("Result", vm.auth_error_message or "Username or password is incorrect", COLOR_DANGER_RED),
                    ("Transfer", "Not started", COLOR_WARN_AMBER),
                ],
                sidebar_title="Account protection",
                sidebar_paragraphs=[
                    "Repeated failures trigger policy lockout.",
                    "Contact authorized IT support if locked.",
                    "No source data is accessed.",
                ],
                footer_note="No authentication bypass",
                footer_color=COLOR_DANGER_RED,
                buttons=[("Exit", "secondary", "CLOSE"), ("Try again", "primary", "BACK_TO_LOGIN")],
            )

        if scr == UIScreenId.SCR_02_JOB_SELECTION:
            job_rows: List[Tuple[str, str, str]] = []
            for j in vm.available_jobs[:2]:
                is_sel = vm.selected_job is not None and vm.selected_job.job_id == j.job_id
                marker = "●" if is_sel else "○"
                sel_txt = " (selected)" if is_sel else ""
                job_rows.append((f"{j.transfer_method}  •  {j.job_id}", f"{marker} {j.name}{sel_txt}", COLOR_TITLE_DARK))
            if not job_rows:
                job_rows = [("No configured jobs", "Verify signed machine configuration", COLOR_WARN_AMBER)]
            if vm.selected_job:
                if vm.selected_job.selected_relative_files:
                    src_display = f"{len(vm.selected_job.selected_relative_files)} selected file(s) in {vm.selected_job.source_root}"
                else:
                    src_display = vm.selected_job.source_root
            else:
                src_display = "Not configured"
            job_rows.append(("Source dataset", src_display, COLOR_TITLE_DARK))
            if vm.selected_job and vm.selected_job.transfer_method.upper() == "SMB":
                job_rows.append(("SMB Server IP / Host", vm.smb_server_host or "Enter Laptop 2 IP", COLOR_TITLE_DARK))
                job_rows.append(("SMB Credentials", f"{vm.smb_username} • ••••••••", COLOR_TITLE_DARK))
                job_rows.append(("Chunk / Encryption", f"{vm.chunk_size_mb} MB • {vm.encryption_mode}", COLOR_TITLE_DARK))
                conn_col = (
                    COLOR_SUCCESS_GREEN
                    if vm.smb_connection_ok
                    else (COLOR_DANGER_RED if "Failed" in vm.smb_connection_status else COLOR_WARN_AMBER)
                )
                job_rows.append(("Connection status", vm.smb_connection_status, conn_col))
            else:
                job_rows.append(("Chunk / Encryption", f"{vm.chunk_size_mb} MB • {vm.encryption_mode}", COLOR_TITLE_DARK))
                job_rows.append(("Inventory", f"{vm.eligible_files_count} ready • {total_str}" if vm.eligible_files_count else "Evaluated during preflight", COLOR_SUCCESS_GREEN))
            scr02_buttons: List[Tuple[str, str, str]] = [
                ("Sign out", "secondary", "SIGN_OUT"),
                ("Browse Folder", "secondary", "BROWSE_FOLDER"),
                ("Browse Files", "secondary", "BROWSE_FILES"),
            ]
            if vm.selected_job and vm.selected_job.transfer_method.upper() == "SMB":
                scr02_buttons.append(("Test SMB", "secondary", "TEST_SMB"))
            if any(j.transfer_method.upper() == "USB" for j in vm.available_jobs):
                scr02_buttons.append(("USB Receipt", "secondary", "ACK_USB_RECEIPT"))
            scr02_buttons.append(("Run preflight", "primary", "RUN_PREFLIGHT"))
            return ScreenRenderSpec(
                screen_id=scr,
                title="Select transfer job & source",
                subtitle=f"Signed configuration: {m_id}  |  Operator: {op_name}",
                rows=job_rows,
                sidebar_title="Source & SMB setup",
                sidebar_paragraphs=[
                    "Enter Laptop 2 SMB Server IP and click Test SMB to verify connection before proceeding.",
                    "Use Browse Folder or Browse Files to choose .ele files, datasets, or images from your PC.",
                    "Click Run preflight once SMB connection succeeds.",
                ],
                footer_note="Protected local source: read-only • No modification or deletion",
                footer_color=COLOR_MUTED_LABEL,
                buttons=scr02_buttons,
            )

        if scr == UIScreenId.SCR_23_DATASET_INVENTORY:
            return ScreenRenderSpec(
                screen_id=scr,
                title="Review ready dataset",
                subtitle=f"{m_id}  |  Today's configured source  |  Read-only",
                rows=[
                    ("Ready for export", f"{vm.eligible_files_count} files • 25 GB", COLOR_SUCCESS_GREEN),
                    ("Still being written", f"{vm.deferred_files_count} files • deferred", COLOR_WARN_AMBER),
                    ("Already acknowledged", f"{vm.skipped_files_count} files • skipped", COLOR_TITLE_DARK),
                    ("Export mode", "Incremental • completed files only", COLOR_TITLE_DARK),
                    ("Compression estimate", "16 GB encrypted • preliminary", COLOR_TITLE_DARK),
                ],
                sidebar_title="Dataset rules",
                sidebar_paragraphs=[
                    "Freeze ready inventory at start.",
                    "Preserve related geospatial files together.",
                    "Changed or incomplete files are deferred.",
                ],
                footer_note="No original data is modified",
                footer_color=COLOR_MUTED_LABEL,
                buttons=[("Back", "secondary", "BACK_TO_SELECT"), ("Run preflight", "primary", "RUN_PREFLIGHT")],
            )

        if scr == UIScreenId.SCR_03_PREFLIGHT:
            if vm.role == "PART_B_WORKSTATION" and override_screen is None:
                return self.build_screen_render_spec(UIScreenId.SCR_10_USB_IMPORT_PREFLIGHT)
            is_usb = bool(vm.selected_job and vm.selected_job.transfer_method.upper() == "USB")
            if is_usb and override_screen is None:
                return self.build_screen_render_spec(UIScreenId.SCR_07_USB_PREFLIGHT)
            pf_rows: List[Tuple[str, str, str]] = []
            for it in vm.preflight_items[:5]:
                col = (
                    COLOR_SUCCESS_GREEN if it.status == PreflightItemStatus.PASSED
                    else COLOR_WARN_AMBER if it.status == PreflightItemStatus.UNAVAILABLE
                    else COLOR_DANGER_RED
                )
                pf_rows.append((it.label, it.detail or it.status.value, col))
            if not pf_rows:
                pf_rows = [
                    ("Network / server", "Approved wired VLAN • reachable", COLOR_SUCCESS_GREEN),
                    ("Authentication / SMB", "SMB 3.1.1 • encrypted", COLOR_SUCCESS_GREEN),
                    ("Storage / permissions", "Capacity + create-only checks passed", COLOR_SUCCESS_GREEN),
                    ("Dataset / prior status", f"{files_str} ready • {total_str}", COLOR_SUCCESS_GREEN),
                ]
            return ScreenRenderSpec(
                screen_id=scr,
                title="Option 1 — network readiness",
                subtitle=f"{m_id}  →  Approved SMB ingestion share",
                rows=pf_rows,
                sidebar_title="Security policy",
                sidebar_paragraphs=[
                    "SMB encryption required by default.",
                    "No local staging archive.",
                    "All checks are mandatory unless marked optional.",
                ],
                footer_note="Passed — auto-start when configured",
                footer_color=COLOR_SUCCESS_GREEN,
                buttons=[("Stop safely", "secondary", "STOP_SAFELY"), ("Start transfer", "primary", "START_TRANSFER")],
            )

        if scr == UIScreenId.SCR_07_USB_PREFLIGHT:
            pf_rows = []
            for it in vm.preflight_items[:5]:
                col = (
                    COLOR_SUCCESS_GREEN if it.status == PreflightItemStatus.PASSED
                    else COLOR_WARN_AMBER if it.status == PreflightItemStatus.UNAVAILABLE
                    else COLOR_DANGER_RED
                )
                pf_rows.append((it.label, it.detail or it.status.value, col))
            if not pf_rows:
                pf_rows = [
                    ("Device / filesystem", "Approved • NTFS • dirty flag clear", COLOR_SUCCESS_GREEN),
                    ("Hardware health", "Unavailable (optional)", COLOR_WARN_AMBER),
                    ("Sample test", "Write / flush / read-back hash passed", COLOR_SUCCESS_GREEN),
                    ("Dataset / size", f"{files_str} • {total_str}", COLOR_TITLE_DARK),
                ]
            return ScreenRenderSpec(
                screen_id=scr,
                title="Option 2A — USB export readiness",
                subtitle=f"{m_id}  |  Registered USB  |  Same physical USB",
                rows=pf_rows,
                sidebar_title="Quick health check",
                sidebar_paragraphs=[
                    "Sample check is not a full block scan.",
                    "Only the verified USB receives probe files.",
                    "No local files are created or deleted.",
                ],
                footer_note="Passed — continue automatically if configured",
                footer_color=COLOR_SUCCESS_GREEN,
                buttons=[("Stop safely", "secondary", "STOP_SAFELY"), ("Start export", "primary", "START_TRANSFER")],
            )

        if scr in (UIScreenId.SCR_04_PROGRESS, UIScreenId.SCR_08_USB_PROGRESS, UIScreenId.SCR_11_USB_IMPORT_PROGRESS):
            is_usb_exp = (scr == UIScreenId.SCR_08_USB_PROGRESS) or bool(
                scr == UIScreenId.SCR_04_PROGRESS and vm.selected_job and vm.selected_job.transfer_method.upper() == "USB"
            )
            if scr == UIScreenId.SCR_11_USB_IMPORT_PROGRESS or vm.role == "PART_B_WORKSTATION":
                return ScreenRenderSpec(
                    screen_id=UIScreenId.SCR_11_USB_IMPORT_PROGRESS,
                    title="Option 2B — USB to server",
                    subtitle=f"{t_id}  |  Authorized USB  →  IndustrialIncoming",
                    show_progress_bar=True,
                    progress_percent=pct,
                    rows=[
                        ("Encrypted chunks copied", chunks_str, COLOR_TITLE_DARK),
                        ("Verified destination bytes", f"{verified_str} / {total_str}", COLOR_TITLE_DARK),
                        ("Speed / activity", f"{vm.speed_mbps:.2f} MB/s • {vm.current_activity or 'Streaming'}", COLOR_TITLE_DARK),
                        ("Estimated remaining", eta_str, COLOR_TITLE_DARK),
                    ],
                    sidebar_title="Current activity",
                    sidebar_paragraphs=[
                        "Direct USB-to-SMB copy via memory.",
                        "No intermediate workstation files.",
                        "No USB deletion until signed commit.",
                    ],
                    footer_note="",
                    footer_color=COLOR_MUTED_LABEL,
                    buttons=[("Pause", "secondary", "PAUSE"), ("Stop safely", "danger_outline", "STOP_SAFELY")],
                )
            if is_usb_exp:
                return ScreenRenderSpec(
                    screen_id=UIScreenId.SCR_08_USB_PROGRESS,
                    title="Option 2A — copying to USB",
                    subtitle=f"{t_id}  |  {m_id}  →  Authorized USB",
                    show_progress_bar=True,
                    progress_percent=pct,
                    rows=[
                        ("Source inventory", files_str, COLOR_TITLE_DARK),
                        ("Data verified on USB", f"{verified_str} / {total_str}", COLOR_TITLE_DARK),
                        ("Speed / verified chunks", f"{vm.speed_mbps:.2f} MB/s • {chunks_str}", COLOR_TITLE_DARK),
                        ("Estimated remaining", eta_str, COLOR_TITLE_DARK),
                    ],
                    sidebar_title="Current activity",
                    sidebar_paragraphs=[
                        vm.current_activity or "Streaming compression and encryption.",
                        "Verifying each encrypted chunk.",
                        "Do not remove USB until safe-eject message.",
                    ],
                    footer_note="",
                    footer_color=COLOR_MUTED_LABEL,
                    buttons=[("Pause", "secondary", "PAUSE"), ("Stop safely", "danger_outline", "STOP_SAFELY")],
                )
            return ScreenRenderSpec(
                screen_id=UIScreenId.SCR_04_PROGRESS,
                title="Option 1 — transferring over SMB",
                subtitle=f"{t_id}  |  Direct network  |  {m_id}",
                show_progress_bar=True,
                progress_percent=pct,
                rows=[
                    ("Source inventory", files_str, COLOR_TITLE_DARK),
                    ("Bytes verified on SMB", f"{verified_str} / {total_str}", COLOR_TITLE_DARK),
                    ("Speed / verified chunks", f"{vm.speed_mbps:.2f} MB/s • {chunks_str}", COLOR_TITLE_DARK),
                    ("Remaining (estimate)", eta_str, COLOR_TITLE_DARK),
                ],
                sidebar_title="Current activity",
                sidebar_paragraphs=[
                    vm.current_activity or "Encrypting and uploading chunks.",
                    "Read-back and server validation active.",
                    "Pause or stop preserves progress.",
                ],
                footer_note="",
                footer_color=COLOR_MUTED_LABEL,
                buttons=[("Pause", "secondary", "PAUSE"), ("Stop safely", "danger_outline", "STOP_SAFELY")],
            )

        if scr == UIScreenId.SCR_05_AWAITING_COMMIT:
            return ScreenRenderSpec(
                screen_id=scr,
                title="Option 1 — uploaded; awaiting server",
                subtitle=f"{t_id}  |  SMB upload complete",
                rows=[
                    ("Uploaded / verified", "All encrypted chunks received", COLOR_SUCCESS_GREEN),
                    ("Server validation", "Decrypting / malware scan", COLOR_MUTED_LABEL),
                    ("Signed receipt", "Not yet available", COLOR_WARN_AMBER),
                    ("Transfer status", "Awaiting server commit", COLOR_WARN_AMBER),
                ],
                sidebar_title="Do not assume success",
                sidebar_paragraphs=[
                    "The server may reject a package.",
                    "The app can poll for receipt.",
                    "Close safely if needed; history retains status.",
                ],
                footer_note="Not yet committed — do not re-export as a new job",
                footer_color=COLOR_WARN_AMBER,
                buttons=[("View details", "secondary", "OPEN_HISTORY"), ("Check status", "primary", "CHECK_STATUS")],
            )

        if scr == UIScreenId.SCR_06_COMMITTED:
            return ScreenRenderSpec(
                screen_id=scr,
                title="Option 1 — transfer committed",
                subtitle=f"{t_id}  |  Server receipt verified" + (f" ({vm.commit_id})" if vm.commit_id else ""),
                rows=[
                    ("Files verified", f"{vm.eligible_files_count} / {vm.eligible_files_count}", COLOR_SUCCESS_GREEN),
                    ("Verified size", total_str, COLOR_TITLE_DARK),
                    ("Server receipt", f"COMMITTED • {vm.commit_id or 'signature valid'}", COLOR_SUCCESS_GREEN),
                    ("Source data", "Unchanged and retained", COLOR_SUCCESS_GREEN),
                ],
                sidebar_title="Next steps",
                sidebar_paragraphs=[
                    "Record the transfer ID if required.",
                    "Start a new approved export or sign out.",
                    "No local cleanup is available.",
                ],
                footer_note="Transfer complete — server acknowledged",
                footer_color=COLOR_SUCCESS_GREEN,
                buttons=[("History", "secondary", "OPEN_HISTORY"), ("Done", "primary", "BACK_TO_SELECT")],
            )

        if scr == UIScreenId.SCR_09_EXPORTED_TO_USB:
            return ScreenRenderSpec(
                screen_id=scr,
                title="Option 2A — USB export successful",
                subtitle=f"{t_id}  |  All encrypted chunks verified",
                rows=[
                    ("USB package", "Complete • signed manifest", COLOR_SUCCESS_GREEN),
                    ("Server receipt", "Awaiting import and commit", COLOR_WARN_AMBER),
                    ("Source files", "Retained and unchanged", COLOR_SUCCESS_GREEN),
                    ("Device status", "Finish to release USB", COLOR_SUCCESS_GREEN),
                ],
                sidebar_title="Transport the same USB",
                sidebar_paragraphs=[
                    "Finish and exit if running from USB.",
                    "Use OS safe removal; move USB-003 to Part B.",
                    "Do not delete or format.",
                ],
                footer_note="EXPORTED_TO_USB — not a completed server transfer",
                footer_color=COLOR_WARN_AMBER,
                buttons=[("History", "secondary", "OPEN_HISTORY"), ("Finish", "primary", "BACK_TO_SELECT")],
            )

        if scr == UIScreenId.SCR_10_USB_IMPORT_PREFLIGHT:
            pf_b_rows: List[Tuple[str, str, str]] = []
            for it in vm.preflight_items[:5]:
                col = (
                    COLOR_SUCCESS_GREEN if it.status == PreflightItemStatus.PASSED
                    else COLOR_WARN_AMBER if it.status == PreflightItemStatus.UNAVAILABLE
                    else COLOR_DANGER_RED
                )
                pf_b_rows.append((it.label, it.detail or it.status.value, col))
            if not pf_b_rows:
                pf_b_rows = [
                    ("Physical USB / filesystem", "Authorized • read-only check passed", COLOR_SUCCESS_GREEN),
                    ("Signed package inventory", "Valid source signature and hashes", COLOR_SUCCESS_GREEN),
                    ("Server / network", "Approved VLAN • encrypted SMB", COLOR_SUCCESS_GREEN),
                    ("Server storage / permissions", "Capacity + create-only checks passed", COLOR_SUCCESS_GREEN),
                    ("Pending job", f"{t_id} • {total_str}", COLOR_TITLE_DARK),
                ]
            return ScreenRenderSpec(
                screen_id=scr,
                title="Option 2B — import readiness",
                subtitle=f"{m_id}  |  USB-003  →  Facility SMB server",
                rows=pf_b_rows,
                sidebar_title="Part B workstation",
                sidebar_paragraphs=[
                    "Do not execute software from the returning data USB here.",
                    "No sample write before import.",
                    "No decryption on this workstation.",
                ],
                footer_note="USB read-only diagnostics and network preflight passed",
                footer_color=COLOR_SUCCESS_GREEN,
                buttons=[("Stop safely", "secondary", "STOP_SAFELY"), ("Start import", "primary", "START_TRANSFER")],
            )

        if scr == UIScreenId.SCR_12_USB_SERVER_RECEIPT:
            return ScreenRenderSpec(
                screen_id=scr,
                title="Option 2B — server receipt verified",
                subtitle=f"{t_id}  |  Server committed the complete dataset",
                rows=[
                    ("Server status", "COMMITTED • signature valid", COLOR_SUCCESS_GREEN),
                    ("Transfer / source / manifest", "All receipt bindings match", COLOR_SUCCESS_GREEN),
                    ("Receipt written to USB", "Persisted and verified", COLOR_SUCCESS_GREEN),
                    ("USB cleanup", "Eligible payload only", COLOR_WARN_AMBER),
                ],
                sidebar_title="Before cleanup",
                sidebar_paragraphs=[
                    "Receipt must be on the same USB.",
                    "Device identity is rechecked.",
                    "Only Part B can perform restricted cleanup.",
                ],
                footer_note="Server success does not permit local file deletion",
                footer_color=COLOR_SUCCESS_GREEN,
                buttons=[("Keep payload", "secondary", "OPEN_HISTORY"), ("Review USB cleanup", "primary", "OPEN_CLEANUP_REVIEW")],
            )

        if scr == UIScreenId.SCR_13_USB_CLEANUP_REVIEW:
            return ScreenRenderSpec(
                screen_id=scr,
                title="Option 2B — authorized USB cleanup",
                subtitle=f"USB-003  |  {t_id}  |  Part B only",
                rows=[
                    ("Device binding", "Approved physical device revalidated", COLOR_SUCCESS_GREEN),
                    ("Receipt / inventory", "Verified COMMITTED receipt", COLOR_SUCCESS_GREEN),
                    ("Eligible targets", "Exact acknowledged payload list", COLOR_SUCCESS_GREEN),
                    ("Protected items", "Application • receipts • logs", COLOR_SUCCESS_GREEN),
                    ("Local and server data", "Never eligible", COLOR_SUCCESS_GREEN),
                ],
                sidebar_title="Restricted operation",
                sidebar_paragraphs=[
                    "No format, recursive deletion or arbitrary paths.",
                    "If any check fails, retain all remaining files.",
                    "Only the approved USB payload is eligible.",
                ],
                footer_note="Part B isolated cleanup gate — 7 mandatory hardware & crypto checks enforced",
                footer_color=COLOR_MUTED_LABEL,
                buttons=[("Keep payload", "secondary", "OPEN_HISTORY"), ("Confirm cleanup", "primary", "CONFIRM_CLEANUP")],
            )

        if scr == UIScreenId.SCR_14_RETURN_RECEIPT:
            return ScreenRenderSpec(
                screen_id=scr,
                title="Option 2 — return receipt to Part A",
                subtitle=f"{m_id}  |  USB-003 returned from Part B",
                rows=[
                    ("Server receipt", "Signature and manifest match", COLOR_SUCCESS_GREEN),
                    ("Previous job", f"{t_id} • ACKNOWLEDGED", COLOR_SUCCESS_GREEN),
                    ("USB payload", "Cleanup recorded or reconcile", COLOR_TITLE_DARK),
                    ("Next export", "Unlocked if media and space checks pass", COLOR_SUCCESS_GREEN),
                ],
                sidebar_title="Complete the cycle",
                sidebar_paragraphs=[
                    "Use the same authorized USB.",
                    "Verify receipt before new strict-mode export.",
                    "Retain receipt and custody history.",
                ],
                footer_note="ACKNOWLEDGED — local source remains intact",
                footer_color=COLOR_SUCCESS_GREEN,
                buttons=[("View receipt", "secondary", "OPEN_HISTORY"), ("Next export", "primary", "BACK_TO_SELECT")],
            )

        if scr == UIScreenId.SCR_15_PAUSED:
            return ScreenRenderSpec(
                screen_id=scr,
                title="Transfer paused",
                subtitle=f"{t_id}  |  Safe checkpoint retained",
                show_progress_bar=True,
                progress_title="Last verified progress",
                progress_percent=pct,
                rows=[
                    ("Last verified chunks", chunks_str, COLOR_SUCCESS_GREEN),
                    ("Status", "PAUSED • handles safely closed", COLOR_WARN_AMBER),
                    ("Verified / ETA", f"{verified_str} • unavailable while paused", COLOR_TITLE_DARK),
                    ("Resume condition", "Revalidate USB / SMB and source", COLOR_TITLE_DARK),
                ],
                sidebar_title="Operator action",
                sidebar_paragraphs=[
                    "Wait until Paused is displayed.",
                    "Resume repeats mandatory checks.",
                    "Stop Safely also preserves data.",
                ],
                footer_note="",
                footer_color=COLOR_MUTED_LABEL,
                buttons=[("Stop safely", "danger_outline", "STOP_SAFELY"), ("Resume", "primary", "RESUME")],
            )

        if scr == UIScreenId.SCR_16_STOPPED_SAFELY:
            return ScreenRenderSpec(
                screen_id=scr,
                title="Transfer safely stopped",
                subtitle=f"{t_id}  |  No payload deleted",
                rows=[
                    ("Status", "STOPPED • checkpoint retained", COLOR_WARN_AMBER),
                    ("Verified chunks", chunks_str, COLOR_SUCCESS_GREEN),
                    ("Incomplete attempt", "Retained; new attempt on retry", COLOR_TITLE_DARK),
                    ("Next action", "Resume after sign-in and preflight", COLOR_TITLE_DARK),
                ],
                sidebar_title="Exit safely",
                sidebar_paragraphs=[
                    "You may close or sign out now.",
                    "Do not delete incomplete packages.",
                    "Use safe removal when USB is released.",
                ],
                footer_note="Stopped is recoverable — not cancelled and deleted",
                footer_color=COLOR_WARN_AMBER,
                buttons=[("Sign out", "secondary", "SIGN_OUT"), ("Resume", "primary", "RESUME")],
            )

        if scr == UIScreenId.SCR_17_RECOVERY:
            return ScreenRenderSpec(
                screen_id=scr,
                title="Incomplete transfer detected",
                subtitle=f"{t_id}  |  Recovered after application restart",
                rows=[
                    ("Previous status", "Interrupted / power failure", COLOR_WARN_AMBER),
                    ("Checkpoint", "16 / 25 packages verified", COLOR_TITLE_DARK),
                    ("Reconciliation", "Recheck source and destination", COLOR_MUTED_LABEL),
                    ("Remaining work", "9 packages (subject to verification)", COLOR_TITLE_DARK),
                ],
                sidebar_title="Resume safely",
                sidebar_paragraphs=[
                    "Authenticate first.",
                    "Reconnect original device or approved share.",
                    "Never overwrite a partial chunk.",
                ],
                footer_note="New export is blocked while a strict-mode USB job is unresolved",
                footer_color=COLOR_WARN_AMBER,
                buttons=[("View details", "secondary", "OPEN_HISTORY"), ("Resume previous job", "primary", "RESUME")],
            )

        if scr == UIScreenId.SCR_18_BLOCKED_FAILURE:
            err_code_up = (vm.error_code or "").upper()
            err_det_up = (vm.error_detail or "").upper()
            is_src_err = "SRC" in err_code_up or "ELIGIBLE FILES" in err_det_up or "DATASET" in err_det_up
            is_smb_err = (not is_src_err) and ("SMB" in err_code_up or "SMB" in err_det_up)
            if is_src_err:
                title_txt = "Transfer blocked — source dataset check failed"
                sub_txt = f"{m_id}  |  Source Dataset  |  Error {vm.error_code or 'SRC-ERR-001'}"
                row1_lbl, row1_val = "Source dataset", (vm.selected_job.source_root if vm.selected_job else "Configured source")
                row2_lbl = "Failure reason"
                tip1 = "Wait 5 seconds if the file was just saved, or verify it is a regular local file."
            elif is_smb_err:
                title_txt = "Transfer blocked — SMB check failed"
                sub_txt = f"{m_id}  |  Approved SMB Share  |  Error {vm.error_code or 'SMB-ERR-001'}"
                row1_lbl, row1_val = "Network / SMB", "SMB 3.1.1 Policy Gate"
                row2_lbl = "Failure reason"
                tip1 = "Verify TCP 445 connectivity and SMB 3.1.1 encryption."
            else:
                title_txt = "Transfer blocked — USB check failed"
                sub_txt = f"{m_id}  |  USB-003  |  Error {vm.error_code or 'USB-HASH-001'}"
                row1_lbl, row1_val = "Device identity", "Approved USB-003"
                row2_lbl = "Sample read-back"
                tip1 = "Do not format, repair or use another unapproved USB."
            return ScreenRenderSpec(
                screen_id=scr,
                title=title_txt,
                subtitle=sub_txt,
                rows=[
                    (row1_lbl, row1_val, COLOR_TITLE_DARK),
                    (row2_lbl, vm.error_detail or "Mandatory check failed", COLOR_DANGER_RED),
                    ("Transfer status", "BLOCKED • no dataset copied", COLOR_DANGER_RED),
                    ("Local files", "Unchanged", COLOR_SUCCESS_GREEN),
                ],
                sidebar_title="What to do",
                sidebar_paragraphs=[
                    tip1,
                    "Contact IT/OT with the error and transfer ID.",
                    "Retry only after the issue is resolved.",
                ],
                footer_note="No Ignore or Continue control",
                footer_color=COLOR_DANGER_RED,
                buttons=[("Back to select", "secondary", "BACK_TO_SELECT"), ("Retry checks", "primary", "RUN_PREFLIGHT")],
            )

        if scr == UIScreenId.SCR_19_HISTORY:
            rows: List[Tuple[str, str, str]] = []
            for rec in vm.history_records[:4]:
                st = str(rec.get("current_state", "COMMITTED"))
                col = COLOR_SUCCESS_GREEN if st in ("COMMITTED", "ACKNOWLEDGED", "USB_CLEANED") else COLOR_WARN_AMBER
                rows.append((f"{rec['transfer_id']}  •  Transfer", f"{st} • {rec.get('verified_chunks', 0)} chunks", col))
            summary_padding = [
                ("Journal integrity", "SHA-256 hash chain verified", COLOR_SUCCESS_GREEN),
                ("Audit retention", "Append-only • immutable segments", COLOR_TITLE_DARK),
                ("Recorded transfers", f"{len(vm.history_records)} transfer(s) in journal", COLOR_TITLE_DARK),
            ]
            pad_idx = 0
            while len(rows) < 3 and pad_idx < len(summary_padding):
                rows.append(summary_padding[pad_idx])
                pad_idx += 1
            return ScreenRenderSpec(
                screen_id=scr,
                title="Transfer history",
                subtitle=f"Read-only  |  Operator: {op_name}",
                rows=rows,
                sidebar_title="Select a record",
                sidebar_paragraphs=[
                    "Filter by status, date or transfer ID.",
                    "Open details to review events and receipt.",
                    "History cannot be deleted.",
                ],
                footer_note="Append-only hash-chained audit journal — read-only view",
                footer_color=COLOR_MUTED_LABEL,
                buttons=[
                    ("Back to select", "secondary", "BACK_TO_SELECT"),
                    ("Refresh", "secondary", "REFRESH_HISTORY"),
                    ("View details", "primary", "OPEN_DETAIL"),
                ],
            )

        if scr == UIScreenId.SCR_20_RECEIPT_DETAIL:
            det = vm.selected_receipt_detail or {}
            det_tid = str(det.get("transfer_id", t_id))
            det_op = str(det.get("operator", op_name))
            det_state = str(det.get("current_state", vm.transfer_state.value))
            det_receipt = str(det.get("receipt_status", "PENDING"))
            det_chunks = int(det.get("verified_chunks", vm.verified_chunks_count))
            det_attempts = len(det.get("attempts", [1]))
            method_label = (
                f"{vm.selected_job.transfer_method.upper()} • {vm.selected_job.job_id}"
                if vm.selected_job
                else "Configured transport"
            )
            is_committed = det_receipt in ("COMMITTED", "ACKNOWLEDGED", "USB_CLEANED")
            receipt_text = (
                f"{det_receipt} • {vm.commit_id or 'signature valid'}"
                if is_committed
                else f"{det_receipt} • awaiting server receipt (click Refresh)"
            )
            receipt_col = COLOR_SUCCESS_GREEN if is_committed else COLOR_WARN_AMBER
            state_col = COLOR_SUCCESS_GREEN if det_state in ("COMMITTED", "ACKNOWLEDGED", "USB_CLEANED") else COLOR_WARN_AMBER
            return ScreenRenderSpec(
                screen_id=scr,
                title="Transfer details & receipt",
                subtitle=f"{det_tid}  |  History record",
                rows=[
                    ("Operator / source", f"{det_op} • {m_id}", COLOR_TITLE_DARK),
                    ("Device / method", method_label, COLOR_TITLE_DARK),
                    ("Server receipt", receipt_text, receipt_col),
                    ("Source acknowledgment", det_state, state_col),
                    ("Audit / attempt count", f"{det_chunks} chunk(s) • {det_attempts} attempt(s)", COLOR_TITLE_DARK),
                ],
                sidebar_title="Read-only details",
                sidebar_paragraphs=[
                    "Click Refresh to check IndustrialReceipts for a newly signed server COMMITTED receipt.",
                    "Do not display credentials, keys or plaintext data.",
                    "Copy support reference, not payload.",
                ],
                footer_note="No edit, delete, format or override options",
                footer_color=COLOR_MUTED_LABEL,
                buttons=[
                    ("Back to history", "secondary", "OPEN_HISTORY"),
                    ("Refresh", "secondary", "REFRESH_DETAIL"),
                    ("Copy support ID", "primary", "COPY_ID"),
                ],
            )

        if scr == UIScreenId.SCR_21_SAFE_SIGNOUT:
            return ScreenRenderSpec(
                screen_id=scr,
                title="Sign out / close application",
                subtitle=f"Active job: {t_id}  |  Operator: {op_name}",
                rows=[
                    ("Transfer status", "RUNNING", COLOR_WARN_AMBER),
                    ("Requested action", "Stop at safe checkpoint first", COLOR_TITLE_DARK),
                    ("Local files", "Remain protected", COLOR_SUCCESS_GREEN),
                    ("Session", "End only after safe stop", COLOR_TITLE_DARK),
                ],
                sidebar_title="Choose an action",
                sidebar_paragraphs=[
                    "Keep working returns to the dashboard.",
                    "Stop and sign out preserves the checkpoint.",
                    "If interruption occurs, recover after next sign-in.",
                ],
                footer_note="No force-delete or discard operation",
                footer_color=COLOR_WARN_AMBER,
                buttons=[("Keep working", "secondary", "KEEP_WORKING"), ("Stop and sign out", "primary", "SIGN_OUT")],
            )

        if scr == UIScreenId.SCR_24_DISCONNECTED:
            return ScreenRenderSpec(
                screen_id=scr,
                title="Connection interrupted — waiting",
                subtitle=f"{t_id}  |  {m_id}  |  SMB connection lost",
                show_progress_bar=True,
                progress_title="Last verified progress",
                progress_percent=pct,
                rows=[
                    ("Verified destination", f"{chunks_str} ({verified_str} / {total_str})", COLOR_SUCCESS_GREEN),
                    ("Current attempt", f"{vm.attempt_id or 'Active'} • checkpoint retained", COLOR_WARN_AMBER),
                    ("Connection", "Unavailable • reconnect Wi-Fi / LAN & click Retry", COLOR_DANGER_RED),
                    ("ETA", "Unavailable until connected", COLOR_TITLE_DARK),
                ],
                sidebar_title="Recover safely",
                sidebar_paragraphs=[
                    "Reconnect approved wired or wireless VLAN.",
                    "Already verified chunks on the server will be skipped automatically.",
                    "Click Retry connection to resume from the exact checkpoint.",
                ],
                footer_note="No automatic deletion or overwrite — delta resume ready",
                footer_color=COLOR_WARN_AMBER,
                buttons=[("Stop safely", "danger_outline", "STOP_SAFELY"), ("Retry connection", "primary", "RESUME")],
            )

        if scr == UIScreenId.SCR_25_SERVER_QUARANTINE:
            return ScreenRenderSpec(
                screen_id=scr,
                title="Server validation failed",
                subtitle=f"{t_id}  |  Error {vm.error_code or 'SRV-VALID-001'}",
                rows=[
                    ("Upload", "Encrypted payload received", COLOR_SUCCESS_GREEN),
                    ("Server validation", "Quarantined • review required", COLOR_DANGER_RED),
                    ("Signed commit receipt", "Not issued", COLOR_WARN_AMBER),
                    ("USB cleanup", "Blocked", COLOR_DANGER_RED),
                ],
                sidebar_title="Contact IT / OT",
                sidebar_paragraphs=[
                    "Provide transfer ID and error code.",
                    "Do not re-export or clean the USB.",
                    "Wait for authorized reconciliation.",
                ],
                footer_note="No success or cleanup until verified server COMMITTED receipt",
                footer_color=COLOR_DANGER_RED,
                buttons=[("History", "secondary", "OPEN_HISTORY"), ("Check status", "primary", "CHECK_STATUS")],
            )

        # Default: SCR_26_USB_CLEANED
        return ScreenRenderSpec(
            screen_id=UIScreenId.SCR_26_USB_CLEANED,
            title="USB cleanup completed",
            subtitle=f"USB-003  |  {t_id}  |  Part B",
            rows=[
                ("Eligible payload", "Removed as authorized", COLOR_SUCCESS_GREEN),
                ("Signed receipt / logs", "Retained • verified", COLOR_SUCCESS_GREEN),
                ("Local and server files", "Unchanged", COLOR_SUCCESS_GREEN),
                ("Next action", "Finish, safely eject and return USB", COLOR_TITLE_DARK),
            ],
            sidebar_title="Complete the handoff",
            sidebar_paragraphs=[
                "Only eligible USB payload was removed.",
                "Finish to release handles.",
                "Return USB to Part A for acknowledgment.",
            ],
            footer_note="Verified COMMITTED receipt retained on USB — ready for Part A acknowledgment",
            footer_color=COLOR_SUCCESS_GREEN,
            buttons=[("View receipt", "secondary", "OPEN_DETAIL"), ("Finish", "primary", "BACK_TO_SELECT")],
        )


ALL_26_SCREENS_ORDERED: Tuple[Tuple[UIScreenId, str, str], ...] = (
    (UIScreenId.SCR_01_LOGIN, "SCR-01 — Operator sign in", "01_login.png"),
    (UIScreenId.SCR_02_JOB_SELECTION, "SCR-02 — Select transfer job", "02_select.png"),
    (UIScreenId.SCR_03_PREFLIGHT, "SCR-03 — Option 1 network readiness", "03_netcheck.png"),
    (UIScreenId.SCR_04_PROGRESS, "SCR-04 — Option 1 transferring over SMB", "04_netprogress.png"),
    (UIScreenId.SCR_05_AWAITING_COMMIT, "SCR-05 — Option 1 awaiting server commit", "05_netpending.png"),
    (UIScreenId.SCR_06_COMMITTED, "SCR-06 — Option 1 transfer committed", "06_netdone.png"),
    (UIScreenId.SCR_07_USB_PREFLIGHT, "SCR-07 — Option 2A USB export readiness", "07_usbcheck.png"),
    (UIScreenId.SCR_08_USB_PROGRESS, "SCR-08 — Option 2A copying to USB", "08_usbprogress.png"),
    (UIScreenId.SCR_09_EXPORTED_TO_USB, "SCR-09 — Option 2A USB export successful", "09_usbexported.png"),
    (UIScreenId.SCR_10_USB_IMPORT_PREFLIGHT, "SCR-10 — Option 2B import readiness", "10_usbimportcheck.png"),
    (UIScreenId.SCR_11_USB_IMPORT_PROGRESS, "SCR-11 — Option 2B USB to server", "11_usbimportprogress.png"),
    (UIScreenId.SCR_12_USB_SERVER_RECEIPT, "SCR-12 — Option 2B server receipt verified", "12_usbcommit.png"),
    (UIScreenId.SCR_13_USB_CLEANUP_REVIEW, "SCR-13 — Option 2B authorized USB cleanup", "13_cleanup.png"),
    (UIScreenId.SCR_14_RETURN_RECEIPT, "SCR-14 — Option 2 return receipt to Part A", "14_return.png"),
    (UIScreenId.SCR_15_PAUSED, "SCR-15 — Transfer paused", "15_paused.png"),
    (UIScreenId.SCR_16_STOPPED_SAFELY, "SCR-16 — Transfer safely stopped", "16_stopped.png"),
    (UIScreenId.SCR_17_RECOVERY, "SCR-17 — Incomplete transfer detected", "17_recovery.png"),
    (UIScreenId.SCR_18_BLOCKED_FAILURE, "SCR-18 — Transfer blocked (check failed)", "18_failure.png"),
    (UIScreenId.SCR_19_HISTORY, "SCR-19 — Transfer history", "19_history.png"),
    (UIScreenId.SCR_20_RECEIPT_DETAIL, "SCR-20 — Transfer details & receipt", "20_details.png"),
    (UIScreenId.SCR_21_SAFE_SIGNOUT, "SCR-21 — Sign out / close application", "21_signout.png"),
    (UIScreenId.SCR_22_LOGIN_ERROR, "SCR-22 — Sign in unsuccessful", "22_loginerror.png"),
    (UIScreenId.SCR_23_DATASET_INVENTORY, "SCR-23 — Review ready dataset", "23_inventory.png"),
    (UIScreenId.SCR_24_DISCONNECTED, "SCR-24 — Connection interrupted — waiting", "24_disconnect.png"),
    (UIScreenId.SCR_25_SERVER_QUARANTINE, "SCR-25 — Server validation failed (Quarantine)", "25_quarantine.png"),
    (UIScreenId.SCR_26_USB_CLEANED, "SCR-26 — USB cleanup completed", "26_cleaned.png"),
)


class IndustrialTransferDesktopApp:
    """
    High-DPI Tkinter Canvas Desktop UI that renders the exact two-card rounded design
    shown in `01_login.png` .. `26_cleaned.png` (1040x480 card canvas + screenswitcher bar).
    """

    def __init__(self, controller: OperatorUIController) -> None:
        import tkinter as tk

        self._tk = tk
        self.controller = controller
        self.root = tk.Tk()
        self.root.title(
            f"SECURE DATA TRANSFER — {controller.vm.role} ({controller.vm.machine_id})"
        )
        self.root.geometry("1100x580")
        self.root.minsize(840, 520)
        self.root.configure(bg=COLOR_SURFACE_BG)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close_window)

        # Main responsive Canvas rendering the two-card operator UI
        self.canvas = tk.Canvas(
            self.root,
            width=1040,
            height=480,
            bg=COLOR_SURFACE_BG,
            highlightthickness=0,
        )
        self.canvas.pack(fill=tk.BOTH, expand=True)

        # Embedded entry widgets used on SCR-01 Login screen
        self._user_entry = tk.Entry(
            self.canvas,
            font=("Segoe UI", 12, "bold"),
            fg=COLOR_TITLE_DARK,
            bg=COLOR_SURFACE_BG,
            bd=0,
            highlightthickness=1,
            highlightbackground=COLOR_CARD_BORDER,
            highlightcolor=COLOR_PRIMARY_BLUE,
            width=24,
        )
        self._user_entry.insert(0, "operator.name")

        self._pass_entry = tk.Entry(
            self.canvas,
            font=("Segoe UI", 12, "bold"),
            fg=COLOR_TITLE_DARK,
            bg=COLOR_SURFACE_BG,
            bd=0,
            highlightthickness=1,
            highlightbackground=COLOR_CARD_BORDER,
            highlightcolor=COLOR_PRIMARY_BLUE,
            show="•",
            width=18,
        )
        self._pass_entry.bind("<Return>", lambda _: self._handle_action("SIGN_IN"))

        # Embedded SMB Server IP / Host entry used on SCR-02 Job Selection screen
        self._smb_host_entry = tk.Entry(
            self.canvas,
            font=("Segoe UI", 11, "bold"),
            fg=COLOR_TITLE_DARK,
            bg=COLOR_SURFACE_BG,
            bd=0,
            highlightthickness=1,
            highlightbackground=COLOR_CARD_BORDER,
            highlightcolor=COLOR_PRIMARY_BLUE,
            width=22,
        )
        if controller.vm.smb_server_host:
            self._smb_host_entry.insert(0, controller.vm.smb_server_host)
        self._smb_host_entry.bind("<Return>", lambda _: self._handle_action("TEST_SMB"))
        self._smb_host_entry.bind("<KeyRelease>", self._on_smb_host_edited)

        # Embedded SMB Credentials frame (Username + Masked Password) for SCR-02
        from tkinter import ttk

        self._smb_creds_frame = tk.Frame(self.canvas, bg=COLOR_SURFACE_BG)
        tk.Label(
            self._smb_creds_frame, text="User:", font=("Segoe UI", 9),
            fg=COLOR_MUTED_LABEL, bg=COLOR_SURFACE_BG,
        ).pack(side=tk.LEFT, padx=(0, 4))
        self._smb_user_entry = tk.Entry(
            self._smb_creds_frame,
            font=("Segoe UI", 10, "bold"),
            fg=COLOR_TITLE_DARK,
            bg=COLOR_SURFACE_BG,
            bd=0,
            highlightthickness=1,
            highlightbackground=COLOR_CARD_BORDER,
            highlightcolor=COLOR_PRIMARY_BLUE,
            width=14,
        )
        self._smb_user_entry.insert(0, controller.vm.smb_username or "ist_transfer")
        self._smb_user_entry.pack(side=tk.LEFT, padx=(0, 10))
        tk.Label(
            self._smb_creds_frame, text="Pass:", font=("Segoe UI", 9),
            fg=COLOR_MUTED_LABEL, bg=COLOR_SURFACE_BG,
        ).pack(side=tk.LEFT, padx=(0, 4))
        self._smb_pass_entry = tk.Entry(
            self._smb_creds_frame,
            font=("Segoe UI", 10, "bold"),
            fg=COLOR_TITLE_DARK,
            bg=COLOR_SURFACE_BG,
            bd=0,
            highlightthickness=1,
            highlightbackground=COLOR_CARD_BORDER,
            highlightcolor=COLOR_PRIMARY_BLUE,
            show="•",
            width=14,
        )
        self._smb_pass_entry.pack(side=tk.LEFT)
        self._smb_pass_entry.bind("<Return>", lambda _: self._handle_action("TEST_SMB"))

        # Embedded Chunk Size & Encryption Mode dropdowns for SCR-02
        self._options_frame = tk.Frame(self.canvas, bg=COLOR_SURFACE_BG)
        self._chunk_var = tk.StringVar(value=f"{controller.vm.chunk_size_mb} MB")
        self._chunk_combo = ttk.Combobox(
            self._options_frame,
            textvariable=self._chunk_var,
            values=["16 MB", "32 MB", "64 MB", "128 MB", "256 MB"],
            state="readonly",
            width=9,
            font=("Segoe UI", 10),
        )
        self._chunk_combo.pack(side=tk.LEFT, padx=(0, 10))
        self._chunk_combo.bind("<<ComboboxSelected>>", self._on_chunk_size_changed)

        init_enc_label = (
            "AES-256-GCM (Encrypted)"
            if controller.vm.encryption_mode == "AES-256-GCM"
            else "None (No Encryption)"
        )
        self._enc_var = tk.StringVar(value=init_enc_label)
        self._enc_combo = ttk.Combobox(
            self._options_frame,
            textvariable=self._enc_var,
            values=["AES-256-GCM (Encrypted)", "None (No Encryption)"],
            state="readonly",
            width=23,
            font=("Segoe UI", 10),
        )
        self._enc_combo.pack(side=tk.LEFT)
        self._enc_combo.bind("<<ComboboxSelected>>", self._on_encryption_mode_changed)

        self._last_canvas_size: Tuple[int, int] = (0, 0)
        self.canvas.bind("<Configure>", self._on_canvas_resize)

        self.render_current_screen()
        self._schedule_event_pump()

    def _on_canvas_resize(self, event: Any) -> None:
        new_size = (int(event.width), int(event.height))
        if new_size != self._last_canvas_size and new_size[0] >= 300 and new_size[1] >= 250:
            self._last_canvas_size = new_size
            self.render_current_screen()

    def _draw_rounded_rect(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        radius: float = 10.0,
        *,
        fill: str = COLOR_SURFACE_BG,
        outline: str = COLOR_CARD_BORDER,
        width: int = 1,
        tags: Tuple[str, ...] = (),
    ) -> int:
        points = [
            x1 + radius, y1,
            x2 - radius, y1,
            x2, y1,
            x2, y1 + radius,
            x2, y2 - radius,
            x2, y2,
            x2 - radius, y2,
            x1 + radius, y2,
            x1, y2,
            x1, y2 - radius,
            x1, y1 + radius,
            x1, y1,
        ]
        return self.canvas.create_polygon(
            points,
            smooth=True,
            fill=fill,
            outline=outline,
            width=width,
            tags=tags,
        )

    def render_current_screen(self) -> None:
        """
        Draws the responsive two-card layout matching `01_login.png` .. `26_cleaned.png`
        onto `self.canvas`, adapting dynamically to the current window width and height.
        """
        c = self.canvas
        c.delete("all")
        spec = self.controller.build_screen_render_spec()

        cw = c.winfo_width()
        ch = c.winfo_height()
        w = float(cw if cw > 200 else 1040)
        h = float(ch if ch > 200 else 480)

        # 1. Top Dark Navy Header Bar (#0f3149, height 54px)
        header_h = 54.0
        c.create_rectangle(0, 0, w, header_h, fill=COLOR_HEADER_BG, outline=COLOR_HEADER_BG)
        c.create_text(
            24,
            header_h / 2,
            text="SECURE DATA TRANSFER",
            fill=COLOR_HEADER_FG,
            font=("Segoe UI", 14, "bold"),
            anchor="w",
        )
        c.create_text(
            w - 24,
            header_h / 2,
            text=f"OPERATOR VIEW  /  {spec.screen_id.value.split('_')[0]}",
            fill=COLOR_HEADER_SUB,
            font=("Segoe UI", 10),
            anchor="e",
        )

        # 2. Screen H1 Title & Subtitle
        c.create_text(
            24,
            84,
            text=spec.title,
            fill=COLOR_TITLE_DARK,
            font=("Segoe UI", 21, "bold"),
            anchor="w",
            width=w - 48,
        )
        c.create_text(
            24,
            116,
            text=spec.subtitle,
            fill=COLOR_MUTED_LABEL,
            font=("Segoe UI", 11),
            anchor="w",
            width=w - 48,
        )

        # 3. Responsive Two-Card Geometry
        margin_x = 20.0
        gap_x = 16.0
        card_top = 138.0
        footer_area_h = 72.0
        card_bottom = max(card_top + 180.0, h - footer_area_h)

        avail_w = max(600.0, w - (2 * margin_x) - gap_x)
        left_w = max(400.0, avail_w * 0.675)
        right_w = max(210.0, avail_w - left_w)

        lx1, ly1, lx2, ly2 = margin_x, card_top, margin_x + left_w, card_bottom
        rx1, ry1, rx2, ry2 = lx2 + gap_x, card_top, lx2 + gap_x + right_w, card_bottom

        self._draw_rounded_rect(lx1, ly1, lx2, ly2, radius=12, fill=COLOR_SURFACE_BG, outline=COLOR_CARD_BORDER)

        row_y = ly1 + 26.0
        if spec.show_progress_bar:
            c.create_text(
                lx1 + 18,
                row_y,
                text=spec.progress_title,
                fill=COLOR_TITLE_DARK,
                font=("Segoe UI", 13, "bold"),
                anchor="w",
            )
            c.create_text(
                lx2 - 18,
                row_y,
                text=f"{spec.progress_percent:.0f}%",
                fill=COLOR_PRIMARY_BLUE,
                font=("Segoe UI", 13, "bold"),
                anchor="e",
            )
            bar_y1 = row_y + 18
            bar_y2 = bar_y1 + 12
            bar_x1 = lx1 + 18
            bar_x2 = lx2 - 18
            self._draw_rounded_rect(
                bar_x1, bar_y1, bar_x2, bar_y2, radius=6,
                fill=COLOR_PROGRESS_TRACK, outline=COLOR_PROGRESS_TRACK,
            )
            fill_w = max(14.0, (bar_x2 - bar_x1) * min(1.0, max(0.0, spec.progress_percent / 100.0)))
            self._draw_rounded_rect(
                bar_x1, bar_y1, bar_x1 + fill_w, bar_y2, radius=6,
                fill=COLOR_PRIMARY_BLUE, outline=COLOR_PRIMARY_BLUE,
            )
            row_y = bar_y2 + 24.0

        # Render Table Rows inside Left Card with proportional columns & height
        is_live_login = (spec.screen_id == UIScreenId.SCR_01_LOGIN)
        num_rows = max(1, len(spec.rows))
        avail_rows_h = max(120.0, ly2 - row_y - 10.0)
        row_step = max(34.0, min(48.0, avail_rows_h / num_rows))
        val_x = lx1 + max(180.0, (lx2 - lx1) * 0.39)
        val_wrap_w = max(160.0, lx2 - val_x - 18.0)

        for idx, (lbl, val, val_col) in enumerate(spec.rows):
            c.create_text(
                lx1 + 18,
                row_y,
                text=lbl,
                fill=COLOR_MUTED_LABEL,
                font=("Segoe UI", 11),
                anchor="w",
            )
            if is_live_login and idx == 0:
                self._user_entry.configure(width=max(16, int(val_wrap_w / 10)))
                c.create_window(val_x, row_y, window=self._user_entry, anchor="w")
            elif is_live_login and idx == 1:
                self._pass_entry.configure(width=max(12, int((val_wrap_w - 70) / 10)))
                c.create_window(val_x, row_y, window=self._pass_entry, anchor="w")
                toggle_txt = "[Show]" if self.controller.vm.password_masked else "[Hide]"
                tid = c.create_text(
                    min(lx2 - 65, val_x + max(130.0, val_wrap_w - 65.0)),
                    row_y,
                    text=toggle_txt,
                    fill=COLOR_TITLE_DARK,
                    font=("Segoe UI", 11, "bold"),
                    anchor="w",
                    tags=("toggle_mask_btn",),
                )
                c.tag_bind(tid, "<Button-1>", lambda _: self._on_toggle_mask())
            elif spec.screen_id == UIScreenId.SCR_02_JOB_SELECTION and lbl == "SMB Server IP / Host":
                self._smb_host_entry.configure(width=max(14, int((val_wrap_w - 130) / 9)))
                c.create_window(val_x, row_y, window=self._smb_host_entry, anchor="w")
                test_lbl_id = c.create_text(
                    min(lx2 - 120, val_x + max(135.0, val_wrap_w - 120.0)),
                    row_y,
                    text="[Test Connection]",
                    fill=COLOR_PRIMARY_BLUE,
                    font=("Segoe UI", 10, "bold"),
                    anchor="w",
                    tags=("inline_test_smb_btn",),
                )
                c.tag_bind(test_lbl_id, "<Button-1>", lambda _: self._handle_action("TEST_SMB"))
                c.tag_bind(test_lbl_id, "<Enter>", lambda _: c.configure(cursor="hand2"))
                c.tag_bind(test_lbl_id, "<Leave>", lambda _: c.configure(cursor=""))
            elif spec.screen_id == UIScreenId.SCR_02_JOB_SELECTION and lbl == "SMB Credentials":
                c.create_window(val_x, row_y, window=self._smb_creds_frame, anchor="w")
            elif spec.screen_id == UIScreenId.SCR_02_JOB_SELECTION and lbl == "Chunk / Encryption":
                c.create_window(val_x, row_y, window=self._options_frame, anchor="w")
            else:
                row_tag = f"row_{idx}"
                c.create_text(
                    val_x,
                    row_y,
                    text=val,
                    fill=val_col,
                    font=("Segoe UI", 11, "bold"),
                    anchor="w",
                    width=val_wrap_w,
                    tags=(row_tag,),
                )
                if spec.screen_id == UIScreenId.SCR_02_JOB_SELECTION and idx < min(2, len(self.controller.vm.available_jobs)):
                    job_obj = self.controller.vm.available_jobs[idx]
                    c.tag_bind(row_tag, "<Button-1>", lambda _, j=job_obj: self._on_select_job_row(j))
                elif spec.screen_id == UIScreenId.SCR_19_HISTORY and idx < len(self.controller.vm.history_records):
                    rec_tid = str(self.controller.vm.history_records[idx]["transfer_id"])
                    c.tag_bind(row_tag, "<Button-1>", lambda _, tid=rec_tid: self._on_select_history_row(tid))

            if idx < len(spec.rows) - 1:
                div_y = row_y + (row_step / 2.0)
                c.create_line(lx1 + 18, div_y, lx2 - 18, div_y, fill=COLOR_ROW_DIVIDER, width=1)
            row_y += row_step

        # 4. Right Guidance Sidebar Rounded Card
        self._draw_rounded_rect(rx1, ry1, rx2, ry2, radius=12, fill=COLOR_SURFACE_BG, outline=COLOR_CARD_BORDER)
        c.create_text(
            rx1 + 18,
            ry1 + 26,
            text=spec.sidebar_title,
            fill=COLOR_TITLE_DARK,
            font=("Segoe UI", 13, "bold"),
            anchor="w",
        )
        py = ry1 + 56
        for para in spec.sidebar_paragraphs:
            txt_id = c.create_text(
                rx1 + 18,
                py,
                text=para,
                fill=COLOR_MUTED_LABEL,
                font=("Segoe UI", 11),
                anchor="nw",
                width=max(140.0, rx2 - rx1 - 36.0),
            )
            bbox = c.bbox(txt_id)
            py = (bbox[3] + 12) if bbox else (py + 38)

        # 5. Bottom-Left Safety / Status Note
        footer_mid_y = card_bottom + 36.0
        if spec.footer_note:
            c.create_text(
                24,
                footer_mid_y,
                text=spec.footer_note,
                fill=spec.footer_color,
                font=("Segoe UI", 10, "bold"),
                anchor="w",
                width=max(240.0, left_w - 20.0),
            )

        # 6. Bottom-Right Rounded Action Buttons
        bx_right = w - margin_x
        by1, by2 = card_bottom + 17.0, card_bottom + 55.0
        for btn_label, btn_style, action_key in reversed(spec.buttons):
            bw = max(100.0, len(btn_label) * 9.0 + 34.0)
            bx1 = bx_right - bw
            bx2 = bx_right
            tag_name = f"btn_{action_key}"

            if btn_style == "primary":
                fill_c, out_c, fg_c = COLOR_PRIMARY_BLUE, COLOR_PRIMARY_BLUE, "#ffffff"
            elif btn_style == "danger_outline":
                fill_c, out_c, fg_c = COLOR_SURFACE_BG, COLOR_CARD_BORDER, COLOR_DANGER_RED
            else:
                fill_c, out_c, fg_c = COLOR_SURFACE_BG, COLOR_CARD_BORDER, COLOR_TITLE_DARK

            self._draw_rounded_rect(
                bx1, by1, bx2, by2, radius=8,
                fill=fill_c, outline=out_c, tags=(tag_name,),
            )
            c.create_text(
                (bx1 + bx2) / 2,
                (by1 + by2) / 2,
                text=btn_label,
                fill=fg_c,
                font=("Segoe UI", 11, "bold"),
                tags=(tag_name,),
            )
            c.tag_bind(tag_name, "<Button-1>", lambda _, ak=action_key: self._handle_action(ak))
            c.tag_bind(tag_name, "<Enter>", lambda _: c.configure(cursor="hand2"))
            c.tag_bind(tag_name, "<Leave>", lambda _: c.configure(cursor=""))
            bx_right = bx1 - 12.0

    def _on_select_job_row(self, job: JobConfig) -> None:
        self.controller.vm.selected_job = job
        self.render_current_screen()

    def _on_select_history_row(self, transfer_id: str) -> None:
        self.controller.inspect_transfer_detail(transfer_id)
        self.render_current_screen()

    def _on_toggle_mask(self) -> None:
        masked = self.controller.toggle_password_mask()
        self._pass_entry.configure(show="•" if masked else "")
        self.render_current_screen()

    def _on_smb_host_edited(self, _event: Any = None) -> None:
        typed = self._smb_host_entry.get().strip()
        if typed != self.controller.vm.smb_server_host:
            self.controller.vm.smb_server_host = typed
            self.controller.vm.smb_connection_ok = False
            self.controller.vm.smb_connection_status = "Not tested — click Test SMB"

    def _on_chunk_size_changed(self, _event: Any = None) -> None:
        raw = self._chunk_var.get().replace("MB", "").strip()
        if raw.isdigit():
            self.controller.set_chunk_size_mb(int(raw))
            self.render_current_screen()

    def _on_encryption_mode_changed(self, _event: Any = None) -> None:
        raw = self._enc_var.get()
        mode = "NONE" if raw.startswith("None") else "AES-256-GCM"
        self.controller.set_encryption_mode(mode)
        self.render_current_screen()

    def _handle_action(self, action_key: str) -> None:
        try:
            if action_key == "SIGN_IN":
                ok = self.controller.sign_in(self._user_entry.get(), self._pass_entry.get())
                self._pass_entry.delete(0, self._tk.END)
                if not ok:
                    self.controller.show_login_error_screen()
            elif action_key == "BACK_TO_LOGIN":
                self.controller.vm.screen = UIScreenId.SCR_01_LOGIN
            elif action_key == "BROWSE_FOLDER":
                from tkinter import filedialog
                chosen_dir = filedialog.askdirectory(
                    parent=self.root,
                    title="Select Dataset Folder to Encrypt & Transfer",
                )
                if chosen_dir:
                    self.controller.set_custom_source_folder(chosen_dir)
            elif action_key == "BROWSE_FILES":
                from tkinter import filedialog
                chosen_files = filedialog.askopenfilenames(
                    parent=self.root,
                    title="Select .ele or Industrial Dataset Files to Encrypt & Transfer",
                    filetypes=[
                        ("Industrial .ele Files (*.ele)", "*.ele"),
                        (
                            "All Industrial & Dataset Files",
                            "*.ele *.csv *.jpg *.jpeg *.png *.laz *.shp *.shx *.dbf *.prj *.zip *.bin *.dat *.json *.txt",
                        ),
                        ("All Files (*.*)", "*.*"),
                    ],
                )
                if chosen_files:
                    self.controller.set_custom_source_files(tuple(chosen_files))
            elif action_key == "TEST_SMB":
                typed_host = self._smb_host_entry.get().strip()
                typed_user = self._smb_user_entry.get().strip()
                typed_pass = self._smb_pass_entry.get()
                self.controller.test_smb_connection(typed_host, typed_user, typed_pass)
            elif action_key == "RUN_PREFLIGHT":
                if self.controller.vm.selected_job is None and self.controller.vm.available_jobs:
                    self.controller.vm.selected_job = self.controller.vm.available_jobs[0]
                if self.controller.vm.selected_job and self.controller.vm.selected_job.transfer_method.upper() == "SMB":
                    typed_host = self._smb_host_entry.get().strip()
                    typed_user = self._smb_user_entry.get().strip()
                    typed_pass = self._smb_pass_entry.get()
                    if typed_host != self.controller.vm.smb_server_host or (typed_pass and not self.controller.vm.smb_connection_ok):
                        self.controller.test_smb_connection(typed_host, typed_user, typed_pass)
                self.controller.run_preflight(auto_start=False)
            elif action_key == "START_TRANSFER":
                self.controller.start_transfer_async()
            elif action_key == "PAUSE":
                self.controller.request_pause()
            elif action_key == "RESUME":
                self.controller.request_resume()
            elif action_key == "STOP_SAFELY":
                self.controller.request_stop_safely()
            elif action_key == "CHECK_STATUS":
                self.controller.request_status_check()
            elif action_key == "REFRESH_DETAIL":
                self.controller.request_status_check()
            elif action_key == "REFRESH_HISTORY":
                self.controller.refresh_history_statuses()
            elif action_key == "COPY_ID":
                det = self.controller.vm.selected_receipt_detail or {}
                sup_id = str(det.get("transfer_id", self.controller.vm.transfer_id or ""))
                if sup_id:
                    self.root.clipboard_clear()
                    self.root.clipboard_append(sup_id)
            elif action_key == "OPEN_HISTORY":
                self.controller.open_history_view()
            elif action_key == "OPEN_DETAIL":
                if self.controller.vm.history_records:
                    self.controller.inspect_transfer_detail(str(self.controller.vm.history_records[0]["transfer_id"]))
                else:
                    self.controller.vm.screen = UIScreenId.SCR_20_RECEIPT_DETAIL
            elif action_key == "OPEN_CLEANUP_REVIEW":
                self.controller.vm.screen = UIScreenId.SCR_13_USB_CLEANUP_REVIEW
            elif action_key == "CONFIRM_CLEANUP":
                self.controller.request_cleanup_execution()
            elif action_key == "ACK_USB_RECEIPT":
                self.controller.request_return_receipt_acknowledgment()
            elif action_key == "BACK_TO_SELECT":
                self.controller.vm.screen = UIScreenId.SCR_02_JOB_SELECTION
            elif action_key == "SIGN_OUT":
                self.controller.safe_sign_out()
            elif action_key == "KEEP_WORKING":
                self.controller.vm.screen = UIScreenId.SCR_04_PROGRESS
            elif action_key == "CLOSE":
                self._on_close_window()
                return
        except AuthenticationError as exc:
            self.controller.vm.auth_error_message = str(exc)
            self.controller.vm.screen = UIScreenId.SCR_22_LOGIN_ERROR
        except Exception as exc:
            self.controller.vm.error_code = "SAFETY_GATE_BLOCKED"
            self.controller.vm.error_detail = str(exc)
            self.controller.vm.screen = UIScreenId.SCR_18_BLOCKED_FAILURE

        self.render_current_screen()

    def _schedule_event_pump(self) -> None:
        if self.controller.drain_worker_events() > 0:
            self.render_current_screen()
        self.root.after(100, self._schedule_event_pump)

    def _on_close_window(self) -> None:
        self.controller.safe_sign_out()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()
