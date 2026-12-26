"""Safe subprocess execution manager with timeouts, cancellation, and no shell interpolation."""
from __future__ import annotations

import subprocess
import threading
import time
from dataclasses import dataclass, field

from core.audit_logger import sanitize_text


@dataclass
class ProcessResult:
    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False
    cancelled: bool = False
    error: str = ""
    environment: str = "local"


class ProcessManager:
    """Runs external tools strictly via argument arrays (shell=False)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active: dict[str, subprocess.Popen[str]] = {}
        self._cancelled_ids: set[str] = set()

    def run(
        self,
        args: list[str],
        *,
        run_id: str = "",
        timeout: int = 120,
        cwd: str | None = None,
        environment: str = "local",
        cancel_event: threading.Event | None = None,
    ) -> ProcessResult:
        if not args or not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            return ProcessResult(
                command=list(args) if isinstance(args, list) else [],
                returncode=-1,
                stdout="",
                stderr="",
                duration_seconds=0.0,
                error="Command must be a non-empty list of strings.",
                environment=environment,
            )

        # Reject NUL bytes in any argument
        if any("\x00" in a for a in args):
            return ProcessResult(
                command=args,
                returncode=-1,
                stdout="",
                stderr="",
                duration_seconds=0.0,
                error="Command arguments contain disallowed NUL bytes.",
                environment=environment,
            )

        start = time.monotonic()
        try:
            creationflags = 0
            if hasattr(subprocess, "CREATE_NO_WINDOW"):
                creationflags = subprocess.CREATE_NO_WINDOW
            proc = subprocess.Popen(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
                cwd=cwd,
                creationflags=creationflags,
            )
        except FileNotFoundError as exc:
            return ProcessResult(
                command=args,
                returncode=127,
                stdout="",
                stderr="",
                duration_seconds=round(time.monotonic() - start, 3),
                error=sanitize_text(f"Executable not found: {exc}"),
                environment=environment,
            )
        except OSError as exc:
            return ProcessResult(
                command=args,
                returncode=-1,
                stdout="",
                stderr="",
                duration_seconds=round(time.monotonic() - start, 3),
                error=sanitize_text(str(exc)),
                environment=environment,
            )

        key = run_id or str(proc.pid)
        with self._lock:
            self._active[key] = proc

        timed_out = False
        cancelled = False
        stdout = ""
        stderr = ""

        try:
            deadline = start + max(1, timeout)
            while True:
                if (cancel_event and cancel_event.is_set()) or key in self._cancelled_ids:
                    cancelled = True
                    self._terminate_process(proc)
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    self._terminate_process(proc)
                    break
                try:
                    stdout, stderr = proc.communicate(timeout=min(0.25, remaining))
                    break
                except subprocess.TimeoutExpired:
                    continue

            if cancelled or timed_out:
                try:
                    rem_out, rem_err = proc.communicate(timeout=2)
                    stdout = stdout or rem_out
                    stderr = stderr or rem_err
                except subprocess.TimeoutExpired:
                    proc.kill()
                    stdout, stderr = proc.communicate()
        finally:
            with self._lock:
                self._active.pop(key, None)
                self._cancelled_ids.discard(key)

        return ProcessResult(
            command=args,
            returncode=proc.returncode if proc.returncode is not None else -1,
            stdout=stdout or "",
            stderr=sanitize_text(stderr or ""),
            duration_seconds=round(time.monotonic() - start, 3),
            timed_out=timed_out,
            cancelled=cancelled,
            error=(
                "Execution cancelled by user."
                if cancelled
                else ("Execution timed out." if timed_out else "")
            ),
            environment=environment,
        )

    def cancel(self, run_id: str) -> bool:
        with self._lock:
            self._cancelled_ids.add(run_id)
            proc = self._active.get(run_id)
        if proc is not None:
            self._terminate_process(proc)
            return True
        return False

    def emergency_stop(self) -> int:
        with self._lock:
            items = list(self._active.items())
            for key, _ in items:
                self._cancelled_ids.add(key)
        count = 0
        for _, proc in items:
            self._terminate_process(proc)
            count += 1
        return count

    @staticmethod
    def _terminate_process(proc: subprocess.Popen[str]) -> None:
        if proc.poll() is not None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=1.5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
