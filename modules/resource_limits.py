"""Operating-system-enforced per-process memory limits."""
from __future__ import annotations

import sys
from typing import Dict

MIN_MEMORY_LIMIT_MB = 128
MAX_MEMORY_LIMIT_MB = 65536
_JOB_HANDLE = None


class MemoryLimitError(RuntimeError):
    """Raised when an OS-enforced process memory limit cannot be installed."""


def validate_memory_limit_mb(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("memory limit must be an integer number of MiB")
    if not MIN_MEMORY_LIMIT_MB <= value <= MAX_MEMORY_LIMIT_MB:
        raise ValueError(
            f"memory limit must be between {MIN_MEMORY_LIMIT_MB} and "
            f"{MAX_MEMORY_LIMIT_MB} MiB"
        )
    return value


def _apply_posix_resource(
    resource_module: object,
    resource_id: int,
    limit_bytes: int,
) -> Dict[str, object]:
    soft, hard = resource_module.getrlimit(resource_id)
    infinity = resource_module.RLIM_INFINITY
    # POSIX and Python versions have historically represented RLIM_INFINITY
    # differently. Treat both the platform constant and negative sentinels as
    # unlimited, and preserve the original hard limit without lowering it.
    soft_unlimited = soft == infinity or soft < 0
    hard_unlimited = hard == infinity or hard < 0
    candidates = [limit_bytes]
    if not soft_unlimited:
        candidates.append(soft)
    if not hard_unlimited:
        candidates.append(hard)
    effective = min(candidates)
    # Preserve the exact hard-limit value returned by the OS. Lower only the
    # soft limit; changing the hard limit is irreversible for this process.
    resource_module.setrlimit(resource_id, (effective, hard))
    applied_soft, applied_hard = resource_module.getrlimit(resource_id)
    return {
        "backend": "RLIMIT_AS",
        "resource": "RLIMIT_AS",
        "enforcement_scope": "address_space",
        "limit_bytes": int(effective),
        "soft_limit_bytes": int(applied_soft),
        "hard_limit_bytes": int(applied_hard),
    }


def _apply_posix(limit_bytes: int) -> Dict[str, object]:
    if sys.platform == "darwin":
        # Darwin aliases RLIMIT_RSS to RLIMIT_AS and does not provide a
        # reliable hard per-process memory cap through setrlimit. RLIMIT_DATA
        # only covers the traditional data segment and is rejected by current
        # macOS runners for the limits this application would need. Do not
        # claim that this narrower or unsupported mechanism caps process memory.
        raise MemoryLimitError(
            "macOS does not support a reliable per-process hard memory limit "
            "through the standard resource.setrlimit API; omit memory_limit_mb"
        )
    try:
        import resource
    except ImportError as exc:
        raise MemoryLimitError("POSIX resource limits are unavailable on this platform") from exc

    if not hasattr(resource, "RLIMIT_AS"):
        raise MemoryLimitError("this platform does not expose RLIMIT_AS")
    try:
        return _apply_posix_resource(resource, resource.RLIMIT_AS, limit_bytes)
    except (OSError, ValueError) as exc:
        raise MemoryLimitError(
            f"unable to apply RLIMIT_AS: {type(exc).__name__}"
        ) from exc

def _apply_windows(limit_bytes: int) -> Dict[str, object]:
    import ctypes
    from ctypes import wintypes

    class BasicLimitInformation(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class IoCounters(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class ExtendedLimitInformation(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimitInformation),
            ("IoInfo", IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD
    ]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    handle = kernel32.CreateJobObjectW(None, None)
    if not handle:
        raise MemoryLimitError(
            f"CreateJobObjectW failed with Windows error {ctypes.get_last_error()}"
        )

    info = ExtendedLimitInformation()
    info.BasicLimitInformation.LimitFlags = 0x00000100  # JOB_OBJECT_LIMIT_PROCESS_MEMORY
    info.ProcessMemoryLimit = limit_bytes
    try:
        if not kernel32.SetInformationJobObject(
            handle, 9, ctypes.byref(info), ctypes.sizeof(info)
        ):
            raise MemoryLimitError(
                f"SetInformationJobObject failed with Windows error {ctypes.get_last_error()}"
            )
        if not kernel32.AssignProcessToJobObject(handle, kernel32.GetCurrentProcess()):
            raise MemoryLimitError(
                "AssignProcessToJobObject failed; the process may already be in an incompatible job"
            )
    except Exception:
        kernel32.CloseHandle(handle)
        raise

    global _JOB_HANDLE
    _JOB_HANDLE = handle
    return {"backend": "Windows Job Object", "limit_bytes": limit_bytes}


def apply_process_memory_limit(limit_mb: int) -> Dict[str, object]:
    """Apply an opt-in OS-enforced memory limit to the current process.

    Windows uses a Job Object and supported POSIX systems use RLIMIT_AS.
    macOS explicitly reports this feature as unsupported rather than applying
    RLIMIT_DATA, which is not a reliable whole-process memory cap. The
    operation is irreversible for the current process.
    """
    value = validate_memory_limit_mb(limit_mb)
    limit_bytes = value * 1024 * 1024
    if sys.platform == "win32":
        return _apply_windows(limit_bytes)
    return _apply_posix(limit_bytes)
