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
    backend: str,
    enforcement_scope: str,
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
    # Preserve the exact hard-limit sentinel returned by the OS. Darwin may
    # expose an unlimited hard limit as -1 while Python's RLIM_INFINITY uses
    # a different integer representation; rewriting it can itself make
    # setrlimit fail even though the hard limit is not being changed.
    hard_for_set = hard
    resource_module.setrlimit(resource_id, (effective, hard_for_set))
    applied_soft, applied_hard = resource_module.getrlimit(resource_id)
    return {
        "backend": backend,
        "resource": backend,
        "enforcement_scope": enforcement_scope,
        "limit_bytes": int(effective),
        "soft_limit_bytes": int(applied_soft),
        "hard_limit_bytes": int(applied_hard),
    }


def _apply_posix(limit_bytes: int) -> Dict[str, object]:
    try:
        import resource
    except ImportError as exc:
        raise MemoryLimitError("POSIX resource limits are unavailable on this platform") from exc

    if not hasattr(resource, "RLIMIT_AS"):
        raise MemoryLimitError("this platform does not expose RLIMIT_AS")
    try:
        return _apply_posix_resource(
            resource, resource.RLIMIT_AS, limit_bytes, "RLIMIT_AS", "address_space"
        )
    except (OSError, ValueError) as address_error:
        # macOS reserves a very large virtual address space for ordinary
        # processes. RLIMIT_AS can therefore reject any useful lower ceiling
        # even when the process's actual data/heap footprint is small. Use
        # RLIMIT_DATA as an explicitly narrower fallback; it does not limit
        # mmap-backed allocations or the complete virtual address space.
        if sys.platform != "darwin" or not hasattr(resource, "RLIMIT_DATA"):
            raise MemoryLimitError(
                f"unable to apply RLIMIT_AS: {type(address_error).__name__}"
            ) from address_error
        try:
            return _apply_posix_resource(
                resource, resource.RLIMIT_DATA, limit_bytes,
                "RLIMIT_DATA", "data_segment_only",
            )
        except (OSError, ValueError) as data_error:
            raise MemoryLimitError(
                "unable to apply RLIMIT_AS or Darwin RLIMIT_DATA: "
                f"{type(data_error).__name__}"
            ) from data_error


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
    """Apply an opt-in OS memory limit to the current process.

    Windows Job Objects limit process commit, POSIX RLIMIT_AS limits the
    address space, and macOS may fall back to RLIMIT_DATA. The Darwin fallback
    limits the data segment only; it does not cap mmap-backed allocations or
    the complete virtual address space. The operation is irreversible for the
    current process and the selected enforcement scope is returned to callers.
    """
    value = validate_memory_limit_mb(limit_mb)
    limit_bytes = value * 1024 * 1024
    if sys.platform == "win32":
        return _apply_windows(limit_bytes)
    return _apply_posix(limit_bytes)
