"""The memory of this process as the kernel counts it, for the log (Linux; elsewhere nothing is known).

A job that grows with the data logs the most it held, so that the container's
limit can be set from the log and a job that grows is seen before it is killed.
"""

from __future__ import annotations


def reset_peak() -> None:
    """Start the high-water mark of this process's memory afresh."""
    try:
        with open("/proc/self/clear_refs", "w") as refs:
            refs.write("5")
    except OSError:  # not Linux, or not allowed: the mark stays the one since the process started
        pass


def peak_mib() -> int | None:
    """The most memory this process has held since ``reset_peak`` (since its start where the mark cannot be
    reset), in MiB; None where the system does not tell."""
    try:
        with open("/proc/self/status") as status:
            for line in status:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]) // 1024
    except OSError, ValueError, IndexError:
        pass
    return None
