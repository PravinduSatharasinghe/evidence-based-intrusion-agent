"""Measure the energy, time, CPU time and memory of one investigation (Part 4.2).

Energy is measured, not modelled: Windows publishes the processor's own RAPL energy counters as the "Energy Meter"
performance counters (Intel RAPL through the Windows Energy Metering Interface). Read here through the PDH API:
  - RAPL_Package0_PKG: the whole processor package (cores, integrated GPU, uncore), in picowatt-hours;
  - RAPL_Package0_DRAM: the memory, in picowatt-hours.
They cover everything running on the machine, not only this agent. So the idle power is also measured, before a
batch, and both the total and the part above idle are reported. The display, disk, Wi-Fi and the rest of the
laptop are outside this boundary.

Memory is the peak resident set (working set) of the llama-server process and of this Python process, sampled
every 0.5 s during the investigation. CPU time is from the operating system for both processes.
"""
import ctypes
import os
import threading
import time
from ctypes import wintypes

import psutil

PWH_TO_J = 3600e-12  # one picowatt-hour in joules
COUNTERS = {"package": r"\Energy Meter(RAPL_Package0_PKG)\Energy", "dram": r"\Energy Meter(RAPL_Package0_DRAM)\Energy"}


class _Raw(ctypes.Structure):
    _fields_ = [("CStatus", wintypes.DWORD), ("TimeStamp", wintypes.FILETIME), ("FirstValue", ctypes.c_longlong),
                ("SecondValue", ctypes.c_longlong), ("MultiCount", wintypes.DWORD)]


class RaplCounters:
    """Cumulative RAPL energy, read on demand. Raises OSError if the counters are not available."""

    def __init__(self):
        self.pdh = ctypes.WinDLL("pdh.dll")
        self.query = ctypes.c_void_p()
        self._check(self.pdh.PdhOpenQueryW(None, None, ctypes.byref(self.query)), "PdhOpenQuery")
        self.handles = {}
        for name, path in COUNTERS.items():
            handle = ctypes.c_void_p()
            self._check(self.pdh.PdhAddEnglishCounterW(self.query, path, None, ctypes.byref(handle)), path)
            self.handles[name] = handle

    @staticmethod
    def _check(status, what):
        if status != 0:
            raise OSError(f"{what} failed with PDH status 0x{status & 0xFFFFFFFF:08X}")

    def joules(self):
        """{"package": J, "dram": J}, cumulative since an arbitrary point; only differences mean anything."""
        self._check(self.pdh.PdhCollectQueryData(self.query), "PdhCollectQueryData")
        out = {}
        for name, handle in self.handles.items():
            raw, kind = _Raw(), wintypes.DWORD()
            self._check(self.pdh.PdhGetRawCounterValue(handle, ctypes.byref(kind), ctypes.byref(raw)), name)
            out[name] = raw.FirstValue * PWH_TO_J
        return out

    def close(self):
        self.pdh.PdhCloseQuery(self.query)


def idle_power(rapl, seconds=60):
    """Average package and DRAM power while nothing of this project runs: the floor every reading includes."""
    first, begun = rapl.joules(), time.monotonic()
    time.sleep(seconds)
    last, spent = rapl.joules(), time.monotonic() - begun
    return {f"{k}_w": round((last[k] - first[k]) / spent, 3) for k in first} | {"seconds": round(spent, 1)}


class Measurement:
    """Use as a context manager around exactly the work to be measured. `result` holds the readings after exit."""

    def __init__(self, rapl, server_pid=None, interval_s=0.5):
        self.rapl, self.interval_s = rapl, interval_s
        self.processes = {"python": psutil.Process(os.getpid())}
        if server_pid:
            self.processes["llama_server"] = psutil.Process(server_pid)
        self.peak = {name: 0 for name in self.processes} | {"together": 0}
        self._stop = threading.Event()

    def _sample(self):
        while True:
            together = 0
            for name, process in self.processes.items():
                try:
                    rss = process.memory_info().rss
                except psutil.Error:
                    rss = 0
                self.peak[name] = max(self.peak[name], rss)
                together += rss
            self.peak["together"] = max(self.peak["together"], together)
            if self._stop.wait(self.interval_s):
                return

    def __enter__(self):
        self.cpu_before = {n: sum(p.cpu_times()[:2]) for n, p in self.processes.items()}
        self.sampler = threading.Thread(target=self._sample, daemon=True)
        self.sampler.start()
        self.energy_before, self.begun = self.rapl.joules(), time.monotonic()
        return self

    def __exit__(self, *_):
        energy, seconds = self.rapl.joules(), time.monotonic() - self.begun
        self._stop.set()
        self.sampler.join()
        cpu = {n: round(sum(p.cpu_times()[:2]) - self.cpu_before[n], 2) for n, p in self.processes.items()}
        spent = {k: energy[k] - self.energy_before[k] for k in energy}
        self.result = {
            "seconds": round(seconds, 2),
            "energy_j": {k: round(v, 1) for k, v in spent.items()} | {"total": round(sum(spent.values()), 1)},
            "mean_power_w": {k: round(v / seconds, 2) for k, v in spent.items()},
            "cpu_s": cpu,
            "peak_rss_mb": {k: round(v / 2**20, 1) for k, v in self.peak.items()},
        }
        return False
