"""Host-side RSS / CPU reader for the sidecar processes (S4 packet Do 4). Stdlib only.

Reads /proc/<pid>/status and /proc/<pid>/stat of the container's main process
from the HOST (pid from `docker inspect -f {{.State.Pid}}`), so sampling adds no
process to the container and no `docker exec` load to the measurement.

    python3 procstat.py snap PID [PID ...]          -> one JSON line {pid: {rss_kib, cpu_s}}
    python3 procstat.py watch OUT STOPFILE PID ...  -> samples every 0.1 s into OUT (JSON lines)
                                                       until STOPFILE exists; prints the peak RSS
"""
from __future__ import annotations

import json
import os
import sys
import time

TCK = os.sysconf("SC_CLK_TCK")


def snap(pid: int) -> dict:
    rss = None
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1])
    with open(f"/proc/{pid}/stat") as f:
        st = f.read().rsplit(")", 1)[1].split()
    # fields after ")": state=0 ... utime=11 stime=12 (stat fields 14, 15)
    return {"rss_kib": rss, "cpu_s": (int(st[11]) + int(st[12])) / TCK}


def main() -> None:
    cmd = sys.argv[1]
    if cmd == "snap":
        print(json.dumps({p: snap(int(p)) for p in sys.argv[2:]}))
        return
    if cmd == "watch":
        out, stop, pids = sys.argv[2], sys.argv[3], sys.argv[4:]
        peak = {p: 0 for p in pids}
        with open(out, "w") as f:
            while not os.path.exists(stop):
                t = time.time()
                s = {p: snap(int(p)) for p in pids}
                for p in pids:
                    peak[p] = max(peak[p], s[p]["rss_kib"] or 0)
                f.write(json.dumps({"t": round(t, 3), **s}) + "\n")
                time.sleep(0.1)
        print(json.dumps({"peak_rss_kib": peak}))
        return
    raise SystemExit("usage: procstat.py snap PID... | watch OUT STOPFILE PID...")


if __name__ == "__main__":
    main()
