"""python -m secpipe.equipment {sim,host}

  sim   run a simulated tool (HSMS passive) and play the demo scenario
  host  connect to a tool (HSMS active) and store its alarms and events in PostgreSQL
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import threading
import time  # noqa: F401  (used by the sim branch)


def main() -> None:
    parser = argparse.ArgumentParser(prog="secpipe.equipment", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sim = sub.add_parser("sim")
    sim.add_argument("--port", type=int, default=5000)
    sim.add_argument("--repeat-every", type=float, default=300,
                     help="seconds between scenario runs (0 = run once and keep listening)")
    host = sub.add_parser("host")
    host.add_argument("--address", default="127.0.0.1")
    host.add_argument("--port", type=int, default=5000)
    host.add_argument("--equipment-id", default="ETCH-01")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # secsgem logs an expected warning on every S1F14 handshake; keep the output readable.
    logging.getLogger("secsgem").setLevel(logging.ERROR)
    logging.getLogger("communication").setLevel(logging.WARNING)  # secsgem's raw message trace
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())

    if args.command == "sim":
        from .simulator import DEMO_SCENARIO, SimulatedTool, run_scenario, safe_disable

        tool = SimulatedTool(port=args.port)
        tool.enable()
        try:
            while not stop.is_set():
                if tool.waitfor_communicating(5):
                    time.sleep(2)  # give the host time to enable alarms and subscribe
                    run_scenario(tool, DEMO_SCENARIO)
                    if args.repeat_every <= 0:
                        stop.wait()
                    stop.wait(args.repeat_every)
        except KeyboardInterrupt:
            pass
        finally:
            safe_disable(tool)
    else:
        from .host import DbSink, EquipmentHost

        sink = DbSink(os.environ["SECURITY_DATABASE_URL"],
                      storm_threshold=int(os.getenv("EQUIPMENT_ALARM_STORM_THRESHOLD", "3")))
        host_ = EquipmentHost(args.equipment_id, args.address, args.port, sink)
        lost = False
        try:
            lost = host_.supervise(stop)
        except KeyboardInterrupt:
            pass
        finally:
            sink.close()
        if lost:
            # Exit at once with an error: Docker (restart: unless-stopped) starts a clean host.
            # Skip disable(): on a dropped link it can hang, and the process is going away anyway.
            logging.shutdown()
            os._exit(1)
        host_.stop()


if __name__ == "__main__":
    main()
