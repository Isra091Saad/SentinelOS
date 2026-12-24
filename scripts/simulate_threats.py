"""Standalone safe simulation script to exercise SentinelOS detection engines."""

import argparse
from backend.services.simulation import SafeSimulator


def main() -> None:
    parser = argparse.ArgumentParser(description="Run safe, non-destructive SentinelOS test scenarios.")
    parser.add_argument(
        "scenario",
        choices=["temp_process", "fim_activity", "cpu_burst", "all"],
        help="Safe simulation scenario to execute.",
    )
    args = parser.parse_args()

    sim = SafeSimulator()
    if args.scenario in ("temp_process", "all"):
        print(sim.simulate_temp_process(duration_sec=18))
    if args.scenario in ("fim_activity", "all"):
        print(sim.simulate_fim_activity())
    if args.scenario in ("cpu_burst", "all"):
        print(sim.simulate_cpu_burst(duration_sec=8))


if __name__ == "__main__":
    main()
