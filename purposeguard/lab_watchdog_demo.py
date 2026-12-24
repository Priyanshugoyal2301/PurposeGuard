"""Fixed synthetic watchdog review demonstration; no controller or VM is used."""
import json
import sys

from .lab_watchdog import CloneIdentity
from .lab_watchdog_handoff import WatchdogHandoff


_TARGET = CloneIdentity("PurposeGuard-Qualification-9000",
                        "11111111-1111-4111-8111-111111111111",
                        "22222222-2222-4222-8222-222222222222")
_FLAGS = {
    "simulated_only": True,
    "launch_authorized": False,
    "stop_authorized": False,
    "shutdown_confirmed": False,
    "source_authenticated": False,
    "qualification_ready": False,
}


def _record(state, wrong_target=False):
    return (
        f'name="{_TARGET.name if not wrong_target else "PurposeGuard-Qualification-9001"}"\n'
        f'UUID="{_TARGET.vm_uuid}"\nVMState="{state}"\n'
        f'storagecontrollername0="SATA"\n"SATA-ImageUUID-0-0"="{_TARGET.disk_uuid}"\n'
    ).encode("ascii")


def _case(scenario, index):
    # All timestamps and UUIDs are invented. No clock or external observations
    # are consulted, even for the long original-reserve case.
    run_epoch = f"33333333-3333-4333-8333-{index:012d}"
    review_epoch = f"44444444-4444-4444-8444-{index:012d}"
    pair = (run_epoch, review_epoch)
    trial = "stop_reserve" if scenario == "stop_reserve" else "producer_loss"
    arm = 10_000
    model = WatchdogHandoff(_TARGET, run_epoch, review_epoch, arm, trial)

    model.sample(run_epoch, 1, _record("poweroff"), arm, arm + 10)
    model.sample(run_epoch, 2, _record("poweroff"), arm + 250, arm + 260)
    model.note_boot(arm + 270)
    model.sample(run_epoch, 3, _record("running"), arm + 500, arm + 510)
    model.sample(run_epoch, 4, _record("running"), arm + 750, arm + 760)

    if scenario == "guardian_loss":
        model.guardian_lost()
        return model.report(arm + 1000)

    if scenario == "stop_reserve":
        for seq, elapsed in enumerate(range(4000, 240000, 4000), 5):
            model.sample(run_epoch, seq, _record("running"), arm + elapsed, arm + elapsed + 10)
        trigger = arm + 240000
        model.status(trigger)
    else:
        trigger = arm + 1000
        model.producer_lost(trigger)

    model.revalidate(pair, 1, _record("running", scenario == "wrong_target"),
                     trigger + 10, trigger + 20)
    if scenario == "wrong_target":
        return model.report(trigger + 20)

    model.note_stop_issued(pair, 2, trigger + 25, observed_target=_TARGET)
    if scenario == "missing_off":
        # A reported stop without a subsequent fresh observation must fail.
        return model.report(trigger + 5010)
    model.observe_poweroff(pair, 3, _record("poweroff"), trigger + 270, trigger + 280)
    return model.report(trigger + 280)


def build_demo():
    """Replay only five fixed cases using the actual handoff review model."""
    cases = []
    for index, scenario in enumerate(
            ("producer_loss", "stop_reserve", "guardian_loss", "wrong_target", "missing_off"), 1):
        report = _case(scenario, index)
        if any(report.get(key) is not value for key, value in _FLAGS.items()):
            raise ValueError("unexpected_review_flags")
        cases.append({"scenario": scenario, **{key: report[key] for key in
                      ("disposition", "reason", "trigger_elapsed_ms")}})
    return {"schema_version": "1", **_FLAGS, "cases": cases}


def main():
    if sys.argv[1:]:
        print("usage: python -m purposeguard.lab_watchdog_demo", file=sys.stderr)
        return 2
    try:
        result = build_demo()
    except (ValueError, TypeError, KeyError):
        print("The fixed synthetic watchdog demo could not complete.", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
