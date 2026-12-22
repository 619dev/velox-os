"""Read-only readiness and physical power evidence gate for a directly connected TPM."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "06-m13"))
from board_series import check_series
from hardware import collect, verify, pin
from nv_guard import DEVICE
from tpm_status import Locked, status


def wait_ready(transport, budget, *, drain=False, now=time.monotonic, sleep=time.sleep, read=status):
    if type(budget) is not int or not 0 <= budget <= 3600:
        raise ValueError("wait must be 0 to 3600 seconds")
    deadline = now() + budget
    policy = None
    while True:
        state = read(transport)
        current = (state.limit, state.interval)
        if policy is not None and current != policy:
            raise ValueError("lockout policy changed during wait")
        policy = current
        if not state.locked and (not drain or state.count == 0):
            return state
        left = deadline - now()
        if left <= 0 or state.interval == 0:
            raise Locked("TPM recovery incomplete. No protected operation attempted.")
        sleep(min(10, left))


def clock_info(transport):
    text = subprocess.run(["tpm2_readclock", "-T", transport], stdout=subprocess.PIPE,
                          timeout=10, check=True).stdout.decode()
    result = {}
    for key in ("reset_count", "restart_count"):
        value, = re.findall(r"^  " + key + r": (\d+)$", text, re.M)
        result[key] = int(value)
    safe, = re.findall(r"^  safe: (yes|no)$", text, re.M)
    result["clock_safe"] = safe == "yes"
    return result


def observe(profile):
    before = clock_info(DEVICE)
    obs = collect(profile)
    after = clock_info(DEVICE)
    if before != after:
        raise ValueError("TPM clock state changed during observation")
    obs.update(after)
    return obs


def check_resets(captures):
    previous = None
    unsafe = 0
    for capture, _ in captures:
        for obs in capture["observations"]:
            reset, restart, safe = (obs[k] for k in ("reset_count", "restart_count", "clock_safe"))
            if (type(reset) is not int or type(restart) is not int or type(safe) is not bool
                    or not (0 <= reset < 2**32 and 0 <= restart < 2**32)):
                raise ValueError("malformed TPM clock observation")
            if previous is not None and reset <= previous:
                raise ValueError("missing distinct cold TPM reset")
            previous = reset
            unsafe += int(not safe)
    return previous, unsafe


def series(profile, captures, media, authority):
    if not profile.get("odd_nv_name"):
        raise ValueError("alternating NV profile required")
    check_series(profile, captures)
    latest, unsafe = check_resets(captures)
    live = clock_info(DEVICE)
    if latest != live["reset_count"]:
        raise ValueError("capture does not end at the current TPM reset")
    initial = pin(profile)
    for capture, raw in captures:
        verify(profile, capture, raw, media, authority)
        if pin(profile) != initial or clock_info(DEVICE) != live:
            raise ValueError("changed TPM state during review")
    return unsafe


def clean_policy(state):
    if state.locked or state.count:
        raise Locked("Residual TPM failures. Keep power stable.")
    return {"count": 0, "limit": state.limit, "interval": state.interval, "locked": False}


def check_observations(captures, policy):
    for capture, _ in captures:
        for obs in capture["observations"]:
            recorded = obs.get("lockout")
            if (recorded != policy or any(type(recorded[k]) is not type(v)
                                          for k, v in policy.items())):
                raise ValueError("missing or inconsistent TPM recovery observation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wait", type=int, default=0, help="public status polling budget in seconds")
    parser.add_argument("--drain", action="store_true", help="require zero residual failures before authorization")
    commands = parser.add_subparsers(dest="mode", required=True)
    commands.add_parser("status")
    commands.add_parser("observe").add_argument("profile", type=Path)
    check = commands.add_parser("series")
    for field in ("profile", "media", "authority"):
        check.add_argument(field, type=Path)
    check.add_argument("runs", nargs="+", type=Path)
    args = parser.parse_args()
    if args.mode == "status":
        print(json.dumps(vars(status(DEVICE)), sort_keys=True))
        return
    profile = json.loads(args.profile.read_text())
    state = wait_ready(DEVICE, args.wait, drain=args.drain)
    policy = clean_policy(state) if args.drain else None
    if args.mode == "observe":
        observation = observe(profile)
        if args.drain:
            if clean_policy(status(DEVICE)) != policy:
                raise ValueError("lockout policy changed during observation")
            observation["lockout"] = policy
        print(json.dumps(observation, sort_keys=True))
        return
    captures = [(json.loads((d / "capture.json").read_text()),
                 [(d / name).read_bytes() for name in ("before.log", "after.log")]) for d in args.runs]
    if args.drain:
        check_observations(captures, policy)
    unsafe = series(profile, captures, args.media, args.authority)
    if args.drain and clean_policy(status(DEVICE)) != policy:
        raise ValueError("lockout policy changed during review")
    print(json.dumps(dict(captures=len(captures), unsafe_clock_observations=unsafe,
                          lockout_count=state.count, release_approved=False, independent_review="pending")))


if __name__ == "__main__":
    try:
        main()
    except Locked as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(75)
