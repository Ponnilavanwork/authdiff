import argparse
from authdiff.parser import parse_raw_request, load_profiles
from authdiff.engine import execute_replays
from authdiff.analyzer import evaluate_bundle
from authdiff.reporter import print_report

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="authdiff",
        description="Automated IDOR & Broken Access Control HTTP Replay Analyzer",
    )
    parser.add_argument("-r", "--request", required=True, help="Path to raw HTTP request file (Burp export)")
    parser.add_argument("-p", "--profiles", required=True, help="Path to YAML file with victim/attacker headers")
    parser.add_argument("--scheme", default="https", choices=["http", "https"], help="URL scheme (default: https)")
    parser.add_argument(
        "--ignore-keys",
        default="",
        help="Comma-separated JSON keys to exclude before diffing (e.g., timestamp,request_id,csrf_token)",
    )
    args = parser.parse_args()

    ignore_keys = {k.strip() for k in args.ignore_keys.split(",") if k.strip()}

    req = parse_raw_request(args.request, scheme=args.scheme)
    profiles = load_profiles(args.profiles)

    victim_auth = profiles.get("victim_headers", {})
    attacker_auth = profiles.get("attacker_headers", {})

    bundle = execute_replays(req, victim_auth=victim_auth, attacker_auth=attacker_auth)
    result = evaluate_bundle(bundle, ignore_keys=ignore_keys)
    print_report([result])

if __name__ == "__main__":
    main()
