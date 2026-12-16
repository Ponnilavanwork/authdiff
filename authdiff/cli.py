import argparse
from authdiff.parser import parse_raw_request, parse_request_dir, parse_burp_xml, load_profiles
from authdiff.engine import execute_replays
from authdiff.analyzer import evaluate_bundle
from authdiff.reporter import print_report, export_report

def main() -> None:
    parser = argparse.ArgumentParser(prog="authdiff", description="Automated IDOR & Broken Access Control HTTP Replay Analyzer")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-r", "--request", help="Path to a single raw HTTP request file")
    group.add_argument("-d", "--dir", help="Directory containing .txt/.req raw HTTP request files")
    group.add_argument("-x", "--xml", help="Path to Burp Suite XML export ('Save items')")
    parser.add_argument("-p", "--profiles", required=True, help="Path to YAML file with victim/attacker headers")
    parser.add_argument("--scheme", default="https", choices=["http", "https"], help="Default URL scheme (default: https)")
    parser.add_argument("--ignore-keys", default="", help="Comma-separated JSON keys to ignore before diffing")
    parser.add_argument("-o", "--output", help="Export scan report to .json or .md file")
    args = parser.parse_args()

    ignore_keys = {k.strip() for k in args.ignore_keys.split(",") if k.strip()}
    profiles = load_profiles(args.profiles)
    victim_auth = profiles.get("victim_headers", {})
    attacker_auth = profiles.get("attacker_headers", {})

    if args.request:
        requests = [parse_raw_request(args.request, scheme=args.scheme)]
    elif args.dir:
        requests = parse_request_dir(args.dir, scheme=args.scheme)
    else:
        requests = parse_burp_xml(args.xml, scheme=args.scheme)

    results = [
        evaluate_bundle(execute_replays(req, victim_auth=victim_auth, attacker_auth=attacker_auth), ignore_keys=ignore_keys)
        for req in requests
    ]
    print_report(results)
    if args.output:
        export_report(results, args.output)

if __name__ == "__main__":
    main()
