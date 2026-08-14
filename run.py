import gzip
import json
import sys
import argparse

def main():
    parser = argparse.ArgumentParser(description="Extract ip:port from Shodan JSON.gz file")
    parser.add_argument("filename", help="Path to the .json.gz file (e.g. tests.json.gz)")
    args = parser.parse_args()

    print(f"[*] Extracting targets from {args.filename}...", file=sys.stderr)

    count = 0
    with gzip.open(args.filename, 'rt', encoding='utf-8', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                ip = data.get('ip_str')
                port = data.get('port')
                if ip and port:
                    print(f"{ip}:{port}")
                    count += 1
                    if count % 500 == 0:
                        print(f"[*] Processing {count} targets", file=sys.stderr)
            except:
                continue

    print(f"[+] {count} targets will be extracted", file=sys.stderr)

if __name__ == "__main__":
    main()