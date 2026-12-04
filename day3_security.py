import re
import hashlib
from pathlib import Path
from collections import Counter

repo_dir = Path(__file__).resolve().parent

ip_counts = Counter()
total_requests = 0
client_errors = 0
server_errors = 0
total_size = 0

pattern = re.compile(r'^(\S+) .*?"[^"]*" (\d{3}) (\d+|-)$')

with open(repo_dir / "access_log.txt", "r") as log_file:
    for line in log_file:
        match = pattern.match(line)

        if match:
            ip, status, size = match.groups()

            total_requests += 1
            ip_counts[ip] += 1
            total_size += int(size) if size != "-" else 0

            if status.startswith("4"):
                client_errors += 1
            elif status.startswith("5"):
                server_errors += 1

average_size = total_size / total_requests if total_requests else 0

print(f"Total requests          : {total_requests}")
print(f"Unique IPs              : {len(ip_counts)}")
print(f"4xx responses           : {client_errors}")
print(f"5xx responses           : {server_errors}")
print("Top 3 IPs:")

for ip, count in ip_counts.most_common(3):
    print(f"  {ip:15} -> {count}")

print(f"Average request size   : {average_size:.1f} bytes")

manifest_entries = 0

with open(repo_dir / "files_to_check.txt", "r") as file_list:
    with open(repo_dir / "manifest.sha256", "w") as manifest:
        for filename in file_list:
            filename = filename.strip()

            if not filename:
                continue

            file_path = repo_dir / filename
            sha256 = hashlib.sha256()

            with open(file_path, "rb") as file:
                for chunk in iter(lambda: file.read(4096), b""):
                    sha256.update(chunk)

            manifest.write(f"{sha256.hexdigest()}  {filename}\n")
            manifest_entries += 1

print(f"Manifest created with {manifest_entries} entries.")
