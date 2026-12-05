import argparse
import re
from collections import Counter,defaultdict
from datetime import datetime,timedelta


THRESHOLD=5
WINDOW_MINUTES=2

LOG_PATTERN=re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})"
    r"\s+\|\s+user=(?P<username>[A-Za-z0-9_.-]+)"
    r"\s+\|\s+ip=(?P<ip>(?:\d{1,3}\.){3}\d{1,3})"
    r"\s+\|\s+status=(?P<status>SUCCESS|FAILED)$"
)


def parse_logs(file_path):
    records=[]
    malformed=0
    total_lines=0

    with open(file_path,"r",encoding="utf-8") as file:
        for line in file:
            total_lines+=1
            line=line.strip()

            match=LOG_PATTERN.match(line)

            if not match:
                malformed+=1
                continue

            records.append(match.groupdict())

    return total_lines,records,malformed


def detect_brute_force(records,threshold=THRESHOLD,
                       window_minutes=WINDOW_MINUTES):

    failed_by_ip=defaultdict(list)

    for record in records:
        if record["status"]!="FAILED":
            continue

        try:
            timestamp=datetime.strptime(
                record["timestamp"],"%Y-%m-%d %H:%M:%S"
            )
        except ValueError:
            continue

        failed_by_ip[record["ip"]].append(timestamp)

    alerts=[]
    window=timedelta(minutes=window_minutes)

    for ip,timestamps in failed_by_ip.items():
        timestamps.sort()

        left=0

        for right in range(len(timestamps)):
            while timestamps[right]-timestamps[left]>window:
                left+=1

            count=right-left+1

            if count>=threshold:
                alerts.append({
                    "ip":ip,
                    "count":count,
                    "start_time":timestamps[left],
                    "end_time":timestamps[right],
                    "rule":f"{threshold} failures within {window_minutes} minutes"
                })
                break

    return alerts


def print_summary(total_lines,records,malformed,alerts):

    successful=sum(
        1 for r in records if r["status"]=="SUCCESS"
    )
    failed=[r for r in records if r["status"]=="FAILED"]

    ip_counts=Counter(r["ip"] for r in failed)
    user_counts=Counter(r["username"] for r in failed)

    print("\n========== LOGSENTRY SUMMARY ==========")
    print(f"Total lines read       : {total_lines}")
    print(f"Valid records parsed   : {len(records)}")
    print(f"Successful logins      : {successful}")
    print(f"Failed logins          : {len(failed)}")
    print(f"Malformed lines skipped: {malformed}")

    print("\n--- TOP 5 IPs BY FAILED LOGINS ---")
    for ip,count in ip_counts.most_common(5):
        print(f"{ip:<20} {count}")

    print("\n--- TOP 5 USERS BY FAILED LOGINS ---")
    for user,count in user_counts.most_common(5):
        print(f"{user:<20} {count}")

    print("\n--- BRUTE-FORCE ALERTS ---")

    if alerts:
        for alert in alerts:
            print(f"\n[ALERT] Suspicious IP: {alert['ip']}")
            print(f"Failures detected : {alert['count']}")
            print(f"First failure     : {alert['start_time']}")
            print(f"Last failure      : {alert['end_time']}")
            print(f"Detection rule    : {alert['rule']}")
    else:
        print("No suspicious activity detected.")

    print("\n=======================================")


def main():
    parser=argparse.ArgumentParser(
        description="LogSentry - Brute-force Login Detector"
    )

    parser.add_argument(
        "logfile",
        nargs="?",
        default="sample_auth.log"
    )

    args=parser.parse_args()

    try:
        total,records,malformed=parse_logs(args.logfile)

        alerts=detect_brute_force(records)

        print_summary(total,records,malformed,alerts)

    except FileNotFoundError:
        print(f"Error: File '{args.logfile}' was not found.")

    except PermissionError:
        print(f"Error: Permission denied reading '{args.logfile}'.")

    except OSError as error:
        print(f"Error: Could not read file: {error}")


if __name__=="__main__":
    main()