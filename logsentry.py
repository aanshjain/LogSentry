import argparse
import re


LOG_PATTERN = re.compile(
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

            if not line:
                malformed+=1
                continue

            match=LOG_PATTERN.match(line)

            if not match:
                malformed+=1
                continue

            record=match.groupdict()
            records.append(record)

    return total_lines,records,malformed


def print_summary(total_lines,records,malformed):
    successful=sum(1 for record in records if record["status"]=="SUCCESS")
    failed=sum(1 for record in records if record["status"]=="FAILED")

    print("\n========== LOGSENTRY SUMMARY ==========")
    print(f"Total lines read       : {total_lines}")
    print(f"Valid records parsed   : {len(records)}")
    print(f"Successful logins      : {successful}")
    print(f"Failed logins          : {failed}")
    print(f"Malformed lines skipped: {malformed}")
    print("=======================================\n")


def main():
    parser=argparse.ArgumentParser(
        description="LogSentry - Authentication log parser"
    )
    parser.add_argument(
        "logfile",
        nargs="?",
        default="sample_auth.log",
        help="Path to the authentication log file"
    )
    args=parser.parse_args()

    try:
        total_lines,records,malformed=parse_logs(args.logfile)
        print_summary(total_lines,records,malformed)

    except FileNotFoundError:
        print(f"Error: File '{args.logfile}' was not found.")
    except PermissionError:
        print(f"Error: Permission denied while reading '{args.logfile}'.")
    except OSError as error:
        print(f"Error: Could not read the file: {error}")


if __name__=="__main__":
    main()
