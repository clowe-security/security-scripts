"""
Purpose: Flags source IPs with 3 or more failed SSH login attempts, a
common indicator of brute-force activity. Multiple usernames from the
same IP is a stronger signal, since it suggests password spraying or
credential stuffing rather than one user mistyping a password.

Input: A log file path passed as a command-line argument
(e.g. `python3 ssh_failed_login_detector.py auth.log`). Each line is
expected to be an sshd auth log entry containing a login status
("Failed" or "Accepted"), a username after "for", and a source IP
after "from".

Logic: One compiled regex extracts three named groups per line:
status, username, and source IP. It handles "invalid user" lines
(attempts against accounts that do not exist) and usernames that
contain dots or hyphens. Only "Failed" lines are counted; "Accepted"
lines are ignored. For each IP, the script tracks a failure count and
the set of distinct usernames attempted.

Output: Prints an ALERT for every IP with 3 or more failures, listing
the usernames it tried. Returns a dictionary keyed by IP with each
IP's failure count and username set, including IPs below the alert
threshold.

Limitations: Counts failures across the whole file with no time
window, so 3 failures spread over days alerts the same as 3 in a
minute. IPv4 only.
"""
import re
import argparse


def ssh_failed_login_detector(ssh_logs):
    pattern = re.compile(r']: (?P<login>\w+).*?for (?:invalid user )?(?P<user>[\w.-]+).*?from (?P<ip>\d+\.\d+\.\d+\.\d+)')
    counts = {}

    for line in ssh_logs:
        match = pattern.search(line)

        if match:
            login = match.group('login')
            user = match.group('user')
            ip = match.group('ip')

            if login == 'Failed':
                if ip not in counts:
                    counts[ip] = {'count':1, 'users': {user}}
                else:
                    counts[ip]['count'] = counts[ip]['count'] + 1
                    counts[ip]['users'].add(user)

    for ip, data in counts.items():
        if data['count'] >= 3:
            print(f'ALERT: {ip} failed to login {data["count"]} times on these user account(s) {data["users"]}!')

    return counts

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Detect brute-force SSH login attempts from a log file.")
    parser.add_argument("logfile", help="Path to the SSH auth log file to analyze")
    args = parser.parse_args()


    try:
        with open(args.logfile, 'r') as f:
            lines = f.readlines()
        results = ssh_failed_login_detector(lines)
        print(results)
    except FileNotFoundError:
        print('ERROR: File not found')
    except PermissionError:
        print('ERROR: You do not have permission to view this file')


