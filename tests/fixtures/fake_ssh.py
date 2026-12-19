"""Поддельный ssh для tests/test_publish_check.py: только `ssh -G [-F <конфиг>] <host>`.

Алиасы хостов — FAKE_SPEC["ssh_hosts"], с -F — FAKE_SPEC["ssh_configs"][<конфиг>];
вызовы — в FAKE_LOG; соединений нет.
"""

import json
import os
import sys


def main():
    with open(os.environ["FAKE_SPEC"], encoding="utf-8") as source:
        spec = json.load(source)
    args = sys.argv[1:]
    with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as log:
        log.write(json.dumps(["ssh", *args]) + "\n")
    hosts = spec.get("ssh_hosts", {})
    if len(args) == 4 and args[0] == "-G" and args[1] == "-F":
        hosts, args = spec.get("ssh_configs", {}).get(args[2], {}), [args[0], args[3]]
    if len(args) != 2 or args[0] != "-G":
        print("fake ssh: connections are disabled", file=sys.stderr)
        sys.exit(255)
    print(f"user git\nhostname {hosts.get(args[1], args[1])}\nport 22")


main()
