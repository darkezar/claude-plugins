"""Поддельный gh для tests/test_publish_check.py: ответы из JSON-файла FAKE_SPEC, вызовы — в FAKE_LOG."""

import json
import os
import sys


def fail(message):
    print(message, file=sys.stderr)
    sys.exit(1)


def main():
    with open(os.environ["FAKE_SPEC"], encoding="utf-8") as source:
        spec = json.load(source)
    args = sys.argv[1:]
    with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as log:
        log.write(json.dumps(["gh", *args]) + "\n")
    if args[:2] == ["pr", "view"]:
        print(json.dumps(spec["pr"]))
    elif args[:2] == ["repo", "view"]:
        if spec.get("default_branch") is None:
            fail("HTTP 502")
        print(json.dumps({"defaultBranchRef": {"name": spec["default_branch"]}}))
    elif args[:2] == ["api", "user"]:
        print(json.dumps({"login": spec.get("viewer", "someone")}))
    elif args[0] == "api" and "/branches/" in args[1]:
        state = spec.get("protected", {}).get(args[1].rsplit("/", 1)[1], "404")
        if state == "404":
            fail("gh: Branch not found (HTTP 404)")
        if state == "error":
            fail("gh: HTTP 502")
        print(json.dumps({"protected": state}))
    else:
        fail("unexpected gh call")


main()
