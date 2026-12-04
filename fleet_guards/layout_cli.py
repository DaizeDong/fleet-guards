"""Print a companion path by address, for launchers and scripts that are not Python.

    python -m fleet_guards.layout_cli path <repo> <address> [name=value ...] [--write] [--sub REL]

Prints the path with no trailing newline. --write applies write_path (binds {machine} to
CLAUDE_MACHINE_ID, refuses owner-written nodes, creates the parent directory). Exit 1 with a
message on stderr for any layout, branch or companion error.
"""
import os
import sys

from fleet_guards.runtime import layout


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    write = "--write" in args
    args = [a for a in args if a != "--write"]
    sub = None
    if "--sub" in args:
        i = args.index("--sub")
        sub = args[i + 1] if i + 1 < len(args) else None
        del args[i:i + 2]
    if len(args) < 3 or args[0] != "path" or sub == "":
        sys.stderr.write(__doc__)
        return 2
    _cmd, repo, address, *pairs = args
    params = {}
    for pair in pairs:
        name, sep, value = pair.partition("=")
        if not sep:
            sys.stderr.write("parameter %r is not name=value\n" % pair)
            return 2
        params[name] = value
    try:
        lay = layout(source_root=os.path.abspath(repo))
        path = lay.write_path(address, sub=sub, **params) if write else lay.path(address, sub=sub, **params)
    except Exception as exc:  # noqa: BLE001  one message, never a traceback, for a launcher
        sys.stderr.write("%s: %s\n" % (type(exc).__name__, exc))
        return 1
    sys.stdout.write(str(path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
