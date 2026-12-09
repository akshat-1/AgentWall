"""Lean Python shell-shim runtime (fallback when the native shim cannot be built).

Imports only built-in modules (``os``, ``sys``, ``_socket``, ``_signal``): the
``json``/``socket``/``signal`` stack costs ~10 ms of start-up per intercepted
shell. Mirrors ``native/shim.c``; uses the compact ``kv`` reply format.
"""

import os
import sys

US = "\x1f"
DEPTH_ENV = "AGENTWALL_SHELL_DEPTH"
GRANT_ENV = "AGENTWALL_GRANT"
ACTOR_ENV = "AGENTWALL_ACTOR"
_ARG_OPTS = {"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}
_ESC = {'"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def parse_shell_argv(args):
    """Return (mode, command_or_script, rest); mode is ``c``, ``script`` or ``stdin``."""
    c_flag = False
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            break
        if a in _ARG_OPTS:
            i += 2
            continue
        if a.startswith("--"):
            i += 1
            continue
        if (a.startswith("-") or a.startswith("+")) and len(a) > 1:
            if a[0] == "-" and "c" in a[1:]:
                c_flag = True
            i += 1
            continue
        break
    rest = args[i:]
    if c_flag:
        return ("c", rest[0], rest[1:]) if rest else ("c", "", [])
    if rest:
        return "script", rest[0], rest[1:]
    return "stdin", None, []


def jstr(s):
    if s is None:
        return "null"
    out = []
    for ch in s:
        e = _ESC.get(ch)
        if e:
            out.append(e)
        elif ch < " " or ch == "\x7f" or "\ud800" <= ch <= "\udfff":
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


class _Ctl:
    def __init__(self, path, timeout):
        import _socket

        self.s = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        self.s.settimeout(5.0)
        self.s.connect(path)
        self.s.settimeout(timeout)

    def request(self, line):
        self.s.sendall(line.encode("utf-8", "surrogateescape") + b"\n")
        buf = b""
        while b"\n" not in buf:
            chunk = self.s.recv(65536)
            if not chunk:
                raise OSError("supervisor closed the connection")
            buf += chunk
        return buf.split(b"\n", 1)[0].decode("utf-8", "replace").split(US)

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def _complete(ctl, event_id, code, blocked=False):
    if ctl is None or not event_id:
        return
    try:
        ctl.request('{"op":"complete","reply":"kv","event_id":%s,"exit_code":%d%s}'
                    % (jstr(event_id), code, ',"blocked":true' if blocked else ""))
    except OSError:
        pass


def run(sock, session, fail_mode, real_map, timeout=None, argv=None):
    import _signal

    argv = list(argv if argv is not None else sys.argv)
    name = os.path.basename(argv[0]).lstrip("-") or "sh"
    real = real_map.get(name) or real_map.get("bash") or real_map.get("sh")
    if not real:
        sys.stderr.write("agentwall: no real shell known for %r\n" % name)
        return 127
    mode, cmd, _rest = parse_shell_argv(argv[1:])
    depth = int(os.environ.get(DEPTH_ENV, "0") or 0)
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = None
    payload = None
    if mode == "c":
        target = cmd or ""
    elif mode == "script":
        target = "<script %s>" % cmd
        try:
            with open(cmd, "rb") as fh:
                payload = fh.read(4000).decode("utf-8", "replace")
        except OSError:
            pass
    else:
        target = "<interactive shell>" if os.isatty(0) else "<shell reading stdin>"
    grant = os.environ.get(GRANT_ENV) or None
    req = ('{"op":"evaluate","reply":"kv","session":%s,"action":{"actor":%s,"action_type":"shell","target":%s,'
           '"payload":%s,"cwd":%s,"meta":{"argv":[%s],"shell":%s,"mode":%s,"depth":%d,"ppid":%d,"pid":%d,"grant":%s}}}'
           % (jstr(session), jstr(os.environ.get(ACTOR_ENV) or "agent"), jstr(target), jstr(payload), jstr(cwd),
              ",".join(jstr(a) for a in argv), jstr(name), jstr(mode), depth, os.getppid(), os.getpid(), jstr(grant)))

    ctl = None
    try:
        ctl = _Ctl(sock, timeout)
        f = ctl.request(req) + [""] * 6
    except OSError as exc:
        if fail_mode != "open":
            sys.stderr.write("agentwall: cannot reach the AgentWall supervisor (%s); refusing to run (fail-closed).\n" % exc)
            return 126
        f = ["1", "", "", "", "", ""]
    allow, event_id, new_grant, rule, reason, unset = f[:6]
    if allow != "1":
        sys.stderr.write("agentwall: blocked: %s [%s]\n" % (reason or "blocked by policy", rule or "?"))
        _complete(ctl, event_id, 126, True)
        return 126

    env = dict(os.environ)
    for k in unset.split(","):
        if k:
            env.pop(k, None)
    env[DEPTH_ENV] = str(depth + 1)
    if new_grant:
        env[GRANT_ENV] = new_grant

    sigs = (_signal.SIGINT, _signal.SIGQUIT, _signal.SIGTERM, _signal.SIGHUP, _signal.SIGUSR1, _signal.SIGUSR2,
            _signal.SIGWINCH, _signal.SIGPIPE)
    _signal.signal(_signal.SIGINT, _signal.SIG_IGN)
    _signal.signal(_signal.SIGQUIT, _signal.SIG_IGN)
    try:
        # setsigdef: the child must not inherit the ignored SIGINT/SIGQUIT (Ctrl-C must work).
        pid = os.posix_spawn(real, argv, env, setsigdef=sigs, setsigmask=())
    except OSError as exc:
        sys.stderr.write("agentwall: cannot start %s: %s\n" % (real, exc))
        _complete(ctl, event_id, 127)
        return 127

    def _forward(signum, _frame):
        try:
            os.kill(pid, signum)
        except ProcessLookupError:
            pass

    for sig in (_signal.SIGTERM, _signal.SIGHUP, _signal.SIGUSR1, _signal.SIGUSR2, _signal.SIGWINCH):
        _signal.signal(sig, _forward)
    _, status = os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(status)
    _complete(ctl, event_id, code)
    if ctl is not None:
        ctl.close()
    if code < 0:
        _signal.signal(-code, _signal.SIG_DFL)
        os.kill(os.getpid(), -code)
        return 128 - code
    return code
