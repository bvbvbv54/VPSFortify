"""Bounded pipes, deadline and process-group cancellation inside a systemd cgroup."""
import os
import selectors
import signal
import subprocess
import time


def run(argv, *, env, cwd, timeout, limit=8 * 1024 * 1024):
    child = subprocess.Popen(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True, close_fds=True, bufsize=0)
    buffers = {'stdout': bytearray(), 'stderr': bytearray()}
    status = 'completed'
    deadline = time.monotonic() + timeout
    selector = selectors.DefaultSelector()
    try:
        selector.register(child.stdout, selectors.EVENT_READ, 'stdout')
        selector.register(child.stderr, selectors.EVENT_READ, 'stderr')
        while selector.get_map():
            if time.monotonic() >= deadline:
                status = 'timed-out'
                break
            for key, _ in selector.select(timeout=min(0.2, max(0, deadline - time.monotonic()))):
                data = os.read(key.fd, 65536)
                if not data:
                    selector.unregister(key.fileobj)
                    continue
                dest = buffers[key.data]
                if len(dest) + len(data) > limit:
                    status = 'output-limit'
                    break
                dest.extend(data)
            if status != 'completed':
                break
        if status == 'completed':
            try:
                child.wait(timeout=max(0.01, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                status = 'timed-out'
    finally:
        # Even a successful parent must not leave descendants running after its scan.
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait()
        selector.close()
        child.stdout.close()
        child.stderr.close()
    return dict(status=status, code=child.returncode,
                stdout=bytes(buffers['stdout']).decode('utf-8', 'replace') if status == 'completed' else '',
                stderr=bytes(buffers['stderr']).decode('utf-8', 'replace') if status == 'completed' else '')
