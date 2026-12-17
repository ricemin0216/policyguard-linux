#!/bin/sh
set -eu

image=policy-guard:0.5.7
legacy_containers='policy-guard-kylin policy-guard-kylin-compat policy-guard-kylin-compat-040 policy-guard-kylin-compat-050 policy-guard-kylin-compat-051 policy-guard-kylin-compat-052 policy-guard-kylin-compat-053 policy-guard-kylin-compat-054 policy-guard-kylin-compat-055 policy-guard-kylin-compat-056'
container=policy-guard-kylin-compat-057
volume=policy-guard-kylin-data

bootstrap=$(cat <<'PYTHON'
import ctypes
import errno
import os
import sys
import threading


class Filter(ctypes.Structure):
    _fields_ = [
        ('code', ctypes.c_ushort),
        ('jump_if_true', ctypes.c_ubyte),
        ('jump_if_false', ctypes.c_ubyte),
        ('value', ctypes.c_uint),
    ]


class Program(ctypes.Structure):
    _fields_ = [('length', ctypes.c_ushort), ('filters', ctypes.POINTER(Filter))]


if os.uname().machine != 'x86_64':
    sys.exit('This launch script requires Linux x86_64.')

load_word = 0x20
jump_if_equal = 0x15
return_value = 0x06
audit_arch_x86_64 = 0xC000003E
clone3 = 435
seccomp_errno = 0x00050000
seccomp_allow = 0x7FFF0000

# Stack an additional filter. Return ENOSYS for clone3 so glibc falls back
# to clone, which remains subject to Docker's existing seccomp filter.
# See https://github.com/moby/moby/pull/42836 for the Docker runtime fix.
filters = (Filter * 6)(
    Filter(load_word, 0, 0, 4),  # seccomp_data.arch
    Filter(jump_if_equal, 0, 3, audit_arch_x86_64),
    Filter(load_word, 0, 0, 0),  # seccomp_data.nr
    Filter(jump_if_equal, 0, 1, clone3),
    Filter(return_value, 0, 0, seccomp_errno | errno.ENOSYS),
    Filter(return_value, 0, 0, seccomp_allow),
)
program = Program(len(filters), filters)
libc = ctypes.CDLL(None, use_errno=True)
libc.prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
libc.prctl.restype = ctypes.c_int

pr_set_no_new_privs = 38
pr_set_seccomp = 22
seccomp_mode_filter = 2
for option, value, pointer in (
    (pr_set_no_new_privs, 1, 0),
    (pr_set_seccomp, seccomp_mode_filter, ctypes.addressof(program)),
):
    if libc.prctl(option, value, pointer, 0, 0) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))

if sys.argv[1:] == ['--check']:
    worker = threading.Thread(target=lambda: None)
    worker.start()
    worker.join()
    print('Policy Guard container threading check passed.')
else:
    os.execv(sys.executable, [
        sys.executable, '-m', 'uvicorn', 'app.main:app',
        '--host', '0.0.0.0', '--port', '27080',
    ])
PYTHON
)

docker run --rm --pull=never "$image" python -c "$bootstrap" --check

if docker container inspect "$container" >/dev/null 2>&1; then
    docker start "$container"
    exit
fi

for legacy_container in $legacy_containers; do
    legacy_running=$(docker container inspect --format '{{.State.Running}}' "$legacy_container" 2>/dev/null || true)
    if [ "$legacy_running" = true ]; then
        docker stop "$legacy_container"
    fi
done

docker run -d --pull=never --name "$container" \
    -p 127.0.0.1:27080:27080 -v "$volume:/data" \
    "$image" python -c "$bootstrap"
printf 'Policy Guard: http://127.0.0.1:27080/\n'
