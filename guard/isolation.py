"""Linux worker policy. Activate only inside a disposable single-threaded process."""
import ctypes
import errno
import resource

def restrict():
    sc = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    ptr = ctypes.c_void_p
    u32 = ctypes.c_uint32
    sc.seccomp_init.argtypes = [u32]
    sc.seccomp_init.restype = ptr
    sc.seccomp_rule_add.argtypes = [ptr, u32, ctypes.c_int, ctypes.c_uint]
    sc.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    sc.seccomp_load.argtypes = [ptr]
    sc.seccomp_release.argtypes = [ptr]
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (4, 5))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    ctx = sc.seccomp_init(0x00050000 | errno.EPERM)
    if not ctx:
        raise RuntimeError("seccomp initialization failed")
    try:
        # stdin/stdout pipes are inherited. No open, socket, clone, exec or ptrace.
        for name in ("read write close brk mmap mmap2 mremap munmap mprotect madvise fstat newfstatat "
                     "lseek clock_gettime gettimeofday getpid gettid futex futex_time64 "
                     "rt_sigaction rt_sigreturn rt_sigprocmask sigaltstack exit exit_group").split():
            number = sc.seccomp_syscall_resolve_name(name.encode("ascii"))
            if number >= 0 and sc.seccomp_rule_add(ctx, 0x7fff0000, number, 0) != 0:
                raise RuntimeError("seccomp rule failed")
        if sc.seccomp_load(ctx):
            raise RuntimeError("seccomp installation failed")
    finally:
        sc.seccomp_release(ctx)
