# x86_64 的 SIGSYS 入口 stub。
#
# 由 `as --64` + `objcopy -O binary -j .text` 汇编成字节，嵌进
# `xtask/src/loader_stub.rs` 的 `X86_64_STUB`。改这里之后必须重新生成字节，
# 否则两边会不一致（有单测对冲校验）。
#
# 入口约定：glibc 的 ld.so 被内核直接 execve 时，%rsp 指向 argc，
# %rdx 是 rtld_fini。stub 必须原样保留所有通用寄存器与 %rsp。

    .text
    .globl stub_start
stub_start:
    push %rax
    push %rcx
    push %rdx
    push %rbx
    push %rbp
    push %rsi
    push %rdi
    push %r8
    push %r9
    push %r10
    push %r11
    push %r12
    push %r13
    push %r14
    push %r15
    sub $0x20, %rsp
    lea handler(%rip), %rax
    mov %rax, 0x00(%rsp)              # sa_handler
    movq $0x14000004, 0x08(%rsp)      # SA_RESTORER|SA_RESTART|SA_SIGINFO
    lea restorer(%rip), %rax
    mov %rax, 0x10(%rsp)              # sa_restorer
    movq $0, 0x18(%rsp)               # sa_mask
    mov $31, %edi                     # SIGSYS
    mov %rsp, %rsi
    xor %edx, %edx
    mov $8, %r10d                     # sigsetsize
    mov $13, %eax                     # rt_sigaction
    syscall
    add $0x20, %rsp
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %r11
    pop %r10
    pop %r9
    pop %r8
    pop %rdi
    pop %rsi
    pop %rbp
    pop %rbx
    pop %rdx
    pop %rcx
    pop %rax
replay_patch:
    .byte 0xe9, 0x00, 0x00, 0x00, 0x00  # jmp → replay（注入时改写）

handler:
    cmpl $1, 8(%rsi)                  # siginfo.si_code == SYS_SECCOMP
    jne 1f
    movq $-38, 0x90(%rdx)             # ucontext->uc_mcontext.gregs[REG_RAX] = -ENOSYS
    ret
1:
    # 非 seccomp 的 SIGSYS：恢复 SIG_DFL 后重新投递，保持默认语义。
    sub $0x20, %rsp
    movq $0, 0x00(%rsp)
    movq $0, 0x08(%rsp)
    movq $0, 0x10(%rsp)
    movq $0, 0x18(%rsp)
    mov $31, %edi
    mov %rsp, %rsi
    xor %edx, %edx
    mov $8, %r10d
    mov $13, %eax                     # rt_sigaction(SIGSYS, {SIG_DFL}, NULL, 8)
    syscall
    add $0x20, %rsp
    mov $39, %eax                     # getpid
    syscall
    mov %eax, %r8d
    mov $186, %eax                    # gettid
    syscall
    mov %eax, %esi
    mov %r8d, %edi
    mov $31, %edx
    mov $234, %eax                    # tgkill(pid, tid, SIGSYS)
    syscall
    ret

restorer:
    mov $15, %eax                     # rt_sigreturn
    syscall
