/* SPDX-License-Identifier: GPL-2.0 */
/*
 * HPYC VMX 汇编入口
 *
 * lace_vmx_exit_entry : VM-exit 后 CPU 按 VMCS 的 HOST_RSP/HOST_RIP 跳到这里。
 * lace_vmx_launch     : 写入 guest 的 RSP/RFLAGS/RIP 后执行 VMLAUNCH。
 *                       成功时后续指令已经在 guest 中执行，直接 ret 返回调用者。
 */
#include <linux/linkage.h>

	.text

/*
 * void lace_vmx_exit_entry(void)
 */
	.p2align 4
	.globl lace_vmx_exit_entry
	.type lace_vmx_exit_entry, @function
lace_vmx_exit_entry:
	cli
	cld
	pushq %r15
	pushq %r14
	pushq %r13
	pushq %r12
	pushq %r11
	pushq %r10
	pushq %r9
	pushq %r8
	pushq %rbp
	pushq %rdi
	pushq %rsi
	pushq %rdx
	pushq %rcx
	pushq %rbx
	pushq %rax
	movq %rsp, %rdi
	call lace_vmexit_dispatch
	popq %rax
	popq %rbx
	popq %rcx
	popq %rdx
	popq %rsi
	popq %rdi
	popq %rbp
	popq %r8
	popq %r9
	popq %r10
	popq %r11
	popq %r12
	popq %r13
	popq %r14
	popq %r15
	vmresume
	/* VMRESUME 失败无法恢复，停住等待人工重启虚拟机 */
	cli
1:
	hlt
	jmp 1b
	.size lace_vmx_exit_entry, .-lace_vmx_exit_entry

/*
 * int lace_vmx_launch(void)
 */
	.p2align 4
	.globl lace_vmx_launch
	.type lace_vmx_launch, @function
lace_vmx_launch:
	pushfq
	popq %rax
	andq $-2, %rax		/* 清 CF：VMLAUNCH 成功后不会被下面的 jc 误判 */
	movl $0x6820, %edx	/* GUEST_RFLAGS */
	vmwrite %rax, %rdx
	movq %rsp, %rax
	movl $0x681c, %edx	/* GUEST_RSP */
	vmwrite %rax, %rdx
	leaq lace_vmx_guest_resume(%rip), %rax
	movl $0x681e, %edx	/* GUEST_RIP */
	vmwrite %rax, %rdx
	vmlaunch
	.globl lace_vmx_guest_resume
	.type lace_vmx_guest_resume, @function
lace_vmx_guest_resume:
	jc 1f
	xorl %eax, %eax
	ret
1:
	movl $1, %eax
	ret
	.size lace_vmx_launch, .-lace_vmx_launch
