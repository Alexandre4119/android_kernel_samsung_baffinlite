/*
 * linux/kernel/seccomp.c
 *
 * Copyright 2004-2005  Andrea Arcangeli <andrea@cpushare.com>
 *
 * This defines a simple but solid secure-computing mode.
 *
 * Filter mode is a backport of the 3.10 implementation to this 3.4 kernel.
 * Instead of the later dedicated interpreter it reuses the socket BPF
 * validator and interpreter (sk_chk_filter/sk_run_filter) with a synthetic
 * skb wrapping struct seccomp_data, which is what 3.5 did upstream.
 *
 * Known limits of this backport, all deliberate:
 *  - SECCOMP_RET_ERRNO and SECCOMP_RET_TRACE are treated as SECCOMP_RET_KILL
 *    (fail closed); Android's shipped policies only use ALLOW/KILL.
 *  - Filters are never freed. Android installs the filter once in zygote
 *    before forking, so the leak is a handful of pages.
 */

#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/skbuff.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <asm/ptrace.h>
#include <asm/processor.h>
#include <asm/unistd.h>

/* #define SECCOMP_DEBUG 1 */

/*
 * Secure computing mode 1 allows only read/write/exit/sigreturn.
 * To be fully secure this must be combined with rlimit
 * to limit the stack allocations too.
 */
static int mode1_syscalls[] = {
	__NR_seccomp_read, __NR_seccomp_write, __NR_seccomp_exit, __NR_seccomp_sigreturn,
	0, /* null terminated */
};

#ifdef CONFIG_COMPAT
static int mode1_syscalls_32[] = {
	__NR_seccomp_read_32, __NR_seccomp_write_32, __NR_seccomp_exit_32, __NR_seccomp_sigreturn_32,
	0, /* null terminated */
};
#endif

#ifdef CONFIG_SECCOMP_FILTER

struct seccomp_filter {
	struct seccomp_filter *prev;
	struct sock_fprog prog;
};

static void populate_seccomp_data(struct pt_regs *regs, int this_syscall,
				  struct seccomp_data *sd)
{
	sd->nr = this_syscall;
	/*
	 * AUDIT_ARCH_ARM for little-endian ARM (EM_ARM | __AUDIT_ARCH_LE),
	 * spelled out because this tree's audit.h does not pull in the
	 * ELF machine constants.
	 */
	sd->arch = 0x40000028U;
	sd->instruction_pointer = KSTK_EIP(current);
	sd->args[0] = regs->ARM_r0;
	sd->args[1] = regs->ARM_r1;
	sd->args[2] = regs->ARM_r2;
	sd->args[3] = regs->ARM_r3;
	sd->args[4] = regs->ARM_r4;
	sd->args[5] = regs->ARM_r5;
}

/*
 * Reject everything that would make sk_run_filter look outside the
 * seccomp_data blob: there is no packet behind this skb, so any load that
 * could fall through to skb_copy_bits() would dereference a NULL skb->head.
 */
static int seccomp_check_filter(struct sock_filter *filter, unsigned int flen)
{
	unsigned int pc;

	for (pc = 0; pc < flen; pc++) {
		struct sock_filter *ftest = &filter[pc];

		switch (ftest->code) {
		case BPF_S_LD_W_ABS:
			/* word loads must stay inside struct seccomp_data */
			if (ftest->k & (sizeof(u32) - 1))
				return -EINVAL;
			if (ftest->k + sizeof(u32) > sizeof(struct seccomp_data))
				return -EINVAL;
			break;
		case BPF_S_LD_W_IND:
		case BPF_S_LD_H_IND:
		case BPF_S_LD_B_IND:
		case BPF_S_LD_H_ABS:
		case BPF_S_LD_B_ABS:
		case BPF_S_LDX_B_MSH:
			return -EINVAL;
		default:
			break;
		}
	}

	return 0;
}

static u32 seccomp_run_filters(struct seccomp_data *sd)
{
	struct seccomp_filter *f = ACCESS_ONCE(current->seccomp.filter);
	struct sk_buff skb;
	u32 ret = SECCOMP_RET_ALLOW;

	/* Ensure unexpected behaviour doesn't result in failing open. */
	if (unlikely(f == NULL))
		return SECCOMP_RET_KILL;

	memset(&skb, 0, sizeof(skb));
	skb.len = sizeof(*sd);
	skb.data = (unsigned char *)sd;

	for (; f; f = f->prev) {
		u32 cur_ret = sk_run_filter(&skb, f->prog.filter);

		if ((cur_ret & SECCOMP_RET_ACTION) < (ret & SECCOMP_RET_ACTION))
			ret = cur_ret;
	}

	return ret;
}

static long seccomp_set_mode_filter(const char __user *filter)
{
	struct seccomp_filter *f;
	struct sock_fprog fprog;
	size_t fsize;
	long ret;

	if (copy_from_user(&fprog, filter, sizeof(fprog)))
		return -EFAULT;

	if (fprog.filter == NULL || fprog.len == 0 ||
	    fprog.len > BPF_MAXINSNS)
		return -EINVAL;

	fsize = fprog.len * sizeof(struct sock_filter);
	f = kzalloc(sizeof(*f) + fsize, GFP_KERNEL);
	if (!f)
		return -ENOMEM;

	if (copy_from_user(f->prog.filter, fprog.filter, fsize)) {
		kfree(f);
		return -EFAULT;
	}
	f->prog.len = fprog.len;

	ret = sk_chk_filter(f->prog.filter, fprog.len);
	if (ret)
		goto out;

	ret = seccomp_check_filter(f->prog.filter, fprog.len);
	if (ret)
		goto out;

	/* Filters are immutable and never freed; see the file header. */
	f->prev = current->seccomp.filter;
	current->seccomp.filter = f;
	current->seccomp.mode = SECCOMP_MODE_FILTER;
	set_thread_flag(TIF_SECCOMP);
	return 0;

out:
	kfree(f);
	return ret;
}

#else /* CONFIG_SECCOMP_FILTER */

static long seccomp_set_mode_filter(const char __user *filter)
{
	return -EINVAL;
}

#endif /* CONFIG_SECCOMP_FILTER */

int __secure_computing(const struct pt_regs *regs, int this_syscall)
{
	int mode = current->seccomp.mode;
	int *syscall;

	switch (mode) {
	case SECCOMP_MODE_STRICT:
		syscall = mode1_syscalls;
#ifdef CONFIG_COMPAT
		if (is_compat_task())
			syscall = mode1_syscalls_32;
#endif
		do {
			if (*syscall == this_syscall)
				return 0;
		} while (*++syscall);
		break;
#ifdef CONFIG_SECCOMP_FILTER
	case SECCOMP_MODE_FILTER: {
		struct seccomp_data sd;

		populate_seccomp_data((struct pt_regs *)regs, this_syscall, &sd);

		switch (seccomp_run_filters(&sd) & SECCOMP_RET_ACTION) {
		case SECCOMP_RET_ALLOW:
			return 0;
		case SECCOMP_RET_KILL:
		default:
			/* ERRNO/TRAP/TRACE are not emulated: fail closed. */
			break;
		}
		break;
	}
#endif
	default:
		BUG();
	}

#ifdef SECCOMP_DEBUG
	dump_stack();
#endif
	audit_seccomp(this_syscall);
	do_exit(SIGKILL);
}

long prctl_get_seccomp(void)
{
	return current->seccomp.mode;
}

long prctl_set_seccomp(unsigned long seccomp_mode, void __user *filter)
{
	long ret;

	/* can set it only once to be even more secure */
	ret = -EPERM;
	if (unlikely(current->seccomp.mode))
		goto out;

	ret = -EINVAL;
	switch (seccomp_mode) {
	case SECCOMP_MODE_STRICT:
		current->seccomp.mode = SECCOMP_MODE_STRICT;
		set_thread_flag(TIF_SECCOMP);
#ifdef TIF_NOTSC
		disable_TSC();
#endif
		ret = 0;
		break;
	case SECCOMP_MODE_FILTER:
		ret = seccomp_set_mode_filter(filter);
		break;
	default:
		break;
	}

out:
	return ret;
}
