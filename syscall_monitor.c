#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/tracepoint.h>
#include <trace/events/syscalls.h>

static int suspicious_exec(const char __user *filename)
{
	char buf[64];

	if (strncpy_from_user(buf, filename, sizeof(buf)) < 0)
		return 0;

	buf[sizeof(buf) - 1] = '\0';

	if (strstr(buf, "nc") || strstr(buf, "wget") || strstr(buf, "nmap"))
		return 1;

	return 0;
}

static void sys_enter_handler(void *ignore, struct pt_regs *regs, long id)
{
	if (id == __NR_execve) {
		const char __user *filename = (const char __user *)regs->di;

		if (suspicious_exec(filename))
			pr_warn("syscall_monitor: suspicious execve by pid %d (%s)\n",
				current->pid, current->comm);
	}
}

static struct tracepoint *tp_sys_enter;

static void sys_enter_lookup(struct tracepoint *tp, void *priv)
{
	if (strcmp(tp->name, "sys_enter") == 0)
		tp_sys_enter = tp;
}

static void lookup_tracepoints(void)
{
	for_each_kernel_tracepoint(sys_enter_lookup, NULL);
}

static int __init syscall_monitor_init(void)
{
	int ret;

	lookup_tracepoints();
	if (!tp_sys_enter)
		return -ENOENT;

	ret = tracepoint_probe_register(tp_sys_enter,
					(void *)sys_enter_handler, NULL);
	if (ret) {
		pr_err("syscall_monitor: tracepoint register failed: %d\n", ret);
		return ret;
	}

	pr_info("syscall_monitor: module loaded\n");
	return 0;
}

static void __exit syscall_monitor_exit(void)
{
	if (tp_sys_enter)
		tracepoint_probe_unregister(tp_sys_enter,
					    (void *)sys_enter_handler, NULL);

	pr_info("syscall_monitor: module unloaded\n");
}

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Example");
MODULE_DESCRIPTION("Simple syscall monitor");
MODULE_VERSION("0.1");

module_init(syscall_monitor_init);
module_exit(syscall_monitor_exit);