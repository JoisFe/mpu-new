//  MPU, A shim driver allows in-docker nvidia-smi showing correct process list without modify anything
//  Copyright (C) 2021, Matpool
//
//  This program is free software; you can redistribute it and/or modify
//  it under the terms of the GNU General Public License as published by
//  the Free Software Foundation; either version 2 of the License, or
//  (at your option) any later version.
//
//  This program is distributed in the hope that it will be useful,
//  but WITHOUT ANY WARRANTY; without even the implied warranty of
//  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//  GNU General Public License for more details.
//
//  You should have received a copy of the GNU General Public License along
//  with this program; if not, write to the Free Software Foundation, Inc.,
//  51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

#include "mpu_syscall_hook.h"

#include <linux/syscalls.h>
#include <linux/cgroup.h>
#include <asm/paravirt.h>
#include <linux/slab.h>
#include <linux/file.h>

#if (LINUX_VERSION_CODE >= KERNEL_VERSION(3,9,0))
#define FILE_INODE(f) (f->f_inode)
#else
#define FILE_INODE(f) (f->f_path.dentry->d_inode)
#endif // FILE_INODE

#if !USE_KPROBE_HOOK
// 기존 syscall 테이블 후킹 방식에서만 사용

// kernel 4.17 introduces syscall wrapper
#ifdef CONFIG_ARCH_HAS_SYSCALL_WRAPPER
typedef asmlinkage long (*ioctl_fn)(const struct pt_regs *);

typedef struct mpu_ioctl_private_s
{
  mpu_ioctl_call_t c;
  ioctl_fn ioctl;
  const struct pt_regs *regs;
} mpu_ioctl_private_t;

static asmlinkage long mpu_hooked_ioctl(const struct pt_regs *regs);
#else
typedef asmlinkage long (*ioctl_fn)(unsigned int fd, unsigned int cmd, unsigned long arg);

typedef struct mpu_ioctl_private_s
{
  mpu_ioctl_call_t c;
  ioctl_fn ioctl;
} mpu_ioctl_private_t;

static asmlinkage long mpu_hooked_ioctl(unsigned int fd, unsigned int cmd, unsigned long arg);
#endif // CONFIG_ARCH_HAS_SYSCALL_WRAPPER
#endif // !USE_KPROBE_HOOK

// all its fields are immutable without ownership
typedef struct mpu_syscall_hook_s
{
  mpu_module_t *module;
  mpu_ctx_t *ctx;
  unsigned long **syscall_tbl;
  ioctl_fn ioctl;
} mpu_syscall_hook_t;

static mpu_syscall_hook_t mpu_hook_instance;

static dev_t get_rdev(unsigned int fd)
{
  struct fd f = fdget(fd);
  struct inode *inode;
  dev_t rdev = 0;

  if (f.file)
  {
    inode = FILE_INODE(f.file);
    if (inode)
    {
      rdev = inode->i_rdev;
    }
    fdput(f);
  }
  return rdev;
}

#if USE_FTRACE_HOOK
// ftrace 기반 ioctl 후킹

// ftrace hook 구조체
static struct ftrace_hook ioctl_hook = {
    .name = "__x64_sys_ioctl",  // 커널 5.15에서 사용하는 ioctl 심볼
    .function = fh_sys_ioctl,
    .original = &real_sys_ioctl,
};

// ftrace 주소 해결
static int fh_resolve_hook_address(struct ftrace_hook *hook)
{
    typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);
    kallsyms_lookup_name_t kallsyms_lookup_name;
    
#ifdef KPROBE_LOOKUP
    register_kprobe(&kp);
    kallsyms_lookup_name = (kallsyms_lookup_name_t) kp.addr;
    unregister_kprobe(&kp);
#endif

    hook->address = kallsyms_lookup_name(hook->name);
    if (!hook->address) {
        // 다른 심볼명으로 시도
        hook->name = "sys_ioctl";
        hook->address = kallsyms_lookup_name(hook->name);
    }
    
    if (!hook->address) {
        return -ENOENT;
    }

    *((unsigned long*) hook->original) = hook->address;
    return 0;
}

// ftrace 콜백 (커널 5.15에 맞게 수정)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,11,0)
static void fh_ftrace_thunk(unsigned long ip, unsigned long parent_ip,
                           struct ftrace_ops *ops, struct ftrace_regs *fregs)
{
    struct ftrace_hook *hook = container_of(ops, struct ftrace_hook, ops);
    struct pt_regs *regs = ftrace_get_regs(fregs);
    
    if (!within_module(parent_ip, THIS_MODULE))
        regs->ip = (unsigned long) hook->function;
}
#else
static void fh_ftrace_thunk(unsigned long ip, unsigned long parent_ip,
                           struct ftrace_ops *ops, struct pt_regs *regs)
{
    struct ftrace_hook *hook = container_of(ops, struct ftrace_hook, ops);
    
    if (!within_module(parent_ip, THIS_MODULE))
        regs->ip = (unsigned long) hook->function;
}
#endif

// ftrace hook 설치
static int fh_install_hook(struct ftrace_hook *hook)
{
    int err;

    err = fh_resolve_hook_address(hook);
    if (err)
        return err;

    hook->ops.func = fh_ftrace_thunk;
    hook->ops.flags = FTRACE_OPS_FL_SAVE_REGS
                    | FTRACE_OPS_FL_IPMODIFY;

    err = ftrace_set_filter_ip(&hook->ops, hook->address, 0, 0);
    if (err) {
        return err;
    }

    err = register_ftrace_function(&hook->ops);
    if (err) {
        ftrace_set_filter_ip(&hook->ops, hook->address, 1, 0);
        return err;
    }

    return 0;
}

static void fh_remove_hook(struct ftrace_hook *hook)
{
    unregister_ftrace_function(&hook->ops);
    ftrace_set_filter_ip(&hook->ops, hook->address, 1, 0);
}

// 후킹된 ioctl 함수
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
static asmlinkage long fh_sys_ioctl(const struct pt_regs *regs)
{
    unsigned int fd = (unsigned int)regs->di;
    unsigned int cmd = (unsigned int)regs->si;
    unsigned long arg = (unsigned long)regs->dx;
    dev_t dev;
    long ret;
    mpu_ioctl_call_t ioctl_call;

    dev = get_rdev(fd);
    
    // NVIDIA 디바이스인 경우 MPU 로직 호출
    if (MAJOR(dev) == NV_MAJOR_DEVICE_NUMBER) {
        ioctl_call.fd = fd;
        ioctl_call.cmd = cmd;
        ioctl_call.arg = arg;
        
        ret = mpu_hook_instance.module->ioctl(mpu_hook_instance.ctx, &ioctl_call, dev);
        return ret;
    }
    
    // 원본 ioctl 호출
    return real_sys_ioctl(regs);
}
#else
static asmlinkage long fh_sys_ioctl(unsigned int fd, unsigned int cmd, unsigned long arg)
{
    dev_t dev;
    long ret;
    mpu_ioctl_call_t ioctl_call;

    dev = get_rdev(fd);
    
    // NVIDIA 디바이스인 경우 MPU 로직 호출
    if (MAJOR(dev) == NV_MAJOR_DEVICE_NUMBER) {
        ioctl_call.fd = fd;
        ioctl_call.cmd = cmd;
        ioctl_call.arg = arg;
        
        ret = mpu_hook_instance.module->ioctl(mpu_hook_instance.ctx, &ioctl_call, dev);
        return ret;
    }
    
    // 원본 ioctl 호출
    return real_sys_ioctl(fd, cmd, arg);
}
#endif

#elif USE_KPROBE_HOOK
// kprobe 기반 ioctl 후킹
static int ioctl_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
  unsigned int fd, cmd;
  unsigned long arg;
  dev_t dev;
  
  // x86_64에서 시스템콜 인자 추출
#ifdef CONFIG_ARCH_HAS_SYSCALL_WRAPPER
  fd = (unsigned int)regs->di;
  cmd = (unsigned int)regs->si;
  arg = (unsigned long)regs->dx;
#else
  fd = (unsigned int)regs->di;
  cmd = (unsigned int)regs->si;  
  arg = (unsigned long)regs->dx;
#endif

  dev = get_rdev(fd);
  
  // NVIDIA 디바이스인 경우만 처리
  if (MAJOR(dev) == NV_MAJOR_DEVICE_NUMBER) {
    mpu_ioctl_call_t ioctl_call = {
      .fd = fd,
      .cmd = cmd, 
      .arg = arg
    };
    mpu_hook_instance.module->ioctl(mpu_hook_instance.ctx, &ioctl_call, dev);
  }
  
  return 0; // 원본 함수 계속 실행
}
#endif

#if !USE_FTRACE_HOOK
// 기존 syscall 테이블 후킹을 위한 추가 정의들
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 3, 0)
static inline void write_cr0_forced(unsigned long val)
{
	unsigned long __force_order;

	asm volatile(
		"mov %0, %%cr0"
		: "+r"(val), "+m"(__force_order));
}
#define WRITE_CR0(f) write_cr0_forced(f)
#else
#define WRITE_CR0(f) write_cr0(f)
#endif

static void write_syscall(unsigned long **syscall_tbl, ioctl_fn sys_ioctl)
{
  unsigned long local_cr0;

  local_cr0 = read_cr0();
  WRITE_CR0(local_cr0 & ~0x00010000);
  syscall_tbl[__NR_ioctl] = (unsigned long *)sys_ioctl;
  WRITE_CR0(local_cr0);
}
#endif // !USE_FTRACE_HOOK

int mpu_init_ioctl_hook(mpu_module_t *module, mpu_ctx_t *ctx)
{
  int ret;

  if (!module || !module->ioctl || !ctx)
  {
    return -EINVAL;
  }

  mpu_hook_instance.module = module;
  mpu_hook_instance.ctx = ctx;
  mpu_hook_instance.syscall_tbl = NULL;
  mpu_hook_instance.ioctl = NULL;

#if USE_FTRACE_HOOK
  ret = fh_install_hook(&ioctl_hook);
  if (ret < 0) {
    return ret;
  }
  return 0;
#elif USE_KPROBE_HOOK
  ret = register_kprobe(&ioctl_kp);
  if (ret < 0) {
    // 다른 심볼명으로 시도
    ioctl_kp.symbol_name = "sys_ioctl";
    ret = register_kprobe(&ioctl_kp);
    if (ret < 0) {
      return ret;
    }
  }
  return 0;
#else
  // 기존 syscall 테이블 후킹 방식
  unsigned long **syscall_tbl;
  ioctl_fn sys_ioctl;

#ifdef KPROBE_LOOKUP
  typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);
  kallsyms_lookup_name_t kallsyms_lookup_name;
  
  ret = register_kprobe(&kp);
  if (ret < 0) {
    return ret;
  }
  
  kallsyms_lookup_name = (kallsyms_lookup_name_t) kp.addr;
  unregister_kprobe(&kp);
  
  if (!kallsyms_lookup_name) {
    return -ENXIO;
  }
#endif

  syscall_tbl = (unsigned long **)(kallsyms_lookup_name("sys_call_table"));
  if (!syscall_tbl)
  {
    return -ENXIO;
  }
  
  sys_ioctl = (ioctl_fn)syscall_tbl[__NR_ioctl];
  mpu_hook_instance.syscall_tbl = syscall_tbl;
  mpu_hook_instance.ioctl = sys_ioctl;

  // prevent any re-ordering causing accessing null mpu_hook_instance when hook triggered
  barrier();
  write_syscall(syscall_tbl, mpu_hooked_ioctl);

  return 0;
#endif
}

// if module is un-loaded but still retain hooked ioctl address
// the kernel will be panic
void mpu_exit_ioctl_hook(void)
{
#if USE_FTRACE_HOOK
  fh_remove_hook(&ioctl_hook);
#elif USE_KPROBE_HOOK
  unregister_kprobe(&ioctl_kp);
#else
  if (mpu_hook_instance.syscall_tbl && mpu_hook_instance.ioctl)
  {
    write_syscall(mpu_hook_instance.syscall_tbl, mpu_hook_instance.ioctl);
  }
#endif
}

#if !USE_KPROBE_HOOK
// 기존 syscall 테이블 후킹 방식의 함수들

#ifdef CONFIG_ARCH_HAS_SYSCALL_WRAPPER
static asmlinkage long mpu_hooked_ioctl(const struct pt_regs *regs)
{
  unsigned int fd;
  unsigned int cmd;
  unsigned long arg;
  dev_t dev;
  mpu_ioctl_private_t pc;
  
  fd = (unsigned int)regs->di;
  cmd = (unsigned int)regs->si;
  arg = (unsigned long)regs->dx;
  dev = get_rdev(fd);
  
  pc.c.fd = fd;
  pc.c.cmd = cmd;
  pc.c.arg = arg;
  pc.ioctl = mpu_hook_instance.ioctl;
  pc.regs = regs;
  
  return mpu_hook_instance.module->ioctl(mpu_hook_instance.ctx, &pc.c, dev);
}
#else
static asmlinkage long mpu_hooked_ioctl(unsigned int fd, unsigned int cmd, unsigned long arg)
{
  dev_t dev;
  mpu_ioctl_private_t pc;
  
  dev = get_rdev(fd);
  
  pc.c.fd = fd;
  pc.c.cmd = cmd;
  pc.c.arg = arg;
  pc.ioctl = mpu_hook_instance.ioctl;
  
  return mpu_hook_instance.module->ioctl(mpu_hook_instance.ctx, &pc.c, dev);
}
#endif // CONFIG_ARCH_HAS_SYSCALL_WRAPPER
#endif // !USE_KPROBE_HOOK

long mpu_call_ioctl(mpu_ioctl_call_t *c)
{
#if USE_FTRACE_HOOK
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
  struct pt_regs regs;
  regs.di = c->fd;
  regs.si = c->cmd;
  regs.dx = c->arg;
  return real_sys_ioctl(&regs);
#else
  return real_sys_ioctl(c->fd, c->cmd, c->arg);
#endif
#elif USE_KPROBE_HOOK
  return 0;
#else
  mpu_ioctl_private_t *pc;
  pc = container_of(c, mpu_ioctl_private_t, c);
#ifdef CONFIG_ARCH_HAS_SYSCALL_WRAPPER
  return pc->ioctl(pc->regs);
#else
  return pc->ioctl(c->fd, c->cmd, c->arg);
#endif
#endif
}
