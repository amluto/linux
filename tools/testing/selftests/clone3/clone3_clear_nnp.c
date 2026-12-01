// SPDX-License-Identifier: GPL-2.0
/*
 * Run policy checks in a domain with a known expected result:
 *
 *   CLONE_CLEAR_NNP_EXPECT=allow ./clone3_clear_nnp
 *   CLONE_CLEAR_NNP_EXPECT=deny ./clone3_clear_nnp
 *
 * This selects the expected result; it does not change LSM policy.  Ordinary
 * CLONE_NEWUSER must be allowed in either case.  Without an explicit expectation,
 * the lsm_policy tests skip before attempting CLONE_CLEAR_NNP.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/stat.h>

#include "clone3_selftests.h"
#include "kselftest_harness.h"

#ifndef CLONE_CLEAR_NNP
#define CLONE_CLEAR_NNP 0x00000040
#endif

#ifndef CLONE_NNP
#define CLONE_NNP (1ULL << 35)
#endif

static int get_nnp(void)
{
	return prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
}

static int wait_child(pid_t pid)
{
	int status, ret;

	do {
		ret = waitpid(pid, &status, 0);
	} while (ret < 0 && errno == EINTR);

	if (ret != pid || !WIFEXITED(status))
		return KSFT_FAIL;
	return WEXITSTATUS(status);
}

static pid_t change_userns(bool use_clone3, uint64_t flags)
{
	struct __clone_args args = {
		.flags = flags,
		.exit_signal = SIGCHLD,
	};

	if (use_clone3)
		return sys_clone3(&args, sizeof(args));

	/* libc's unshare() takes int, but the syscall takes unsigned long. */
	return syscall(__NR_unshare, (unsigned long)flags);
}

FIXTURE(clear_nnp) {
	int expected_clear_errno;
};

FIXTURE_VARIANT(clear_nnp) {
	bool use_clone3;
};

FIXTURE_VARIANT_ADD(clear_nnp, clone3) {
	.use_clone3 = true,
};

FIXTURE_VARIANT_ADD(clear_nnp, unshare) {
	.use_clone3 = false,
};

FIXTURE_SETUP(clear_nnp)
{
	const char *expect = getenv("CLONE_CLEAR_NNP_EXPECT");
	pid_t pid;
	int ret;

	self->expected_clear_errno = -1;
	if (expect) {
		ASSERT_TRUE(!strcmp(expect, "allow") || !strcmp(expect, "deny")) {
			TH_LOG("CLONE_CLEAR_NNP_EXPECT must be allow or deny");
		}
		self->expected_clear_errno = !strcmp(expect, "deny") ? EACCES : 0;
	}

	/* Probe ordinary userns creation without changing the test's userns. */
	pid = fork();
	ASSERT_GE(pid, 0);
	if (!pid) {
		pid = change_userns(variant->use_clone3, CLONE_NEWUSER);
		if (pid < 0) {
			if (errno == ENOSYS || errno == EINVAL || errno == EPERM ||
			    errno == EACCES || errno == ENOSPC || errno == EUSERS)
				_exit(KSFT_SKIP);
			_exit(KSFT_FAIL);
		}
		_exit(pid ? wait_child(pid) : KSFT_PASS);
	}
	ret = wait_child(pid);
	if (ret == KSFT_SKIP)
		SKIP(return, "User namespace creation unavailable");
	ASSERT_EQ(ret, KSFT_PASS);
}

FIXTURE_TEARDOWN(clear_nnp) {}

static bool state_matches(const struct stat *old_ns, int nnp, bool new_userns,
			  bool filtered)
{
	struct stat ns;
	bool changed;

	if (get_nnp() != nnp || stat("/proc/self/ns/user", &ns))
		return false;
	changed = ns.st_dev != old_ns->st_dev || ns.st_ino != old_ns->st_ino;
	if (changed != new_userns)
		return false;
	if (filtered && (syscall(__NR_getppid) != -1 || errno != EACCES))
		return false;
	return true;
}

static void check_transition(struct __test_metadata *_metadata, bool use_clone3,
			     uint64_t flags, int expected_nnp, bool filtered)
{
	struct stat old_ns;
	int old_nnp = get_nnp();
	pid_t pid;

	ASSERT_EQ(stat("/proc/self/ns/user", &old_ns), 0);
	pid = change_userns(use_clone3, flags);
	if (pid < 0 && errno == EACCES && (flags & CLONE_CLEAR_NNP)) {
		ASSERT_TRUE(state_matches(&old_ns, old_nnp, false, filtered));
		SKIP(return, "CLONE_CLEAR_NNP denied by LSM");
	}
	ASSERT_GE(pid, 0);
	if (use_clone3) {
		if (!pid)
			_exit(state_matches(&old_ns, expected_nnp, true, filtered) ?
			      KSFT_PASS : KSFT_FAIL);
		ASSERT_EQ(wait_child(pid), KSFT_PASS);
		EXPECT_TRUE(state_matches(&old_ns, old_nnp, false, filtered));
	} else {
		EXPECT_TRUE(state_matches(&old_ns, expected_nnp, true, filtered));
	}
}

TEST_F(clear_nnp, clear)
{
	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
	check_transition(_metadata, variant->use_clone3,
			 CLONE_NEWUSER | CLONE_CLEAR_NNP, 0, false);
}

TEST_F(clear_nnp, already_clear)
{
	if (get_nnp())
		SKIP(return, "Test runner already has no_new_privs set");
	check_transition(_metadata, variant->use_clone3,
			 CLONE_NEWUSER | CLONE_CLEAR_NNP, 0, false);
}

TEST_F(clear_nnp, inherit)
{
	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
	check_transition(_metadata, variant->use_clone3, CLONE_NEWUSER, 1, false);
}

static void check_lsm_policy(struct __test_metadata *_metadata, bool use_clone3,
			     int expected_errno)
{
	struct stat old_ns;
	int old_nnp = get_nnp();
	int saved_errno;
	pid_t pid;

	if (expected_errno < 0)
		SKIP(return, "Set CLONE_CLEAR_NNP_EXPECT=allow or deny for policy checks");

	ASSERT_EQ(stat("/proc/self/ns/user", &old_ns), 0);
	pid = change_userns(use_clone3, CLONE_NEWUSER | CLONE_CLEAR_NNP);
	saved_errno = errno;
	if (use_clone3 && !pid)
		_exit(state_matches(&old_ns, 0, true, false) ? KSFT_PASS : KSFT_FAIL);
	if (pid > 0)
		ASSERT_EQ(wait_child(pid), KSFT_PASS);

	if (expected_errno) {
		ASSERT_EQ(pid, -1);
		EXPECT_EQ(saved_errno, expected_errno);
		EXPECT_TRUE(state_matches(&old_ns, old_nnp, false, false));
	} else {
		ASSERT_GE(pid, 0);
		EXPECT_TRUE(state_matches(&old_ns, use_clone3 ? old_nnp : 0,
					  !use_clone3, false));
	}
}

TEST_F(clear_nnp, lsm_policy)
{
	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
	check_lsm_policy(_metadata, variant->use_clone3, self->expected_clear_errno);
}

TEST_F(clear_nnp, lsm_policy_already_clear)
{
	if (get_nnp())
		SKIP(return, "Test runner already has no_new_privs set");
	check_lsm_policy(_metadata, variant->use_clone3, self->expected_clear_errno);
}

static int install_filter(unsigned int flags)
{
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getppid, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = {
		.len = ARRAY_SIZE(filter),
		.filter = filter,
	};

	return syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog);
}

TEST_F(clear_nnp, keep_seccomp)
{
	int ret;

	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
	ret = install_filter(0);
	if (ret && (errno == ENOSYS || errno == EINVAL))
		SKIP(return, "Seccomp filters unavailable");
	ASSERT_EQ(ret, 0);
	check_transition(_metadata, variant->use_clone3,
			 CLONE_NEWUSER | CLONE_CLEAR_NNP, 0, true);
}

static void check_invalid(struct __test_metadata *_metadata, bool use_clone3,
			  uint64_t flags)
{
	struct stat old_ns;
	int saved_errno;
	pid_t pid;

	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
	ASSERT_EQ(stat("/proc/self/ns/user", &old_ns), 0);
	pid = change_userns(use_clone3, flags);
	saved_errno = errno;
	if (use_clone3 && !pid)
		_exit(KSFT_FAIL);
	if (pid > 0)
		wait_child(pid);
	ASSERT_EQ(pid, -1);
	EXPECT_EQ(saved_errno, EINVAL);
	EXPECT_TRUE(state_matches(&old_ns, 1, false, false));
}

TEST_F(clear_nnp, requires_newuser)
{
	check_invalid(_metadata, variant->use_clone3, CLONE_CLEAR_NNP);
}

TEST_F(clear_nnp, conflicts_with_nnp)
{
	if (!variant->use_clone3 && ULONG_MAX < CLONE_NNP)
		SKIP(return, "CLONE_NNP cannot be passed to 32-bit unshare");
	check_invalid(_metadata, variant->use_clone3,
		      CLONE_NEWUSER | CLONE_CLEAR_NNP | CLONE_NNP);
}

struct tsync_data {
	pthread_barrier_t barrier;
	int ret;
	int error;
	int nnp;
};

static void *tsync_thread(void *arg)
{
	struct tsync_data *data = arg;

	data->ret = prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
	if (!data->ret)
		data->ret = install_filter(SECCOMP_FILTER_FLAG_TSYNC);
	data->error = errno;
	pthread_barrier_wait(&data->barrier);
	/* Stay in the thread group until the clone/unshare check completes. */
	pthread_barrier_wait(&data->barrier);
	data->nnp = get_nnp();
	return NULL;
}

TEST_F(clear_nnp, keep_seccomp_tsync)
{
	struct tsync_data data = {};
	pthread_t thread;

	ASSERT_EQ(pthread_barrier_init(&data.barrier, NULL, 2), 0);
	ASSERT_EQ(pthread_create(&thread, NULL, tsync_thread, &data), 0);
	pthread_barrier_wait(&data.barrier);
	if (!data.ret) {
		/* This thread received the filter and NNP from its sibling. */
		ASSERT_EQ(get_nnp(), 1);
		ASSERT_EQ(syscall(__NR_getppid), -1);
		ASSERT_EQ(errno, EACCES);
		if (variant->use_clone3)
			check_transition(_metadata, true,
					 CLONE_NEWUSER | CLONE_CLEAR_NNP, 0, true);
		else
			check_invalid(_metadata, false,
				      CLONE_NEWUSER | CLONE_CLEAR_NNP);
	}
	pthread_barrier_wait(&data.barrier);
	ASSERT_EQ(pthread_join(thread, NULL), 0);
	ASSERT_EQ(pthread_barrier_destroy(&data.barrier), 0);
	if (data.ret == -1 && (data.error == ENOSYS || data.error == EINVAL))
		SKIP(return, "Seccomp TSYNC unavailable");
	ASSERT_EQ(data.ret, 0);
	EXPECT_EQ(data.nnp, 1);
	/* Once single-threaded again, unshare may clear the synchronized NNP. */
	if (!variant->use_clone3)
		check_transition(_metadata, false,
				 CLONE_NEWUSER | CLONE_CLEAR_NNP, 0, true);
}

TEST_F(clear_nnp, fs)
{
	/* clone shares fs; unshare explicitly requests a private fs. */
	if (variant->use_clone3) {
		check_invalid(_metadata, true,
			      CLONE_NEWUSER | CLONE_CLEAR_NNP | CLONE_FS);
	} else {
		ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
		check_transition(_metadata, false,
				 CLONE_NEWUSER | CLONE_CLEAR_NNP | CLONE_FS,
				 0, false);
	}
}

TEST_F(clear_nnp, files)
{
	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
	check_transition(_metadata, variant->use_clone3,
			 CLONE_NEWUSER | CLONE_CLEAR_NNP | CLONE_FILES, 0, false);
}

TEST_F(clear_nnp, late_clone_failure)
{
	struct __clone_args args = {
		.flags = CLONE_NEWUSER | CLONE_CLEAR_NNP | CLONE_PIDFD,
		.exit_signal = SIGCHLD,
		.pidfd = 1, /* Fault after the new user namespace was allocated. */
	};
	struct stat old_ns;
	pid_t pid;
	int saved_errno;

	if (!variant->use_clone3)
		SKIP(return, "clone3-specific failure path");
	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
	ASSERT_EQ(stat("/proc/self/ns/user", &old_ns), 0);
	pid = sys_clone3(&args, sizeof(args));
	saved_errno = errno;
	if (!pid)
		_exit(KSFT_FAIL);
	if (pid > 0)
		wait_child(pid);
	ASSERT_EQ(pid, -1);
	if (saved_errno == EACCES) {
		ASSERT_TRUE(state_matches(&old_ns, 1, false, false));
		SKIP(return, "CLONE_CLEAR_NNP denied by LSM");
	}
	EXPECT_EQ(saved_errno, EFAULT);
	EXPECT_TRUE(state_matches(&old_ns, 1, false, false));
}

TEST_HARNESS_MAIN
