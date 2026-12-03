/* SPDX-License-Identifier: LGPL-2.1+ */

#include "config.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <libgen.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <wait.h>
#include <linux/magic.h>
#include <linux/sched.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/vfs.h>

#include "sysfs_fuse.h"

#include "bindings.h"
#include "cpuset_parse.h"
#include "memory_utils.h"
#include "cgroups/cgroup.h"
#include "cgroups/cgroup_utils.h"
#include "lxcfs_fuse_compat.h"
#include "utils.h"

static off_t get_sysfile_size(const char *which);

#define SYS_CPU_DIR		"/sys/devices/system/cpu/"
#define SYS_CPU_DIR_LEN		STRLITERALLEN(SYS_CPU_DIR)
#define SYS_CPU_ONLINE_PATH	SYS_CPU_DIR "online"
#define SYS_CPU_OFFLINE_PATH	SYS_CPU_DIR "offline"

/* Parse "/sys/devices/system/cpu/cpuN" and hand back the trailing part. */
static bool sys_cpu_index(const char *path, int *cpu, const char **rest)
{
	const char prefix[] = SYS_CPU_DIR "cpu";
	char *end;
	long nr;

	if (strncmp(path, prefix, sizeof(prefix) - 1) != 0)
		return false;

	path += sizeof(prefix) - 1;
	if (!isdigit((unsigned char)*path))
		return false;

	errno = 0;
	nr = strtol(path, &end, 10);
	if (errno == ERANGE || nr > INT_MAX)
		return false;

	*cpu = (int)nr;
	*rest = end;
	return true;
}

static bool is_cpu_online_file(const char *path, int *cpu)
{
	const char *rest;
	int nr;

	if (!sys_cpu_index(path, &nr, &rest) || strcmp(rest, "/online") != 0)
		return false;

	if (cpu)
		*cpu = nr;
	return true;
}

static bool is_cpu_dir(const char *path, int *cpu)
{
	const char *rest;
	int nr;

	if (!sys_cpu_index(path, &nr, &rest) || *rest != '\0')
		return false;

	if (cpu)
		*cpu = nr;
	return true;
}

static bool is_virtual_cpu_file(const char *path)
{
	int cpu;

	return strcmp(path, SYS_CPU_ONLINE_PATH) == 0 ||
	       strcmp(path, SYS_CPU_OFFLINE_PATH) == 0 ||
	       is_cpu_online_file(path, &cpu);
}

/* Return -ENODATA if we cannot determine a container view. */
static int sys_cpu_online_mask(char **mask)
{
	__do_free char *cg = NULL, *cpu_cg = NULL, *cpuset = NULL;
	struct fuse_context *fc = fuse_get_context();
	struct lxcfs_opts *opts = fc->private_data;
	pid_t initpid;
	int max_cpus;

	initpid = lookup_initpid_in_store(fc->pid);
	if (initpid <= 1 || is_shared_pidns(initpid))
		initpid = fc->pid;

	cg = get_pid_cgroup(initpid, "cpuset");
	if (!cg)
		return -ENODATA;
	prune_init_slice(cg);
	cpuset = get_cpuset(cg);
	if (!cpuset)
		return -ENODATA;

	if (!*cpuset || !opts || !opts->use_cfs || !cgroup_ops->can_use_cpuview(cgroup_ops)) {
		*mask = move_ptr(cpuset);
		return 0;
	}

	cpu_cg = get_pid_cgroup(initpid, "cpu");
	if (!cpu_cg)
		return -ENODATA;
	prune_init_slice(cpu_cg);
	max_cpus = max_cpu_count(cg, cpu_cg);
	if (max_cpus > 1) {
		if (asprintf(mask, "0-%d", max_cpus - 1) >= 0)
			return 0;
		*mask = NULL;
		return -ENOMEM;
	}

	*mask = strdup("0");
	return *mask ? 0 : -ENOMEM;
}

/* The host's offline list can extend beyond both present and possible. */
static char *sys_cpu_offline_mask(const char *mask)
{
	__do_free char *online = read_file_strip_newline(SYS_CPU_ONLINE_PATH);
	__do_free char *offline = read_file_strip_newline(SYS_CPU_OFFLINE_PATH);
	__do_free char *domain = NULL;

	if (!online || !offline)
		return NULL;
	domain = lxc_string_join(",", (const char *[]){online, offline, NULL}, false);
	if (!domain)
		return NULL;
	return cpuset_complement(domain, mask);
}

static int sys_virtual_cpu_file(const char *path, char **content)
{
	__do_free char *mask = NULL, *offline = NULL;
	const char *value;
	int cpu, ret;

	ret = sys_cpu_online_mask(&mask);
	if (ret < 0)
		return ret;
	if (is_cpu_online_file(path, &cpu)) {
		value = cpu_in_cpuset(cpu, mask) ? "1" : "0";
	} else if (strcmp(path, SYS_CPU_OFFLINE_PATH) == 0) {
		offline = sys_cpu_offline_mask(mask);
		if (!offline)
			return errno ? -errno : -EIO;
		value = offline;
	} else {
		value = mask;
	}

	ret = asprintf(content, "%s\n", value);
	if (ret < 0) {
		*content = NULL;
		return -ENOMEM;
	}
	return ret;
}

static int sys_virtual_cpu_size(const char *path)
{
	__do_free char *content = NULL;

	return sys_virtual_cpu_file(path, &content);
}

static int sys_cpu_file_read(const char *path, char *buf, size_t size,
			     off_t offset, struct file_info *d)
{
	static pthread_mutex_t cache_lock = PTHREAD_MUTEX_INITIALIZER;
	__do_free char *content = NULL;
	int len;

	if (offset < 0)
		return -EINVAL;

	/*
	 * Refresh at offset zero; concurrent preads share the handle's snapshot.
	 * Keep cgroup and sysfs I/O outside the lock.
	 */
	pthread_mutex_lock(&cache_lock);
	if (!offset || !d->cached) {
		pthread_mutex_unlock(&cache_lock);
		len = sys_virtual_cpu_file(path, &content);
		if (len == -ENODATA) {
			content = read_file(path);
			if (!content)
				return errno ? -errno : -EIO;
			len = strlen(content);
		}
		if (len < 0)
			return len;

		pthread_mutex_lock(&cache_lock);
		if (!offset || !d->cached) {
			free(d->buf);
			d->buf = move_ptr(content);
			d->buflen = len + 1;
			d->size = len;
			d->cached = 1;
		}
	}
	len = offset >= d->size ? 0 : d->size - offset;
	if (size < (size_t)len)
		len = size;
	if (len)
		memcpy(buf, d->buf + offset, len);
	pthread_mutex_unlock(&cache_lock);
	return len;
}

static int filler_sys_devices_system_cpu(const char *path, void *buf,
					 fuse_fill_dir_t filler)
{
	__do_closedir DIR *dirp = NULL;
	struct dirent *dirent;

	dirp = opendir(path);
	if (!dirp)
		return -ENOENT;

	while ((dirent = readdir(dirp))) {
		if (dirent_fillerat(filler, dirp, dirent, buf, 0) != 0)
			return -ENOENT;
	}

	return 0;
}

static int get_st_mode(const char *path, mode_t *mode)
{
	struct stat sb;
	int ret;

	ret = lstat(path, &sb);
	if (ret < 0)
		return -ENOENT;

	*mode = sb.st_mode;
	return 0;
}

static off_t get_sysfile_size(const char *which)
{
	__do_fclose FILE *f = NULL;
	__do_free char *line = NULL;
	size_t len = 0;
	ssize_t sz, answer = 0;

	f = fopen(which, "re");
	if (!f)
		return 0;

	while ((sz = getline(&line, &len, f)) != -1)
		answer += sz;

	return answer;
}

static int sys_getattr_legacy(const char *path, struct stat *sb)
{
	struct timespec now;

	memset(sb, 0, sizeof(struct stat));
	if (clock_gettime(CLOCK_REALTIME, &now) < 0)
		return -EINVAL;

	sb->st_uid = sb->st_gid = 0;
	sb->st_atim = sb->st_mtim = sb->st_ctim = now;
	if (strcmp(path, "/sys") == 0) {
		sb->st_mode = S_IFDIR | 00555;
		sb->st_nlink = 2;
		return 0;
	}

	if (strcmp(path, "/sys/devices") == 0) {
		sb->st_mode = S_IFDIR | 00555;
		sb->st_nlink = 2;
		return 0;
	}

	if (strcmp(path, "/sys/devices/system") == 0) {
		sb->st_mode = S_IFDIR | 00555;
		sb->st_nlink = 2;
		return 0;
	}

	if (strcmp(path, "/sys/devices/system/cpu") == 0) {
		sb->st_mode = S_IFDIR | 00555;
		sb->st_nlink = 2;
		return 0;
	}

	if (strcmp(path, "/sys/devices/system/cpu/online") == 0) {
		int len = sys_virtual_cpu_size(path);
		if (len < 0 && len != -ENODATA)
			return len;
		sb->st_size = len < 0 ? get_sysfile_size(path) : len;
		sb->st_mode = S_IFREG | 00444;
		sb->st_nlink = 1;
		return 0;
	}

	return -ENOENT;
}

__lxcfs_fuse_ops int sys_getattr(const char *path, struct stat *sb)
{
	int ret;
	struct timespec now;
	mode_t st_mode;

	if (!liblxcfs_functional())
		return -EIO;

	if (!liblxcfs_can_use_sys_cpu())
		return sys_getattr_legacy(path, sb);

	memset(sb, 0, sizeof(struct stat));
	if (clock_gettime(CLOCK_REALTIME, &now) < 0)
		return -EINVAL;

	sb->st_uid = sb->st_gid = 0;
	sb->st_atim = sb->st_mtim = sb->st_ctim = now;

	/* Some virtual CPU files have no host counterpart, e.g. cpu0/online. */
	if (is_virtual_cpu_file(path)) {
		int vlen = sys_virtual_cpu_size(path);

		if (vlen < 0 && vlen != -ENODATA)
			return vlen;
		if (vlen >= 0) {
			sb->st_size = vlen;
			sb->st_mode = S_IFREG | 00444;
			sb->st_nlink = 1;
			return 0;
		}
	}

	ret = get_st_mode(path, &st_mode);
	if (ret)
		return -ENOENT;

	if (S_ISDIR(st_mode)) {
		sb->st_mode = st_mode;
		sb->st_nlink = 2;
		return 0;
	}

	if (S_ISREG(st_mode) || S_ISLNK(st_mode)) {
		sb->st_size = get_sysfile_size(path);
		sb->st_mode = st_mode;
		sb->st_nlink = 1;
		return 0;
	}

	return -ENOENT;
}

__lxcfs_fuse_ops int sys_release(const char *path, struct fuse_file_info *fi)
{
	do_release_file_info(fi);
	return 0;
}

__lxcfs_fuse_ops int sys_releasedir(const char *path, struct fuse_file_info *fi)
{
	do_release_file_info(fi);
	return 0;
}

__lxcfs_fuse_ops int sys_write(const char *path, const char *buf, size_t size,
			       off_t offset, struct fuse_file_info *fi)
{
	__do_close int fd = -EBADF;
	struct file_info *f = INTTYPE_TO_PTR(fi->fh);

	if (!liblxcfs_functional())
		return -EIO;

	if (f->type != LXC_TYPE_SYS_DEVICES_SYSTEM_CPU_SUBFILE)
		return -EINVAL;

	return -EACCES;
}

static int sys_readdir_legacy(const char *path, void *buf, fuse_fill_dir_t filler,
			      off_t offset, struct fuse_file_info *fi)
{
	if (strcmp(path, "/sys") == 0) {
		if (dir_filler(filler, buf, ".",	0) != 0 ||
		    dir_filler(filler, buf, "..",	0) != 0 ||
		    dirent_filler(filler, path, "devices", buf,  0) != 0)
			return -ENOENT;

		return 0;
	}
	if (strcmp(path, "/sys/devices") == 0) {
		if (dir_filler(filler, buf, ".",	0) != 0 ||
		    dir_filler(filler, buf, "..",	0) != 0 ||
		    dirent_filler(filler, path, "system", buf,  0) != 0)
			return -ENOENT;

		return 0;
	}
	if (strcmp(path, "/sys/devices/system") == 0) {
		if (dir_filler(filler, buf, ".",	0) != 0 ||
		    dir_filler(filler, buf, "..",	0) != 0 ||
		    dirent_filler(filler, path, "cpu", buf,  0) != 0)
			return -ENOENT;

		return 0;
	}
	if (strcmp(path, "/sys/devices/system/cpu") == 0) {
		if (dir_filler(filler, buf, ".",	0) != 0 ||
		    dir_filler(filler, buf, "..",	0) != 0 ||
		    dirent_filler(filler, path, "online", buf,  0) != 0)
			return -ENOENT;

		return 0;
	}

	return 0;
}

__lxcfs_fuse_ops int sys_readdir(const char *path, void *buf,
				 fuse_fill_dir_t filler, off_t offset,
				 struct fuse_file_info *fi)
{
	__do_closedir DIR *dirp = NULL;
	struct dirent *dirent;
	struct file_info *f = INTTYPE_TO_PTR(fi->fh);

	if (!liblxcfs_functional())
		return -EIO;

	if (!liblxcfs_can_use_sys_cpu())
		return sys_readdir_legacy(path, buf, filler, offset, fi);

	/*
	 * When we reload LXCFS and we don't load the lxcfs binary itself
	 * changes to such functions as lxcfs_opendir() aren't reflected so
	 * sys_opendir() doesn't run but sys_readdir() does. We need to account
	 * for that here.
	 */
	if (!f)
		return -EIO;

	switch (f->type) {
	case LXC_TYPE_SYS:
		if (dir_filler(filler, buf, ".", 0) != 0 ||
		    dir_filler(filler, buf, "..", 0) != 0 ||
		    dirent_filler(filler, path, "devices", buf, 0) != 0)
			return -ENOENT;
		return 0;
	case LXC_TYPE_SYS_DEVICES:
		if (dir_filler(filler, buf, ".", 0) != 0 ||
		    dir_filler(filler, buf, "..", 0) != 0 ||
		    dirent_filler(filler, path, "system", buf, 0) != 0)
			return -ENOENT;
		return 0;
	case LXC_TYPE_SYS_DEVICES_SYSTEM:
		if (dir_filler(filler, buf, ".", 0) != 0 ||
		    dir_filler(filler, buf, "..", 0) != 0 ||
		    dirent_filler(filler, path, "cpu", buf, 0) != 0)
			return -ENOENT;
		return 0;
	case LXC_TYPE_SYS_DEVICES_SYSTEM_CPU:
		if (dir_filler(filler, buf, ".",	0) != 0 ||
		    dir_filler(filler, buf, "..",	0) != 0)
			return -ENOENT;
		return filler_sys_devices_system_cpu(path, buf, filler);
	case LXC_TYPE_SYS_DEVICES_SYSTEM_CPU_SUBDIR: {
		int cpu, ret;
		bool cpu_dir, has_online = false;
		char online_path[PATH_MAX];

		cpu_dir = is_cpu_dir(path, &cpu);
		dirp = opendir_flags(path, O_CLOEXEC | O_NOFOLLOW);
		if (!dirp)
			return -errno;

		while ((dirent = readdir(dirp))) {
			if (cpu_dir && strcmp(dirent->d_name, "online") == 0)
				has_online = true;
			if (dirent_fillerat(filler, dirp, dirent, buf, 0) != 0)
				return -ENOENT;
		}

		/*
		 * The boot CPU has no "online" attribute in real sysfs. Add the
		 * virtual one so consumers counting online CPUs don't count
		 * CPU 0 as active when it isn't in the container's cpuset.
		 */
		if (cpu_dir && !has_online) {
			ret = snprintf(online_path, sizeof(online_path), "%s/online", path);
			if (ret < 0 || (size_t)ret >= sizeof(online_path))
				return -ENOENT;
			if (sys_virtual_cpu_size(online_path) >= 0 &&
			    dir_filler(filler, buf, "online", 0) != 0)
				return -ENOENT;
		}
		return 0;
	}
}

	return -EINVAL;
}

__lxcfs_fuse_ops int sys_readlink(const char *path, char *buf, size_t size)
{
	ssize_t ret;

	if (!liblxcfs_functional())
		return -EIO;

	ret = readlink(path, buf, size);
	if (ret < 0)
		return -errno;

	if ((size_t)ret > size)
		return -1;

	buf[ret] = '\0';

	return 0;
}

static int sys_open_legacy(const char *path, struct fuse_file_info *fi)
{
	__do_free struct file_info *info = NULL;
	int type = -1;

	if (strcmp(path, "/sys/devices") == 0)
		type = LXC_TYPE_SYS_DEVICES;
	if (strcmp(path, "/sys/devices/system") == 0)
		type = LXC_TYPE_SYS_DEVICES_SYSTEM;
	if (strcmp(path, "/sys/devices/system/cpu") == 0)
		type = LXC_TYPE_SYS_DEVICES_SYSTEM_CPU;
	if (strcmp(path, "/sys/devices/system/cpu/online") == 0)
		type = LXC_TYPE_SYS_DEVICES_SYSTEM_CPU_ONLINE;
	if (type == -1)
		return -ENOENT;

	info = malloc(sizeof(*info));
	if (!info)
		return -ENOMEM;

	memset(info, 0, sizeof(*info));
	info->type = type;

	info->buflen = get_sysfile_size(path) + BUF_RESERVE_SIZE;

	info->buf = malloc(info->buflen);
	if (!info->buf)
		return -ENOMEM;

	memset(info->buf, 0, info->buflen);
	/* set actual size to buffer size */
	info->size = info->buflen;

	fi->fh = PTR_TO_UINT64(move_ptr(info));
	return 0;
}

__lxcfs_fuse_ops int sys_open(const char *path, struct fuse_file_info *fi)
{
	__do_free struct file_info *info = NULL;
	int type = -1;

	if (!liblxcfs_functional())
		return -EIO;

	if (!liblxcfs_can_use_sys_cpu())
		return sys_open_legacy(path, fi);

	if (strcmp(path, SYS_CPU_ONLINE_PATH) == 0) {
		type = LXC_TYPE_SYS_DEVICES_SYSTEM_CPU_ONLINE;
	} else if (strncmp(path, SYS_CPU_DIR, SYS_CPU_DIR_LEN) == 0) {
		int ret;
		mode_t st_mode;

		ret = get_st_mode(path, &st_mode);
		if (ret) {
			/* A CPU without a host online attribute may have a virtual one. */
			if (!is_cpu_online_file(path, NULL) || sys_virtual_cpu_size(path) < 0)
				return ret;
			type = LXC_TYPE_SYS_DEVICES_SYSTEM_CPU_SUBFILE;
		} else if (S_ISREG(st_mode)) {
			type = LXC_TYPE_SYS_DEVICES_SYSTEM_CPU_SUBFILE;
		}
	}
	if (type == -1)
		return -ENOENT;

	info = malloc(sizeof(*info));
	if (!info)
		return -ENOMEM;

	memset(info, 0, sizeof(*info));
	info->type = type;

	info->buflen = get_sysfile_size(path) + BUF_RESERVE_SIZE;

	info->buf = malloc(info->buflen);
	if (!info->buf)
		return -ENOMEM;

	memset(info->buf, 0, info->buflen);
	/* set actual size to buffer size */
	info->size = info->buflen;

	fi->fh = PTR_TO_UINT64(move_ptr(info));
	return 0;
}

__lxcfs_fuse_ops int sys_opendir(const char *path, struct fuse_file_info *fi)
{
	__do_free struct file_info *dir_info = NULL;
	int type = -1;

	if (!liblxcfs_functional())
		return -EIO;

	if (strcmp(path, "/sys") == 0) {
		type = LXC_TYPE_SYS;
	} else if (strcmp(path, "/sys/devices") == 0) {
		type = LXC_TYPE_SYS_DEVICES;
	} else if (strcmp(path, "/sys/devices/system") == 0) {
		type = LXC_TYPE_SYS_DEVICES_SYSTEM;
	} else if (strcmp(path, "/sys/devices/system/cpu") == 0) {
		type = LXC_TYPE_SYS_DEVICES_SYSTEM_CPU;
	} else if (strncmp(path, "/sys/devices/system/cpu/",
			   STRLITERALLEN("/sys/devices/system/cpu/")) == 0) {
		int ret;
		mode_t st_mode;

		ret = get_st_mode(path, &st_mode);
		if (ret)
			return ret;

		if (S_ISDIR(st_mode))
			type = LXC_TYPE_SYS_DEVICES_SYSTEM_CPU_SUBDIR;
	}
	if (type == -1)
		return -ENOENT;

	dir_info = malloc(sizeof(*dir_info));
	if (!dir_info)
		return -ENOMEM;

	memset(dir_info, 0, sizeof(*dir_info));
	dir_info->type = type;
	dir_info->buf = NULL;
	dir_info->file = NULL;
	dir_info->buflen = 0;

	fi->fh = PTR_TO_UINT64(move_ptr(dir_info));
	return 0;
}

static int sys_access_legacy(const char *path, int mask)
{
	if (strcmp(path, "/sys") == 0 && access(path, R_OK) == 0)
		return 0;

	if (strcmp(path, "/sys/devices") == 0 && access(path, R_OK) == 0)
		return 0;

	if (strcmp(path, "/sys/devices/system") == 0 && access(path, R_OK) == 0)
		return 0;

	if (strcmp(path, "/sys/devices/system/cpu") == 0 &&
	    access(path, R_OK) == 0)
		return 0;

	/* these are all read-only */
	if ((mask & ~R_OK) != 0)
		return -EACCES;

	return 0;
}

__lxcfs_fuse_ops int sys_access(const char *path, int mask)
{
	if (!liblxcfs_functional())
		return -EIO;

	if (!liblxcfs_can_use_sys_cpu())
		return sys_access_legacy(path, mask);

	if (is_cpu_online_file(path, NULL) && access(path, F_OK) != 0 &&
	    sys_virtual_cpu_size(path) >= 0)
		return (mask & ~R_OK) != 0 ? -EACCES : 0;

	return access(path, mask);
}

__lxcfs_fuse_ops int sys_read(const char *path, char *buf, size_t size,
			      off_t offset, struct fuse_file_info *fi)
{
	struct file_info *f = INTTYPE_TO_PTR(fi->fh);

	if (!liblxcfs_functional())
		return -EIO;

	switch (f->type) {
	case LXC_TYPE_SYS_DEVICES_SYSTEM_CPU_ONLINE:
		return sys_cpu_file_read(path, buf, size, offset, f);
	case LXC_TYPE_SYS_DEVICES_SYSTEM_CPU_SUBFILE:
		if (!liblxcfs_can_use_sys_cpu())
			return -EINVAL;
		if (is_virtual_cpu_file(path))
			return sys_cpu_file_read(path, buf, size, offset, f);
		return read_file_fuse_with_offset(path, buf, size, offset, f);
	default:
		return -EINVAL;
	}
}
