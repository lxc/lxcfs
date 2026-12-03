/* SPDX-License-Identifier: LGPL-2.1+ */

#ifndef __LXCFS_CPUSET_PARSE_H
#define __LXCFS_CPUSET_PARSE_H

#include "config.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "macro.h"

extern bool cpu_in_cpuset(int cpu, const char *cpuset);
extern int cpu_number_in_cpuset(const char *cpuset);
/* Caller owns the canonical cpulist for domain minus subset ("" if empty, NULL on error). */
extern char *cpuset_complement(const char *domain, const char *subset);
extern char *get_cpuset(const char *cg);

#endif /* __LXCFS_CPUSET_PARSE_H */


