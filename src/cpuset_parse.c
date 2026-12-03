/* SPDX-License-Identifier: LGPL-2.1+ */

#include "config.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <stdlib.h>

#include "cpuset_parse.h"
#include "memory_utils.h"

/*
 * Helper functions for cpuset_in-set
 */
static const char *cpuset_nexttok(const char *c)
{
	const char *r;

	if (!strlen(c))
		return NULL;

	r = strchr(c + 1, ',');
	return r ? (r + 1) : NULL;
}

static int cpuset_getrange(const char *c, int *a, int *b)
{
	int ret;

	ret = sscanf(c, "%d-%d", a, b);
	return ret;
}

/*
 * cpusets are in format "1,2-3,4"
 * iow, comma-delimited ranges
 */
bool cpu_in_cpuset(int cpu, const char *cpuset)
{
	if (!strlen(cpuset))
		return false;

	for (const char *c = cpuset; c; c = cpuset_nexttok(c)) {
		int a, b, ret;

		ret = cpuset_getrange(c, &a, &b);
		if (ret == 1 && cpu == a) /* "1" or "1,6" */
			return true;
		else if (ret == 2 && cpu >= a && cpu <= b) /* range match */
			return true;
	}

	return false;
}

/*
 * get cpu number in cpuset
 */
int cpu_number_in_cpuset(const char *cpuset)
{
	int cpu_number = 0;

	for (const char *c = cpuset; c; c = cpuset_nexttok(c)) {
		int a, b, ret;

		ret = cpuset_getrange(c, &a, &b);
		if (ret == 1)
			cpu_number++;
		else if (ret == 2)
			cpu_number += a > b ? a - b + 1 : b - a + 1;
	}

	return cpu_number;
}

/* Half-open intervals: the exclusive end can be INT_MAX + 1. */
struct cpu_range {
	unsigned int start, end;
};

static int compare_ranges(const void *a, const void *b)
{
	const struct cpu_range *x = a, *y = b;

	return (x->start > y->start) - (x->start < y->start);
}

static bool parse_cpu(const char **p, unsigned int *cpu)
{
	char *end;
	long value;

	if (**p < '0' || **p > '9')
		return false;
	errno = 0;
	value = strtol(*p, &end, 10);
	if (errno == ERANGE || value > INT_MAX)
		return false;
	*cpu = value;
	*p = end;
	return true;
}

/* Sort and merge the ranges (host online and offline may be concatenated). */
static struct cpu_range *parse_ranges(const char *list, size_t *count)
{
	__do_free struct cpu_range *ranges = NULL;
	size_t capacity = 1, n = 0, merged = 0;

	if (!list)
		return NULL;
	for (const char *p = list; *p; p++)
		capacity += *p == ',';
	ranges = calloc(capacity, sizeof(*ranges));
	if (!ranges)
		return NULL;

	for (;;) {
		unsigned int first, last;

		list += strspn(list, ", \t\r\n");
		if (!*list)
			break;
		if (!parse_cpu(&list, &first))
			return NULL;
		last = first;
		if (*list == '-') {
			list++;
			if (!parse_cpu(&list, &last) || last < first)
				return NULL;
		}
		list += strspn(list, " \t\r\n");
		if (*list && *list != ',')
			return NULL;
		ranges[n++] = (struct cpu_range){first, last + 1};
	}

	qsort(ranges, n, sizeof(*ranges), compare_ranges);
	for (size_t i = 0; i < n; i++) {
		if (!merged || ranges[merged - 1].end < ranges[i].start)
			ranges[merged++] = ranges[i];
		else if (ranges[merged - 1].end < ranges[i].end)
			ranges[merged - 1].end = ranges[i].end;
	}
	*count = merged;
	return move_ptr(ranges);
}

static bool write_range(FILE *f, bool *first, unsigned int start, unsigned int end)
{
	if (fprintf(f, "%s%u", *first ? "" : ",", start) < 0)
		return false;
	*first = false;
	return start + 1 == end || fprintf(f, "-%u", end - 1) >= 0;
}

char *cpuset_complement(const char *domain, const char *subset)
{
	size_t nd, ns, len;
	__do_free struct cpu_range *d = parse_ranges(domain, &nd);
	__do_free struct cpu_range *s = parse_ranges(subset, &ns);
	__do_free char *result = NULL;
	bool first = true;
	__do_fclose FILE *f = NULL;

	if (!d || !s)
		return NULL;
	f = open_memstream(&result, &len);
	if (!f)
		return NULL;

	for (size_t i = 0, j = 0; i < nd; i++) {
		unsigned int start = d[i].start, end = d[i].end;

		while (j < ns && s[j].end <= start)
			j++;
		while (j < ns && s[j].start < end) {
			if (start < s[j].start && !write_range(f, &first, start, s[j].start))
				return NULL;
			start = s[j].end;
			if (start >= end)
				break; /* This subset range may cover the next domain range. */
			j++;
		}
		if (start < end && !write_range(f, &first, start, end))
			return NULL;
	}

	if (fclose(move_ptr(f)) != 0)
		return NULL;
	return move_ptr(result);
}
