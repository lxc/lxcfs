/* SPDX-License-Identifier: LGPL-2.1+ */

#include "config.h"

#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <stdlib.h>

#include "../src/cpuset_parse.h"

static void verify(bool condition) {
	if (condition) {
		printf(" PASS\n");
	} else {
		printf(" FAIL!\n");
		exit(1);
	}
}

static void verify_complement(const char *domain, const char *subset,
			      const char *expected)
{
	char *result = cpuset_complement(domain, subset);

	printf("complement of %.50s in %.50s", subset, domain);
	verify(result && strcmp(result, expected) == 0);
	free(result);
}

static void verify_long_complement(void)
{
	char even[8192], odd[8192];
	size_t neven = 0, nodd = 0;

	/* Both the excluded list and the expected result exceed 4096 bytes. */
	for (int cpu = 0; cpu < 2400; cpu += 2) {
		neven += snprintf(even + neven, sizeof(even) - neven, "%s%d", cpu ? "," : "", cpu);
		nodd += snprintf(odd + nodd, sizeof(odd) - nodd, "%s%d", cpu ? "," : "", cpu + 1);
	}
	verify_complement("0-2399", even, odd);
}

int main(void) {
	char *a = "1,2";
	char *b = "1-3,5";
	char *c = "1,4-5";
	char *d = "";
	char *e = "\n";

	printf("1 in %s", a);
	verify(cpu_in_cpuset(1, a));
	printf("2 in %s", a);
	verify(cpu_in_cpuset(2, a));
	printf("NOT 4 in %s", a);
	verify(!cpu_in_cpuset(4, a));
	printf("1 in %s", b);
	verify(cpu_in_cpuset(1, b));
	printf("NOT 4 in %s", b);
	verify(!cpu_in_cpuset(4, b));
	printf("5 in %s", b);
	verify(cpu_in_cpuset(5, b));
	printf("1 in %s", c);
	verify(cpu_in_cpuset(1, c));
	printf("5 in %s", c);
	verify(cpu_in_cpuset(5, c));
	printf("NOT 6 in %s", c);
	verify(!cpu_in_cpuset(6, c));
	printf("NOT 6 in empty set");
	verify(!cpu_in_cpuset(6, d));
	printf("NOT 6 in empty set(2)");
	verify(!cpu_in_cpuset(6, e));

	verify_complement("0-19", "0-7", "8-19");
	verify_complement("0-19", "0", "1-19");
	verify_complement("0-3", "0", "1-3");
	verify_complement("0-1", "0", "1");
	verify_complement("0", "0", "");
	verify_complement("0-19", "0-19", "");
	verify_complement("0-19", "", "0-19");
	verify_complement("0-19\n", "0-7", "8-19");
	verify_complement("0-5,8-9", "0,8", "1-5,9");
	verify_complement("0-19", "71-78", "0-19");

	/* Host online, then offline: exclude virtual online, retaining host-offline CPUs. */
	verify_complement("0-1,4-5\n,2-3,8\n", "4,0-1,1", "2-3,5,8");
	verify_complement("4-8,1-5,4", "", "1-8");
	verify_complement("0-2,5-7,9-12", "1-10", "0,11-12");
	verify_complement("0-3,\n", "2-3", "0-1");
	verify_complement("", "2-3", "");
	verify_complement("0-2147483647", "0-2147483645", "2147483646-2147483647");
	verify_long_complement();

	printf("reject CPU IDs beyond INT_MAX");
	verify(cpuset_complement("0-2147483648", "") == NULL);
}
