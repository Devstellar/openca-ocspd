/*
 * OpenCA OCSPD by Massimiliano Pala and OpenCA Labs.
 * Copyright (c) 2001-2014. All rights reserved.
 */

#include "general.h"
#include "config_toml.h"

#include <curl/curl.h>

#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int ocspd_log_level = LOG_NOTICE;
int ocspd_log_stdout;

void ocspd_log(int level, const char *format, ...)
{
	va_list args;

	if (level > ocspd_log_level) return;
	va_start(args, format);
	if (ocspd_log_stdout) {
		flockfile(stdout);
		vfprintf(stdout, format, args);
		fputc('\n', stdout);
		fflush(stdout);
		funlockfile(stdout);
	} else {
		vsyslog(level, format, args);
	}
	va_end(args);
}

static int write_pidfile(const char *path)
{
	FILE *file = fopen(path, "w");

	if (file) {
		int result = fprintf(file, "%ld\n", (long)getpid());
		if (fclose(file) == 0 && result > 0) return 1;
	}
	ocspd_log_err("Cannot write pidfile %s: %s", path, strerror(errno));
	return 0;
}

static void usage(FILE *output)
{
	fprintf(output, "Usage: ocspd [-c FILE] [-d] [-v] [-stdout] [-debug] [-testmode]\n"
			"       ocspd --check-config FILE\n"
			"       ocspd --version | -V\n");
}

int main(int argc, char **argv)
{
	const char *configfile = getenv("OCSPD_CONF");
	struct sigaction action = { .sa_handler = SIG_IGN };
	OCSPD_CONFIG *conf;
	int verbose = 0, debug = 0, testmode = 0, daemon = 0;
	int ready[2] = {-1, -1};

	if (argc == 3 && strcmp(argv[1], "--check-config") == 0 && argv[2][0] != '-')
		return ocspd_check_config(argv[2]);

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) configfile = argv[++i];
		else if (strcmp(argv[i], "-v") == 0) verbose = 1;
		else if (strcmp(argv[i], "-debug") == 0) debug = 1;
		else if (strcmp(argv[i], "-testmode") == 0) testmode = 1;
		else if (strcmp(argv[i], "-stdout") == 0) ocspd_log_stdout = 1;
		else if (strcmp(argv[i], "-d") == 0) daemon = 1;
		else if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-V") == 0) {
			puts(OCSPD_VERSION_TEXT);
			return 0;
		} else if (strcmp(argv[i], "--help") == 0) {
			usage(stdout);
			return 0;
		} else {
			usage(stderr);
			return 2;
		}
	}

	ocspd_log_level = debug ? LOG_DEBUG : verbose ? LOG_INFO : LOG_NOTICE;
	openlog("ocspd", LOG_PID, LOG_USER);
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGPIPE, &action, NULL) < 0) {
		ocspd_log_err("Cannot ignore SIGPIPE: %s", strerror(errno));
		return 1;
	}
	if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
		ocspd_log_err("Cannot initialize the CRL download client");
		return 1;
	}

	ocspd_log(LOG_NOTICE, "%s (%s)- starting.", OCSPD_VERSION_TEXT, OCSPD_BUILD_DATE);
	conf = ocspd_load_toml_config(configfile ? configfile : OCSPD_DEF_CONFIG_FILE);
	if (!conf) return 1;
	conf->verbose = verbose || debug;
	conf->debug = debug;
	conf->testmode = testmode;
	if (testmode) ocspd_log(LOG_WARNING, "Test mode enabled: response signatures will be invalid");

	conf->listenfd = ocspd_listen(conf);
	if (conf->listenfd < 0) goto fail;

	if (daemon) {
		pid_t child;
		if (pipe(ready) < 0) goto fail;
		child = fork();
		if (child < 0) goto fail;
		if (child > 0) {
			char started;
			ssize_t result;

			close(ready[1]);
			do {
				result = read(ready[0], &started, 1);
			} while (result < 0 && errno == EINTR);
			close(ready[0]);
			return result == 1 && started == '1' ? 0 : 1;
		}
		close(ready[0]);
		ready[0] = -1;
	}

	if (!write_pidfile(conf->pidfile ? conf->pidfile : OCSPD_DEF_PIDFILE) && daemon)
		goto fail;
	if (!ocspd_drop_privileges(conf)) goto fail;

	return ocspd_run(conf, ready[1]) ? 0 : 1;

fail:
	if (ready[0] >= 0) close(ready[0]);
	if (ready[1] >= 0) close(ready[1]);
	if (conf->listenfd >= 0) close(conf->listenfd);
	ocspd_free_config(conf);
	return 1;
}
