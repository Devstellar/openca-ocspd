/*
 * OCSP responder by Massimiliano Pala, OpenCA project.
 * Copyright (c) 2001 The OpenCA Project. All rights reserved.
 */

#include "general.h"

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void *serve(void *arg)
{
	OCSPD_CONFIG *conf = arg;

	for (;;) {
		struct connection conn;
		int fd = accept(conf->listenfd, NULL, NULL);
		OCSP_REQUEST *request;
		OCSP_RESPONSE *response;

		if (fd < 0) {
			if (errno == EINTR || errno == ECONNABORTED) continue;
			ocspd_log_err("Cannot accept connection: %s", strerror(errno));
			sleep(1);
			continue;
		}

		request = ocspd_connection_init(&conn, fd, conf->max_timeout_secs)
			? ocspd_req_get_socket(&conn, conf) : NULL;
		if (request) {
			response = make_ocsp_response(request, conf);
			if (response) {
				ocspd_resp_send_socket(&conn, response, conf);
				OCSP_RESPONSE_free(response);
			}
			OCSP_REQUEST_free(request);
			close(fd);
			if (conf->debug) return NULL;
		} else {
			close(fd);
			ocspd_log_debug("Incoming request could not be decoded");
		}
	}
}

int ocspd_run(OCSPD_CONFIG *conf, int ready_fd)
{
	if (!ocspd_start_crl_maintenance(conf)) return 0;

	for (int i = 0; i < (conf->debug ? 0 : conf->nthreads - 1); i++) {
		pthread_t thread;
		int error = pthread_create(&thread, NULL, serve, conf);

		if (error) {
			ocspd_log_err("Cannot start worker: %s", strerror(error));
			return 0;
		}
		pthread_detach(thread);
		ocspd_log(LOG_INFO, "New Thread Started [%d]", i);
	}

	if (ready_fd >= 0) {
		(void)write(ready_fd, "1", 1);
		close(ready_fd);
	}

	serve(conf);
	return 1;
}
