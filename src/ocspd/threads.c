/*
 * OCSP responder by Massimiliano Pala, OpenCA project.
 * Copyright (c) 2001 The OpenCA Project. All rights reserved.
 */

#include "general.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

enum phase { UNUSED, READING, PROCESSING, WRITING };

struct client {
	enum phase phase;
	struct connection conn;
	struct http_request input;
	struct http_response output;
	size_t sent;
	int decoded;
	struct client *next;
};

struct pool {
	OCSPD_CONFIG *conf;
	pthread_mutex_t lock;
	pthread_cond_t ready;
	struct client *head, *tail, *completed;
	int stopping;
	int wake[2];
};

static int nonblocking(int fd)
{
	int flags = fcntl(fd, F_GETFL);
	return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

/* The I/O thread owns sockets. The queue transfers exclusive ownership of
 * request and response buffers to a worker and back under the same mutex. */
static void submit(struct pool *pool, struct client *client)
{
	client->phase = PROCESSING;
	client->next = NULL;
	pthread_mutex_lock(&pool->lock);
	if (pool->tail) pool->tail->next = client;
	else pool->head = client;
	pool->tail = client;
	pthread_cond_signal(&pool->ready);
	pthread_mutex_unlock(&pool->lock);
}

static void *sign_requests(void *arg)
{
	struct pool *pool = arg;

	for (;;) {
		pthread_mutex_lock(&pool->lock);
		while (!pool->stopping && !pool->head)
			pthread_cond_wait(&pool->ready, &pool->lock);
		if (pool->stopping) {
			pthread_mutex_unlock(&pool->lock);
			return NULL;
		}
		struct client *client = pool->head;
		pool->head = client->next;
		if (!pool->head) pool->tail = NULL;
		pthread_mutex_unlock(&pool->lock);

		if (ocspd_before_deadline(&client->conn)) {
			OCSP_REQUEST *request = ocspd_decode_request(&client->input, pool->conf->max_req_size);
			if (request) {
				client->decoded = 1;
				ocspd_build_response(&client->conn, request, pool->conf, &client->output);
				OCSP_REQUEST_free(request);
			} else {
				ocspd_log_debug("Incoming request could not be decoded %s", client->conn.client_log);
			}
		}
		free(client->input.buffer);
		client->input = (struct http_request){0};

		pthread_mutex_lock(&pool->lock);
		client->next = pool->completed;
		pool->completed = client;
		pthread_mutex_unlock(&pool->lock);
		/* A full pipe already has a pending wakeup. */
		while (write(pool->wake[1], "w", 1) < 0 && errno == EINTR) {}
	}
}

static void release_client(struct client *client)
{
	if (client->conn.fd >= 0) close(client->conn.fd);
	free(client->input.buffer);
	OPENSSL_free(client->output.der);
	*client = (struct client){0};
}

static struct client *take_completed(struct pool *pool)
{
	char wakeups[128];
	/* One batch suffices: the completion list is drained in full. */
	while (read(pool->wake[0], wakeups, sizeof(wakeups)) < 0 && errno == EINTR) {}
	pthread_mutex_lock(&pool->lock);
	struct client *list = pool->completed;
	pool->completed = NULL;
	pthread_mutex_unlock(&pool->lock);
	return list;
}

static int write_ready(struct client *client)
{
	struct http_response *out = &client->output;
	const unsigned char *data;
	size_t left;

	if (client->sent < out->header_length) {
		data = (const unsigned char *)out->header + client->sent;
		left = out->header_length - client->sent;
	} else {
		size_t offset = client->sent - out->header_length;
		data = out->der + offset;
		left = out->der_length - offset;
	}
	ssize_t sent = send(client->conn.fd, data, left, MSG_DONTWAIT);
	if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
		return 0;
	if (sent <= 0) return -1;
	client->sent += (size_t)sent;
	return client->sent == out->header_length + out->der_length;
}

static int accept_client(struct pool *pool, struct client *client)
{
	struct sockaddr_storage peer;
	socklen_t length = sizeof(peer);
	int fd = accept(pool->conf->listenfd, (struct sockaddr *)&peer, &length);
	if (fd < 0) {
		if (errno == EMFILE || errno == ENFILE || errno == ENOMEM || errno == ENOBUFS) {
			ocspd_log_err("Cannot accept connection: %s", strerror(errno));
			return 0;
		}
		return 1;
	}
	if (ocspd_connection_init(&client->conn, fd, &peer, pool->conf))
		client->phase = READING;
	else
		close(fd);
	return 1;
}

static void shorten_timeout(int *timeout, int ms)
{
	if (*timeout < 0 || ms < *timeout) *timeout = ms;
}

/* A signing worker can outlive the socket deadline. Its slot cannot be
 * reused until the worker has returned the buffers to the event loop. */
static void expire_client(struct client *c)
{
	if (c->phase == PROCESSING) {
		close(c->conn.fd);
		c->conn.fd = -1;
	} else {
		release_client(c);
	}
}

static int read_ready(struct pool *pool, struct client *c)
{
	int result = ocspd_read_request(&c->conn, &c->input, pool->conf->max_req_size);
	if (result == HTTP_BAD_REQUEST) {
		int length = snprintf(c->output.header, sizeof(c->output.header),
			"HTTP/%s 400 Bad Request\r\nConnection: close\r\n"
			"Content-Length: 0\r\nCache-Control: no-store\r\n\r\n", pool->conf->http_version);
		if (length < 0 || (size_t)length >= sizeof(c->output.header)) return -1;
		c->output.header_length = (size_t)length;
		c->phase = WRITING;
		return 0;
	}
	if (result > 0) submit(pool, c);
	if (result < 0)
		ocspd_log_debug("Incomplete or invalid HTTP request %s", c->conn.client_log);
	return result;
}

static int serve(struct pool *pool, struct client *clients, struct pollfd *fds, size_t count)
{
	struct timespec retry = {0};
	for (;;) {
		struct timespec now;
		if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) return 0;
		struct client *available = NULL;
		int timeout = -1;
		for (size_t i = 0; i < count; i++) {
			struct client *c = &clients[i];
			fds[i].fd = -1;
			if (c->phase != UNUSED && c->conn.fd >= 0) {
				int left = ocspd_remaining_ms(&c->conn.deadline, &now);
				if (!left) {
					int done = pool->conf->debug && c->phase == WRITING && c->decoded;
					expire_client(c);
					if (done) return 1;
				} else {
					shorten_timeout(&timeout, left);
					if (c->phase == READING || c->phase == WRITING) {
						fds[i].fd = c->conn.fd;
						fds[i].events = c->phase == READING ? POLLIN : POLLOUT;
					}
				}
			}
			if (!available && c->phase == UNUSED) available = c;
		}
		int backoff = ocspd_remaining_ms(&retry, &now);
		if (available && backoff) shorten_timeout(&timeout, backoff);
		fds[count] = (struct pollfd){.fd = available && !backoff ? pool->conf->listenfd : -1,
					     .events = POLLIN};
		fds[count + 1] = (struct pollfd){.fd = pool->wake[0], .events = POLLIN};
		if (poll(fds, count + 2, timeout) < 0) {
			if (errno == EINTR) continue;
			ocspd_log_err("HTTP poll failed: %s", strerror(errno));
			return 0;
		}
		if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) return 0;
		for (size_t i = 0; i < count; i++) {
			struct client *c = &clients[i];
			if (!fds[i].revents || !ocspd_remaining_ms(&c->conn.deadline, &now)) continue;
			if (c->phase == READING) {
				if (read_ready(pool, c) < 0) release_client(c);
			} else if (write_ready(c) != 0) {
				int done = pool->conf->debug && c->decoded;
				release_client(c);
				if (done) return 1;
			}
		}
		if (fds[count + 1].revents) {
			struct client *c = take_completed(pool);
			while (c) {
				struct client *next = c->next;
				if (c->output.der && c->conn.fd >= 0) {
					c->phase = WRITING;
				} else {
					int done = pool->conf->debug && c->decoded;
					release_client(c);
					if (done) return 1;
				}
				c = next;
			}
		}
		if (fds[count].revents && !accept_client(pool, available)) {
			retry = now;
			retry.tv_sec++;
		}
	}
}

int ocspd_run(OCSPD_CONFIG *conf, int ready_fd)
{
	struct pool pool = {.conf = conf, .lock = PTHREAD_MUTEX_INITIALIZER,
			    .ready = PTHREAD_COND_INITIALIZER, .wake = {-1, -1}};
	size_t count = conf->debug ? 1 : (size_t)conf->max_connections;
	struct rlimit limit;
	if (getrlimit(RLIMIT_NOFILE, &limit) < 0 || limit.rlim_cur <= 2) {
		ocspd_log_err("Cannot establish HTTP descriptor budget");
		return 0;
	}
	/* poll also counts unused entries against the process descriptor limit. */
	if (count > limit.rlim_cur - 2) count = (size_t)(limit.rlim_cur - 2);
	int workers = conf->debug ? 1 : conf->nthreads;
	struct client *clients = calloc(count, sizeof(*clients));
	struct pollfd *fds = calloc(count + 2, sizeof(*fds));
	pthread_t *threads = calloc((size_t)workers, sizeof(*threads));
	int started = 0, success = 0;

	if (!clients || !fds || !threads || pipe(pool.wake) < 0 ||
	    !nonblocking(pool.wake[0]) || !nonblocking(pool.wake[1]) || !nonblocking(conf->listenfd)) {
		ocspd_log_err("Cannot initialize HTTP listener: %s", strerror(errno));
		goto done;
	}
	/* Workers must inherit the CRL maintenance signal mask. */
	if (!ocspd_start_crl_maintenance(conf)) goto done;
	for (; started < workers; started++) {
		int error = pthread_create(&threads[started], NULL, sign_requests, &pool);
		if (error) {
			ocspd_log_err("Cannot start signing worker: %s", strerror(error));
			goto done;
		}
	}
	if (ready_fd >= 0) {
		(void)write(ready_fd, "1", 1);
		close(ready_fd);
		ready_fd = -1;
	}
	success = serve(&pool, clients, fds, count);
done:
	if (ready_fd >= 0) close(ready_fd);
	pthread_mutex_lock(&pool.lock);
	pool.stopping = 1;
	pthread_cond_broadcast(&pool.ready);
	pthread_mutex_unlock(&pool.lock);
	for (int i = 0; i < started; i++) pthread_join(threads[i], NULL);
	if (clients) {
		for (size_t i = 0; i < count; i++)
			if (clients[i].phase != UNUSED) release_client(&clients[i]);
	}
	if (pool.wake[0] >= 0) close(pool.wake[0]);
	if (pool.wake[1] >= 0) close(pool.wake[1]);
	pthread_cond_destroy(&pool.ready);
	pthread_mutex_destroy(&pool.lock);
	free(threads);
	free(fds);
	free(clients);
	return success;
}
