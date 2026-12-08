/*
 * OpenCA OCSPD by Massimiliano Pala and OpenCA Labs.
 * Copyright (c) 2001-2018. All rights reserved.
 */

#include "general.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>

#define HTTP_HEADER_LIMIT 16384

/* Store IPv4 as IPv4-mapped IPv6 so a dual-stack socket matches IPv4 entries. */
static struct in6_addr mapped_ipv4(struct in_addr ipv4)
{
	struct in6_addr address = IN6ADDR_ANY_INIT;

	address.s6_addr[10] = address.s6_addr[11] = 0xff;
	memcpy(address.s6_addr + 12, &ipv4, sizeof(ipv4));
	return address;
}

int ocspd_parse_ip(const char *text, struct in6_addr *address)
{
	struct in_addr ipv4;

	if (inet_pton(AF_INET, text, &ipv4) != 1)
		return inet_pton(AF_INET6, text, address) == 1;
	*address = mapped_ipv4(ipv4);
	return 1;
}

static void format_ip(const struct in6_addr *address, char output[INET6_ADDRSTRLEN])
{
	if (IN6_IS_ADDR_V4MAPPED(address))
		inet_ntop(AF_INET, address->s6_addr + 12, output, INET6_ADDRSTRLEN);
	else
		inet_ntop(AF_INET6, address, output, INET6_ADDRSTRLEN);
}

int ocspd_connection_init(struct connection *conn, int fd,
			  const struct sockaddr_storage *peer, const OCSPD_CONFIG *conf)
{
	struct in6_addr address;

	conn->fd = fd;
	conn->trusted_proxy = 0;
	strcpy(conn->peer_ip, "unknown");
	if (peer->ss_family == AF_INET || peer->ss_family == AF_INET6) {
		if (peer->ss_family == AF_INET)
			address = mapped_ipv4(((const struct sockaddr_in *)peer)->sin_addr);
		else
			address = ((const struct sockaddr_in6 *)peer)->sin6_addr;
		format_ip(&address, conn->peer_ip);

		for (size_t i = 0; i < conf->trusted_proxy_count; i++) {
			if (IN6_ARE_ADDR_EQUAL(&address, &conf->trusted_proxies[i])) {
				conn->trusted_proxy = 1;
				break;
			}
		}
	}
	snprintf(conn->client_log, sizeof(conn->client_log), "client_ip=%s", conn->peer_ip);
	if (clock_gettime(CLOCK_MONOTONIC, &conn->deadline) != 0) return 0;
	conn->deadline.tv_sec += conf->max_timeout_secs;
	return 1;
}

int ocspd_remaining_ms(const struct timespec *deadline, const struct timespec *now)
{
	int64_t seconds = (int64_t)deadline->tv_sec - now->tv_sec;
	if (seconds < 0) return 0;
	if (seconds > INT_MAX / 1000 + 1) return INT_MAX;
	int64_t ns = seconds * 1000000000 +
		deadline->tv_nsec - now->tv_nsec;
	if (ns <= 0) return 0;
	int64_t ms = (ns + 999999) / 1000000;
	return ms > INT_MAX ? INT_MAX : (int)ms;
}

int ocspd_before_deadline(const struct connection *conn)
{
	struct timespec now;
	return clock_gettime(CLOCK_MONOTONIC, &now) == 0 &&
		ocspd_remaining_ms(&conn->deadline, &now) > 0;
}

static OCSP_REQUEST *decode_der(const unsigned char *data, size_t size)
{
	const unsigned char *cursor = data;
	OCSP_REQUEST *request;

	if (!size || size > LONG_MAX) return NULL;
	request = d2i_OCSP_REQUEST(NULL, &cursor, (long)size);
	if (request && cursor != data + size) {
		OCSP_REQUEST_free(request);
		return NULL;
	}
	return request;
}

static int hex_value(unsigned char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	return -1;
}

static OCSP_REQUEST *decode_get(const char *target, size_t max_request)
{
	const char *encoded = strrchr(target, '/');
	unsigned char text[HTTP_HEADER_LIMIT + 4];
	unsigned char der[HTTP_HEADER_LIMIT];
	size_t length = 0, padding = 0;
	int decoded;

	/* The request delimiter is the last unescaped slash. */
	for (const char *p = encoded ? encoded + 1 : target; *p; p++) {
		unsigned char c = (unsigned char)*p;

		if (c == '%') {
			int high, low;

			if (!p[1] || !p[2]) return NULL;
			high = hex_value((unsigned char)p[1]);
			low = hex_value((unsigned char)p[2]);
			if (high < 0 || low < 0) return NULL;
			c = (unsigned char)(high * 16 + low);
			p += 2;
		}
		if (c == '=') {
			if (++padding > 2) return NULL;
		} else if (padding || !(isalnum(c) || c == '+' || c == '/'))
			return NULL;

		text[length++] = c;
	}
	if (!length || length % 4 == 1 || (padding && length % 4))
		return NULL;
	while (length % 4) {
		text[length++] = '=';
		padding++;
	}
	decoded = EVP_DecodeBlock(der, text, (int)length);
	if (decoded < 0 || (size_t)decoded < padding || (size_t)decoded - padding > max_request)
		return NULL;
	return decode_der(der, (size_t)decoded - padding);
}

static int parse_length(const char *value, size_t max_request, size_t *length)
{
	size_t result = 0;

	while (*value == ' ' || *value == '\t') value++;
	if (!isdigit((unsigned char)*value)) return 0;
	while (isdigit((unsigned char)*value)) {
		size_t digit = (size_t)(*value++ - '0');

		if (digit > max_request || result > (max_request - digit) / 10) return 0;
		result = result * 10 + digit;
	}
	while (*value == ' ' || *value == '\t') value++;
	if (*value) return 0;
	*length = result;
	return 1;
}

static void apply_forwarded_ip(struct connection *conn, char *value)
{
	struct in6_addr address;
	char client_ip[INET6_ADDRSTRLEN] = "unknown";
	char *end;

	value += strspn(value, " \t");
	end = value + strlen(value);
	while (end > value && (end[-1] == ' ' || end[-1] == '\t')) end--;
	*end = '\0';
	if (!ocspd_parse_ip(value, &address)) return;

	format_ip(&address, client_ip);
	snprintf(conn->client_log, sizeof(conn->client_log), "client_ip=%s peer_ip=%s",
		 client_ip, conn->peer_ip);
}

/* RFC 3986 reg-name and IP-literal syntax. Validate without resolving the host. */
static int host_char(unsigned char c)
{
	return isalnum(c) || strchr("-._~!$&'()*+,;=", c) != NULL;
}

static int valid_ip_literal(const char *text)
{
	struct in6_addr address;
	if (*text != 'v' && *text != 'V')
		return inet_pton(AF_INET6, text, &address) == 1;
	text++;
	if (!isxdigit((unsigned char)*text)) return 0;
	while (isxdigit((unsigned char)*text)) text++;
	if (*text++ != '.' || !*text) return 0;
	for (; *text; text++)
		if (!host_char((unsigned char)*text) && *text != ':') return 0;
	return 1;
}

static int valid_host(char *value)
{
	char *host = value + strspn(value, " \t");
	char *end = host + strlen(host);
	while (end > host && (end[-1] == ' ' || end[-1] == '\t')) end--;
	*end = '\0';
	if (!*host || *host == ':') return 0;
	if (*host == '[') {
		char *bracket = strchr(host, ']');
		if (!bracket) return 0;
		*bracket = '\0';
		if (!valid_ip_literal(host + 1)) return 0;
		host = bracket + 1;
	} else {
		while (*host && *host != ':') {
			if (*host == '%') {
				if (!isxdigit((unsigned char)host[1]) || !isxdigit((unsigned char)host[2]))
					return 0;
				host += 3;
			} else {
				if (!host_char((unsigned char)*host)) return 0;
				host++;
			}
		}
	}
	if (!*host) return 1;
	if (*host++ != ':') return 0;
	while (isdigit((unsigned char)*host)) host++;
	return !*host;
}

static int parse_headers(struct connection *conn, char *line, size_t max_request, size_t *length,
			 int require_host)
{
	int found_host = 0;
	int found_length = 0;
	char *forwarded_ip = NULL;
	int duplicate_forwarded_ip = 0;

	while (*line) {
		char *end = strstr(line, "\r\n");
		char *colon;

		if (!end) return 0;
		*end = '\0';
		colon = strchr(line, ':');
		if (!colon || colon == line) return 0;
		for (char *p = line; p < colon; p++) {
			if (!(isalnum((unsigned char)*p) || strchr("!#$%&'*+-.^_`|~", *p)))
				return 0;
		}

		for (const unsigned char *p = (unsigned char *)colon + 1; *p; p++)
			if ((*p < 32 && *p != '\t') || *p == 127) return 0;
		*colon = '\0';
		if (strcasecmp(line, "Host") == 0) {
			if (found_host || !valid_host(colon + 1)) return 0;
			found_host = 1;
		}
		if (strcasecmp(line, "Transfer-Encoding") == 0) return 0;
		if (strcasecmp(line, "Content-Length") == 0) {
			if (found_length || !parse_length(colon + 1, max_request, length)) return 0;
			found_length = 1;
		}
		if (conn->trusted_proxy && strcasecmp(line, "X-Real-IP") == 0) {
			if (forwarded_ip) duplicate_forwarded_ip = 1;
			forwarded_ip = colon + 1;
		}
		line = end + 2;
	}
	if (require_host && !found_host) return 0;
	if (forwarded_ip && !duplicate_forwarded_ip)
		apply_forwarded_ip(conn, forwarded_ip);
	return 1;
}

static int finish_headers(struct connection *conn, struct http_request *input,
			  size_t end, size_t limit)
{
	char *buffer = input->buffer;
	size_t length = 0, buffered = input->used - end;
	char *first_line_end, *target, *version;

	if (memchr(buffer, '\0', end)) return HTTP_BAD_REQUEST;
	buffer[end - 2] = '\0';
	first_line_end = strstr(buffer, "\r\n");
	if (!first_line_end) return HTTP_BAD_REQUEST;
	*first_line_end = '\0';
	target = strchr(buffer, ' ');
	if (!target) return HTTP_BAD_REQUEST;
	*target++ = '\0';
	version = strchr(target, ' ');
	if (!version || target == version) return HTTP_BAD_REQUEST;
	*version++ = '\0';

	if ((strcmp(version, "HTTP/1.0") && strcmp(version, "HTTP/1.1")) ||
	    !parse_headers(conn, first_line_end + 2, limit, &length, strcmp(version, "HTTP/1.1") == 0))
		return HTTP_BAD_REQUEST;
	for (const unsigned char *p = (const unsigned char *)target; *p; p++)
		if (*p <= 32 || *p == 127) return HTTP_BAD_REQUEST;

	if (strcmp(buffer, "GET") == 0 && length == 0) {
		input->get_target = target;
		return 1;
	}
	if (strcmp(buffer, "POST") != 0 || !length) return HTTP_BAD_REQUEST;
	input->body_length = length;
	input->used = buffered < length ? buffered : length;
	memmove(buffer, buffer + end, input->used);
	return input->used == length;
}

int ocspd_read_request(struct connection *conn, struct http_request *input, size_t limit)
{
	size_t previous = input->used;
	size_t goal = input->body_length ? input->body_length : HTTP_HEADER_LIMIT;

	if (previous == input->capacity) {
		size_t capacity = previous ? previous * 2 : 2048;
		if (capacity > goal) capacity = goal;
		char *buffer = realloc(input->buffer, capacity);
		if (!buffer) return -1;
		input->buffer = buffer;
		input->capacity = capacity;
	}
	size_t available = input->capacity < goal ? input->capacity : goal;
	ssize_t count = recv(conn->fd, input->buffer + previous, available - previous, MSG_DONTWAIT);
	if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
		return 0;
	if (count <= 0) return -1;
	input->used += (size_t)count;
	if (input->body_length) return input->used == goal;

	/* The delimiter can straddle two reads. Each byte is visited at most four times. */
	for (size_t i = previous > 3 ? previous - 3 : 0; i + 4 <= input->used; i++)
		if (memcmp(input->buffer + i, "\r\n\r\n", 4) == 0)
			return finish_headers(conn, input, i + 4, limit);
	return input->used == HTTP_HEADER_LIMIT ? HTTP_BAD_REQUEST : 0;
}

OCSP_REQUEST *ocspd_decode_request(const struct http_request *input, size_t limit)
{
	if (input->get_target) return decode_get(input->get_target, limit);
	return decode_der((unsigned char *)input->buffer, input->body_length);
}
