/* file: src/ocspd/ocsp_request.c
 *
 * OpenCA OCSPD - Massimiliano Pala <madwolf@openca.org>
 * Copyright (c) 2001-2018 by Massimiliano Pala and OpenCA Labs
 * All Rights Reserved
 */

#include "general.h"

#include <limits.h>

static OCSP_REQUEST *decode_request(const PKI_MEM *payload)
{
	const unsigned char *cursor;
	OCSP_REQUEST *request;

	if (!payload || !payload->data || !payload->size || payload->size > LONG_MAX)
		return NULL;

	cursor = payload->data;
	request = d2i_OCSP_REQUEST(NULL, &cursor, (long)payload->size);
	if (request && cursor != payload->data + payload->size) {
		OCSP_REQUEST_free(request);
		return NULL;
	}
	return request;
}

static OCSP_REQUEST *decode_get(const char *path)
{
	const char *encoded;
	PKI_MEM *data;
	OCSP_REQUEST *request = NULL;

	if (!path) return NULL;
	encoded = strrchr(path, '/');
	encoded = encoded ? encoded + 1 : path;
	if (!*encoded) return NULL;

	data = PKI_MEM_new_data(strlen(encoded), (const unsigned char *)encoded);
	if (!data) return NULL;

	if (PKI_MEM_decode(data, PKI_DATA_FORMAT_URL, 0) == PKI_OK &&
	    PKI_MEM_decode(data, PKI_DATA_FORMAT_B64, 0) == PKI_OK)
		request = decode_request(data);

	PKI_MEM_free(data);
	return request;
}

OCSP_REQUEST *ocspd_req_get_socket(int connfd, OCSPD_CONFIG *conf)
{
	PKI_SOCKET socket = {0};
	PKI_HTTP *message;
	OCSP_REQUEST *request = NULL;

	if (connfd <= 0) return NULL;

	PKI_SOCKET_set_fd(&socket, connfd);
	message = PKI_HTTP_get_message(&socket, (int)conf->max_timeout_secs, (size_t)conf->max_req_size);
	if (!message) {
		PKI_log_err("Network Error while reading Request!");
		return NULL;
	}

	if (message->method == PKI_HTTP_METHOD_GET)
		request = decode_get(message->path);
	else if (message->method == PKI_HTTP_METHOD_POST)
		request = decode_request(message->body);
	else
		PKI_log_err("HTTP method not supported [Method: %d]", message->method);

	PKI_HTTP_free(message);
	return request;
}
