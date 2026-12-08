/* src/ocsp_response.c
 * ============================================================
 * OCSP Responder
 * (c) 2001-2006 by Massimiliano Pala and OpenCA Group
 *     OpenCA License software
 * ============================================================
 */
 
#include "general.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/sha.h>
#include <openssl/x509v3.h>


struct response_signer {
	struct ocspd_signer *token;
	X509 *certificate;
	int include_issuer;
};

static int add_chain(OCSP_BASICRESP *response, struct ocspd_signer *token)
{
	if (token->issuer && !OCSP_basic_add1_cert(response, token->issuer))
		return 0;

	for (int i = 0; i < sk_X509_num(token->chain); i++) {
		if (!OCSP_basic_add1_cert(response, sk_X509_value(token->chain, i)))
			return 0;
	}
	return 1;
}

static int invalidate_test_signature(OCSP_BASICRESP *response)
{
	const ASN1_OCTET_STRING *signature = OCSP_resp_get0_signature(response);
	int size = signature ? ASN1_STRING_length(signature) : 0;
	unsigned char *bytes;
	int result;

	if (size <= 0) return 0;
	bytes = OPENSSL_memdup(ASN1_STRING_get0_data(signature), (size_t)size);
	if (!bytes) return 0;

	bytes[0] ^= 0x80;
	/* We own the basic response and mutate its signature only in test mode. */
	result = ASN1_OCTET_STRING_set((ASN1_OCTET_STRING *)signature, bytes, size);
	OPENSSL_free(bytes);
	return result;
}

static int sign_response(OCSP_BASICRESP *response, const OCSPD_CONFIG *conf,
			 const struct response_signer *signer)
{
	struct ocspd_signer *token = signer->token;
	const EVP_MD *digest = conf->sigDigest;
	unsigned long flags = conf->responder_id_by_key
		? OCSP_RESPID_KEY : 0;

	if (!token || !token->key || !signer->certificate) return 0;

	/* Always embed the signer certificate for existing clients. */
	if (!OCSP_basic_sign(response, signer->certificate, token->key,
			     digest, NULL, flags))
		return 0;
	if (signer->include_issuer && !add_chain(response, token))
		return 0;

	return !conf->testmode || invalidate_test_signature(response);
}

static CA_LIST_ENTRY *find_issuer(OCSPD_CONFIG *conf, OCSP_CERTID *id)
{
	for (size_t i = 0; i < conf->issuer_count; i++) {
		CA_LIST_ENTRY *ca = &conf->issuers[i];

		for (int j = 0; j < sk_OCSP_CERTID_num(ca->issuer_ids); j++) {
			if (OCSP_id_issuer_cmp(sk_OCSP_CERTID_value(ca->issuer_ids, j), id) == 0)
				return ca;
		}
	}
	return NULL;
}

static int add_status(OCSP_BASICRESP *response, OCSP_CERTID *id, CA_LIST_ENTRY *ca,
		      ASN1_INTEGER *serial, ASN1_TIME *this_update, const ASN1_TIME *next_update)
{
	X509_REVOKED *entry = NULL;
	const ASN1_TIME *revoked_at = NULL;
	int reason = OCSP_REVOKED_STATUS_NOSTATUS;
	int status;

	if (!ca)
		status = V_OCSP_CERTSTATUS_UNKNOWN;
	else if (ca->compromised > 0) {
		status = V_OCSP_CERTSTATUS_REVOKED;
		reason = OCSP_REVOKED_STATUS_CACOMPROMISE;
		revoked_at = this_update;
	} else if ((entry = ocspd_find_revoked(ca, serial)) != NULL) {
		ASN1_ENUMERATED *reason_value = X509_REVOKED_get_ext_d2i(entry, NID_crl_reason, NULL, NULL);

		status = V_OCSP_CERTSTATUS_REVOKED;
		revoked_at = X509_REVOKED_get0_revocationDate(entry);
		if (reason_value) {
			reason = (int)ASN1_ENUMERATED_get(reason_value);
			ASN1_ENUMERATED_free(reason_value);
		}
	} else
		status = V_OCSP_CERTSTATUS_GOOD;

	OCSP_SINGLERESP *single = OCSP_basic_add1_status(response, id, status, reason,
						       (ASN1_TIME *)revoked_at, this_update,
						       (ASN1_TIME *)next_update);
	if (!single) return 0;

	if (entry) {
		int position = X509_REVOKED_get_ext_by_NID(entry, NID_invalidity_date, -1);
		if (position >= 0 && !OCSP_SINGLERESP_add_ext(single, X509_REVOKED_get_ext(entry, position), -1))
			return 0;
	}
	return 1;
}

/* Log from the per-request copies after releasing the published CRL snapshot. */
static void log_statuses(OCSP_BASICRESP *basic, OCSP_REQUEST *request, const char *client_log)
{
	for (int i = 0; i < OCSP_resp_count(basic); i++) {
		OCSP_CERTID *id = OCSP_onereq_get0_id(OCSP_request_onereq_get0(request, i));
		ASN1_INTEGER *serial = NULL;
		if (!OCSP_id_get0_info(NULL, NULL, NULL, &serial, id) || !serial) continue;
		int status = OCSP_single_get0_status(OCSP_resp_get0(basic, i), NULL, NULL, NULL, NULL);
		const char *message = status == V_OCSP_CERTSTATUS_GOOD ? "valid certificate status" :
			status == V_OCSP_CERTSTATUS_REVOKED ? "certificate revoked" : "request for non recognized CA";
		int length = ASN1_STRING_length(serial);
		if (length > 20) {
			ocspd_log(LOG_INFO, "%s [serial omitted, %d bytes] %s", message, length, client_log);
			continue;
		}
		BIGNUM *value = ASN1_INTEGER_to_BN(serial, NULL);
		char *number = value ? BN_bn2dec(value) : NULL;
		ocspd_log(LOG_INFO, "%s [serial %s] %s", message, number ? number : "?", client_log);
		OPENSSL_free(number);
		BN_free(value);
	}
}

static int add_request_statuses(OCSP_BASICRESP *basic, OCSP_REQUEST *request, OCSPD_CONFIG *conf,
				ASN1_TIME *this_update, ASN1_TIME *next_update,
				struct response_signer *signer, char *diagnostic, size_t capacity)
{
	int count = OCSP_request_onereq_count(request);

	for (int i = 0; i < count; i++) {
		OCSP_ONEREQ *one = OCSP_request_onereq_get0(request, i);
		OCSP_CERTID *id = one ? OCSP_onereq_get0_id(one) : NULL;
		ASN1_INTEGER *serial = NULL;
		const ASN1_TIME *status_next_update = next_update;
		CA_LIST_ENTRY *ca;

		if (!id || !OCSP_id_get0_info(NULL, NULL, NULL, &serial, id) || !serial)
			return OCSP_RESPONSE_STATUS_MALFORMEDREQUEST;

		ca = find_issuer(conf, id);
		if (!ca && conf->rfc9919) {
			snprintf(diagnostic, capacity, "Request for non recognized CA");
			return OCSP_RESPONSE_STATUS_UNAUTHORIZED;
		}
		if (ca) {
			struct ocspd_signer *token = ca->signer;
			X509 *certificate = token->certificate;
			const char *crl_error = ocspd_crl_error(ca->crl);

			if (crl_error) {
				snprintf(diagnostic, capacity, "Revocation status unavailable [CA: %s, Error: %s]",
					 ca->ca_id, crl_error);
				return conf->rfc9919 ? OCSP_RESPONSE_STATUS_UNAUTHORIZED
						     : OCSP_RESPONSE_STATUS_TRYLATER;
			}
			if (!certificate) return OCSP_RESPONSE_STATUS_INTERNALERROR;
			if (ocspd_delegated_signer_revoked(ca, certificate)) {
				snprintf(diagnostic, capacity, "Delegated OCSP signer revoked [CA: %s]", ca->ca_id);
				return OCSP_RESPONSE_STATUS_UNAUTHORIZED;
			}
			if (conf->rfc9919) {
				const ASN1_TIME *crl_expires = X509_CRL_get0_nextUpdate(ca->crl);
				const ASN1_TIME *signer_expires = X509_get0_notAfter(certificate);

				if (X509_cmp_current_time(X509_get0_notBefore(certificate)) >= 0 ||
				    X509_cmp_current_time(signer_expires) <= 0)
					return OCSP_RESPONSE_STATUS_UNAUTHORIZED;

				/* add_status copies the time while the CRL snapshot is locked. */
				if (ASN1_TIME_compare(crl_expires, status_next_update) == -1)
					status_next_update = crl_expires;
				if (ASN1_TIME_compare(signer_expires, status_next_update) == -1)
					status_next_update = signer_expires;
			}

			/* A single BasicOCSPResponse has one signature. */
			if (signer->certificate && X509_cmp(signer->certificate, certificate) != 0)
				return OCSP_RESPONSE_STATUS_UNAUTHORIZED;

			signer->token = token;
			signer->certificate = certificate;
			signer->include_issuer |= ca->add_issuer_cert;
		}

		if (!add_status(basic, id, ca, serial, this_update, status_next_update))
			return OCSP_RESPONSE_STATUS_INTERNALERROR;
	}
	if (!signer->certificate) {
		/* Legacy requests for an unknown issuer use the default signer. */
		signer->token = conf->default_signer;
		signer->certificate = signer->token->certificate;
		for (size_t i = 0; i < conf->issuer_count; i++) {
			CA_LIST_ENTRY *ca = &conf->issuers[i];
			if (X509_check_issued(ca->ca_cert, signer->certificate) == X509_V_OK &&
			    ocspd_delegated_signer_revoked(ca, signer->certificate)) {
				snprintf(diagnostic, capacity, "Default OCSP signer revoked [CA: %s]", ca->ca_id);
				return OCSP_RESPONSE_STATUS_UNAUTHORIZED;
			}
		}
	}
	return OCSP_RESPONSE_STATUS_SUCCESSFUL;
}

struct cache_metadata {
	char date[32];
	char last_modified[32];
	char expires[32];
	int64_t max_age;
};

static int format_asn1_http_date(char *output, size_t size, const ASN1_TIME *time)
{
	struct tm utc;

	return time && ASN1_TIME_to_tm(time, &utc) &&
		strftime(output, size, "%a, %d %b %Y %H:%M:%S GMT", &utc) != 0;
}

static int read_cache_metadata(struct cache_metadata *cache, OCSP_BASICRESP *basic)
{
	const ASN1_TIME *next_update = NULL;
	ASN1_TIME *date;
	int days, seconds;
	int valid;

	/* HTTP caching applies to the whole response, including every SingleResponse. */
	for (int i = 0; i < OCSP_resp_count(basic); i++) {
		ASN1_GENERALIZEDTIME *status_next_update = NULL;

		OCSP_single_get0_status(OCSP_resp_get0(basic, i), NULL, NULL, NULL, &status_next_update);
		if (!status_next_update) return OCSP_RESPONSE_STATUS_INTERNALERROR;
		if (!next_update || ASN1_TIME_compare(status_next_update, next_update) == -1)
			next_update = status_next_update;
	}

	date = ASN1_TIME_set(NULL, time(NULL));
	valid = format_asn1_http_date(cache->date, sizeof(cache->date), date) &&
		format_asn1_http_date(cache->last_modified, sizeof(cache->last_modified),
				      OCSP_resp_get0_produced_at(basic)) &&
		format_asn1_http_date(cache->expires, sizeof(cache->expires), next_update) &&
		ASN1_TIME_diff(&days, &seconds, date, next_update);

	ASN1_TIME_free(date);
	if (!valid) return OCSP_RESPONSE_STATUS_INTERNALERROR;
	if (days < 0 || seconds < 0 || (days == 0 && seconds == 0))
		return OCSP_RESPONSE_STATUS_UNAUTHORIZED;
	/* Give clients a chance to refresh before the signed expiry. */
	cache->max_age = (int64_t)days * 86400 + seconds - 1;
	return OCSP_RESPONSE_STATUS_SUCCESSFUL;
}

static int valid_request_nonce(OCSP_REQUEST *request)
{
	int index = OCSP_REQUEST_get_ext_by_NID(request, NID_id_pkix_OCSP_Nonce, -1);
	if (index < 0) return 1;
	if (OCSP_REQUEST_get_ext_by_NID(request, NID_id_pkix_OCSP_Nonce, index) >= 0) return 0;

	/* RFC 9654: extnValue contains one DER OCTET STRING of 1..128 octets. */
	const ASN1_OCTET_STRING *value = X509_EXTENSION_get_data(OCSP_REQUEST_get_ext(request, index));
	int size = ASN1_STRING_length(value);
	const unsigned char *der = ASN1_STRING_get0_data(value);
	if (size < 3 || size > 131 || der[0] != V_ASN1_OCTET_STRING) return 0;
	if (size == 131) return der[1] == 0x81 && der[2] == 128;
	return size <= 129 && der[1] == size - 2;
}

static OCSP_RESPONSE *make_ocsp_response(OCSP_REQUEST *request, OCSPD_CONFIG *conf,
					 struct cache_metadata *cache, const struct connection *conn)
{
	const char *client_log = conn->client_log;
	char diagnostic[256] = "";
	OCSP_BASICRESP *basic;
	OCSP_RESPONSE *response;
	ASN1_TIME *this_update;
	ASN1_TIME *next_update = NULL;
	struct response_signer signer = { .include_issuer = conf->add_issuer_cert };
	int status = OCSP_RESPONSE_STATUS_INTERNALERROR;
	time_t now;

	int count = request ? OCSP_request_onereq_count(request) : 0;
	if (count <= 0 || count > conf->max_certids || !valid_request_nonce(request))
		return OCSP_response_create(OCSP_RESPONSE_STATUS_MALFORMEDREQUEST, NULL);

	basic = OCSP_BASICRESP_new();
	now = time(NULL);
	this_update = ASN1_TIME_set(NULL, now);
	if (conf->response_validity_seconds)
		next_update = ASN1_TIME_adj(NULL, now, 0, conf->response_validity_seconds);
	if (!basic || !this_update || (conf->response_validity_seconds && !next_update))
		goto done;

	/* Copy CRL entries into the response while the verified snapshot is locked. */
	pthread_rwlock_rdlock(&conf->crl_lock);
	if (ocspd_before_deadline(conn))
		status = add_request_statuses(basic, request, conf, this_update, next_update, &signer,
					      diagnostic, sizeof(diagnostic));
	else
		status = OCSP_RESPONSE_STATUS_TRYLATER;
	pthread_rwlock_unlock(&conf->crl_lock);
	if (conf->verbose) log_statuses(basic, request, client_log);
	if (*diagnostic) ocspd_log(LOG_INFO, "%s %s", diagnostic, client_log);
	if (status != OCSP_RESPONSE_STATUS_SUCCESSFUL)
		goto done;

	if (!ocspd_before_deadline(conn)) {
		status = OCSP_RESPONSE_STATUS_TRYLATER;
		goto done;
	}
	if (!OCSP_copy_nonce(basic, request) || !sign_response(basic, conf, &signer)) {
		ocspd_log_err("Cannot sign OCSP response or copy its nonce %s", client_log);
		status = OCSP_RESPONSE_STATUS_INTERNALERROR;
	} else if (conf->rfc9919) {
		status = read_cache_metadata(cache, basic);
		if (status == OCSP_RESPONSE_STATUS_INTERNALERROR)
			ocspd_log_err("Cannot derive HTTP cache metadata from the OCSP response %s", client_log);
	}

done:
	response = OCSP_response_create(status, status == OCSP_RESPONSE_STATUS_SUCCESSFUL ? basic : NULL);
	ASN1_TIME_free(next_update);
	ASN1_TIME_free(this_update);
	OCSP_BASICRESP_free(basic);
	return response;
}

static void http_date(char date[32], time_t seconds)
{
	struct tm utc;

	date[0] = '\0';
	if (gmtime_r(&seconds, &utc))
		strftime(date, 32, "%a, %d %b %Y %H:%M:%S GMT", &utc);
}

static int format_rfc9919_cache_headers(char *output, size_t size, const struct cache_metadata *cache,
					const unsigned char *der, size_t length)
{
	const char hex[] = "0123456789abcdef";
	unsigned char hash[SHA256_DIGEST_LENGTH];
	char etag[SHA256_DIGEST_LENGTH * 2 + 1];
	unsigned int hash_length;
	int written;

	if (!EVP_Digest(der, length, hash, &hash_length, EVP_sha256(), NULL) ||
	    hash_length != sizeof(hash))
		return 0;
	for (size_t i = 0; i < sizeof(hash); i++) {
		etag[2 * i] = hex[hash[i] >> 4];
		etag[2 * i + 1] = hex[hash[i] & 15];
	}
	etag[sizeof(etag) - 1] = '\0';

	written = snprintf(output, size,
			   "Last-Modified: %s\r\n"
			   "ETag: \"%s\"\r\n"
			   "Expires: %s\r\n"
			   "Cache-Control: max-age=%" PRId64 ", public, no-transform, must-revalidate\r\n",
			   cache->last_modified, etag, cache->expires, cache->max_age);
	return written > 0 && (size_t)written < size;
}

void ocspd_build_response(const struct connection *conn, OCSP_REQUEST *request,
			 OCSPD_CONFIG *conf, struct http_response *output)
{
	struct cache_metadata cache = {0};
	OCSP_RESPONSE *response = make_ocsp_response(request, conf, &cache, conn);
	unsigned char *der = NULL;
	char date[32], expires[32], cache_headers[256];
	int success, length, header_length;

	if (!response) return;
	success = OCSP_response_status(response) == OCSP_RESPONSE_STATUS_SUCCESSFUL;
	length = i2d_OCSP_RESPONSE(response, &der);
	OCSP_RESPONSE_free(response);
	if (length <= 0) {
		ocspd_log_err("Cannot encode OCSP response %s", conn->client_log);
		goto done;
	}

	if (success && conf->rfc9919) {
		if (!format_rfc9919_cache_headers(cache_headers, sizeof(cache_headers),
						  &cache, der, (size_t)length))
			goto done;
		memcpy(date, cache.date, sizeof(date));
	} else {
		time_t now = time(NULL);
		http_date(date, now);
		if (success) {
			http_date(expires, now + conf->response_validity_seconds);
			snprintf(cache_headers, sizeof(cache_headers), "%s%s%s",
				 *expires ? "Expires: " : "", expires, *expires ? "\r\n" : "");
		} else {
			strcpy(cache_headers, "Cache-Control: no-store\r\n");
		}
	}

	header_length = snprintf(output->header, sizeof(output->header),
		"HTTP/%s 200 OK\r\n"
		"Content-Type: application/ocsp-response\r\n"
		"Content-Transfer-Encoding: Binary\r\n"
		"Connection: close\r\n"
		"Content-Length: %d\r\n"
		"%s%s%s%s\r\n",
		conf->http_version, length, *date ? "Date: " : "", date, *date ? "\r\n" : "",
		cache_headers);

	if (header_length > 0 && (size_t)header_length < sizeof(output->header)) {
		output->header_length = (size_t)header_length;
		output->der_length = (size_t)length;
		output->der = der;
		der = NULL;
	}
	ocspd_log_debug("OCSP Response Bytes = %d, HTTP Header Bytes = %d %s",
			length, header_length, conn->client_log);

done:
	OPENSSL_free(der);
}
