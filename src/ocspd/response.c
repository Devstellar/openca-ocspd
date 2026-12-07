/* src/ocsp_response.c
 * ============================================================
 * OCSP Responder
 * (c) 2001-2006 by Massimiliano Pala and OpenCA Group
 *     OpenCA License software
 * ============================================================
 */
 
#include "general.h"

#include <stdio.h>

#include <openssl/bn.h>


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

static X509_REVOKED *find_revoked(CA_LIST_ENTRY *ca, const ASN1_INTEGER *serial)
{
	int low = 0, high = ca->crl_list ? sk_X509_REVOKED_num(ca->crl_list) : 0;

	while (low < high) {
		int middle = low + (high - low) / 2;
		X509_REVOKED *revoked = sk_X509_REVOKED_value(ca->crl_list, middle);
		int order = ASN1_INTEGER_cmp(X509_REVOKED_get0_serialNumber(revoked), serial);

		if (order == 0) return revoked;
		if (order < 0) low = middle + 1;
		else high = middle;
	}
	return NULL;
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
		      ASN1_INTEGER *serial, ASN1_TIME *this_update, ASN1_TIME *next_update,
		      int verbose)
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
	} else if ((entry = find_revoked(ca, serial)) != NULL) {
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
						       (ASN1_TIME *)revoked_at, this_update, next_update);
	if (!single) return 0;

	if (entry) {
		int position = X509_REVOKED_get_ext_by_NID(entry, NID_invalidity_date, -1);
		if (position >= 0 && !OCSP_SINGLERESP_add_ext(single, X509_REVOKED_get_ext(entry, position), -1))
			return 0;
	}
	if (verbose) {
		const char *message = status == V_OCSP_CERTSTATUS_GOOD ? "valid certificate status" :
			status == V_OCSP_CERTSTATUS_REVOKED ? "certificate revoked" : "request for non recognized CA";
		BIGNUM *value = ASN1_INTEGER_to_BN(serial, NULL);
		char *number = value ? BN_bn2dec(value) : NULL;

		ocspd_log(LOG_INFO, "%s [serial %s]", message, number ? number : "?");
		OPENSSL_free(number);
		BN_free(value);
	}
	return 1;
}

static int add_request_statuses(OCSP_BASICRESP *basic, OCSP_REQUEST *request, OCSPD_CONFIG *conf,
				ASN1_TIME *this_update, ASN1_TIME *next_update,
				struct response_signer *signer)
{
	int count = OCSP_request_onereq_count(request);

	for (int i = 0; i < count; i++) {
		OCSP_ONEREQ *one = OCSP_request_onereq_get0(request, i);
		OCSP_CERTID *id = one ? OCSP_onereq_get0_id(one) : NULL;
		ASN1_INTEGER *serial = NULL;
		CA_LIST_ENTRY *ca;

		if (!id || !OCSP_id_get0_info(NULL, NULL, NULL, &serial, id) || !serial)
			return OCSP_RESPONSE_STATUS_MALFORMEDREQUEST;

		ca = find_issuer(conf, id);
		if (ca) {
			struct ocspd_signer *token = ca->signer;
			X509 *certificate = token->certificate;
			const char *crl_error = ocspd_crl_error(ca->crl);

			if (crl_error) {
				ocspd_log(LOG_INFO, "Revocation status unavailable [CA: %s, Error: %s]",
					ca->ca_id, crl_error);
				return OCSP_RESPONSE_STATUS_TRYLATER;
			}
			if (!certificate) return OCSP_RESPONSE_STATUS_INTERNALERROR;
			/* A single BasicOCSPResponse has one signature. */
			if (signer->certificate && X509_cmp(signer->certificate, certificate) != 0)
				return OCSP_RESPONSE_STATUS_UNAUTHORIZED;

			signer->token = token;
			signer->certificate = certificate;
			signer->include_issuer |= ca->add_issuer_cert;
		}

		if (!add_status(basic, id, ca, serial, this_update, next_update, conf->verbose))
			return OCSP_RESPONSE_STATUS_INTERNALERROR;
	}
	return OCSP_RESPONSE_STATUS_SUCCESSFUL;
}

OCSP_RESPONSE *make_ocsp_response(OCSP_REQUEST *request, OCSPD_CONFIG *conf)
{
	OCSP_BASICRESP *basic;
	OCSP_RESPONSE *response;
	ASN1_TIME *this_update;
	ASN1_TIME *next_update = NULL;
	struct response_signer signer = { .include_issuer = conf->add_issuer_cert };
	int status = OCSP_RESPONSE_STATUS_INTERNALERROR;

	if (!request || OCSP_request_onereq_count(request) <= 0)
		return OCSP_response_create(OCSP_RESPONSE_STATUS_MALFORMEDREQUEST, NULL);

	basic = OCSP_BASICRESP_new();
	this_update = X509_gmtime_adj(NULL, 0);
	if (conf->response_validity_seconds)
		next_update = X509_gmtime_adj(NULL, conf->response_validity_seconds);
	if (!basic || !this_update || (conf->response_validity_seconds && !next_update))
		goto done;

	/* Copy CRL entries into the response while the verified snapshot is locked. */
	pthread_rwlock_rdlock(&conf->crl_lock);
	status = add_request_statuses(basic, request, conf, this_update, next_update, &signer);
	pthread_rwlock_unlock(&conf->crl_lock);
	if (status != OCSP_RESPONSE_STATUS_SUCCESSFUL)
		goto done;

	if (!signer.certificate) {
		signer.token = conf->default_signer;
		signer.certificate = conf->default_signer->certificate;
	}
	if (!OCSP_copy_nonce(basic, request) || !sign_response(basic, conf, &signer)) {
		ocspd_log_err("Cannot sign OCSP response or copy its nonce");
		status = OCSP_RESPONSE_STATUS_INTERNALERROR;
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

int ocspd_resp_send_socket(struct connection *conn, OCSP_RESPONSE *response, const OCSPD_CONFIG *conf)
{
	unsigned char *der = NULL;
	char header[512], date[32], expires[32] = "";
	int success, length, header_length;
	int result = 0;
	time_t now;

	length = i2d_OCSP_RESPONSE(response, &der);
	if (length <= 0) {
		ocspd_log_err("Cannot encode OCSP response");
		OPENSSL_free(der);
		return 0;
	}

	success = OCSP_response_status(response) == OCSP_RESPONSE_STATUS_SUCCESSFUL;
	now = time(NULL);
	http_date(date, now);
	if (success) http_date(expires, now + conf->response_validity_seconds);

	header_length = snprintf(header, sizeof(header),
		"HTTP/%s 200 OK\r\n"
		"Content-Type: application/ocsp-response\r\n"
		"Content-Transfer-Encoding: Binary\r\n"
		"Connection: close\r\n"
		"Content-Length: %d\r\n"
		"%s%s%s%s%s%s%s\r\n",
		conf->http_version, length, success ? "" : "Cache-Control: no-store\r\n",
		*date ? "Date: " : "", date, *date ? "\r\n" : "",
		*expires ? "Expires: " : "", expires, *expires ? "\r\n" : "");

	if (header_length > 0 && (size_t)header_length < sizeof(header) &&
	    ocspd_connection_write(conn, header, (size_t)header_length) &&
	    ocspd_connection_write(conn, der, (size_t)length))
		result = 1;
	ocspd_log_debug("OCSP Response Bytes = %d, HTTP Header Bytes = %d", length, header_length);

	OPENSSL_free(der);
	return result;
}
