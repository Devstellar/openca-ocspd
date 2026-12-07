/* src/ocsp_response.c
 * ============================================================
 * OCSP Responder
 * (c) 2001-2006 by Massimiliano Pala and OpenCA Group
 *     OpenCA License software
 * ============================================================
 */
 
#include "general.h"


struct response_signer {
	PKI_TOKEN *token;
	X509 *certificate;
	int include_issuer;
};

static int add_chain(OCSP_BASICRESP *response, PKI_TOKEN *token)
{
	if (token->cacert && token->cacert->value &&
	    !OCSP_basic_add1_cert(response, token->cacert->value))
		return 0;

	for (int i = 0; i < PKI_STACK_X509_CERT_elements(token->otherCerts); i++) {
		PKI_X509_CERT *certificate = PKI_STACK_X509_CERT_get_num(token->otherCerts, i);

		if (certificate && certificate->value &&
		    !OCSP_basic_add1_cert(response, certificate->value))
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
	PKI_TOKEN *token = signer->token;
	const EVP_MD *digest = conf->sigDigest;
	unsigned long flags = conf->responder_id_type == PKI_X509_OCSP_RESPID_TYPE_BY_KEYID
		? OCSP_RESPID_KEY : 0;

	if (!token || !token->keypair || !token->keypair->value || !signer->certificate)
		return 0;
	if (!digest && token->algor)
		digest = PKI_X509_ALGOR_VALUE_get_digest(token->algor);

	/* Keep the signing certificate embedded, as in the libpki wire response. */
	if (!OCSP_basic_sign(response, signer->certificate, token->keypair->value,
			     digest, NULL, flags))
		return 0;
	if (signer->include_issuer && !add_chain(response, token))
		return 0;

	return !conf->testmode || invalidate_test_signature(response);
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
	} else if ((entry = OCSPD_REVOKED_find(ca, serial)) != NULL) {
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
		char *number = PKI_INTEGER_get_parsed(serial);

		PKI_log(PKI_LOG_INFO, "%s [serial %s]", message, number ? number : "?");
		if (number) PKI_Free(number);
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

		ca = OCSPD_CA_ENTRY_find(conf, id);
		if (ca) {
			PKI_TOKEN *token = ca->token ? ca->token : conf->token;
			PKI_X509_CERT *cert = !ca->token && ca->server_cert ? ca->server_cert
				: token ? token->cert : NULL;
			X509 *certificate = cert ? cert->value : NULL;
			const char *crl_error = ocspd_crl_error(ca->crl);

			if (crl_error) {
				PKI_log(PKI_LOG_INFO, "Revocation status unavailable [CA: %s, Error: %s]",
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
	PKI_RWLOCK_read_lock(&conf->crl_lock);
	status = add_request_statuses(basic, request, conf, this_update, next_update, &signer);
	PKI_RWLOCK_release_read(&conf->crl_lock);
	if (status != OCSP_RESPONSE_STATUS_SUCCESSFUL)
		goto done;

	if (!signer.certificate && conf->token && conf->token->cert) {
		signer.token = conf->token;
		signer.certificate = conf->token->cert->value;
	}
	if (!OCSP_copy_nonce(basic, request) || !sign_response(basic, conf, &signer)) {
		PKI_log_err("Cannot sign OCSP response or copy its nonce");
		status = OCSP_RESPONSE_STATUS_INTERNALERROR;
	}

done:
	response = OCSP_response_create(status, status == OCSP_RESPONSE_STATUS_SUCCESSFUL ? basic : NULL);
	ASN1_TIME_free(next_update);
	ASN1_TIME_free(this_update);
	OCSP_BASICRESP_free(basic);
	return response;
}

static int write_all(int fd, const unsigned char *data, size_t size)
{
	while (size) {
		ssize_t written = PKI_NET_write(fd, data, size);

		if (written <= 0) return 0;
		data += written;
		size -= (size_t)written;
	}
	return 1;
}

int ocspd_resp_send_socket(int connfd, OCSP_RESPONSE *response, OCSPD_CONFIG *conf)
{
	unsigned char *der = NULL;
	char header[1024];
	char *date = NULL;
	char *expires = NULL;
	PKI_TIME *now, *expiry = NULL;
	int success, length, header_length;
	int result = PKI_ERR;

	if (connfd <= 0 || !response) return PKI_ERR;
	length = i2d_OCSP_RESPONSE(response, &der);
	if (length <= 0) {
		PKI_log_err("Cannot encode OCSP response");
		OPENSSL_free(der);
		return PKI_ERR;
	}

	success = OCSP_response_status(response) == OCSP_RESPONSE_STATUS_SUCCESSFUL;
	now = PKI_TIME_new(0);
	if (success) expiry = PKI_TIME_new(conf->response_validity_seconds);
	if (now) date = PKI_TIME_get_parsed(now);
	if (expiry) expires = PKI_TIME_get_parsed(expiry);
	header_length = snprintf(header, sizeof(header),
		"HTTP/1.0 200 OK\r\n"
		"Content-Type: application/ocsp-response\r\n"
		"Content-Transfer-Encoding: Binary\r\n"
		"Content-Length: %d\r\n"
		"%s%s%s%s%s%s%s\r\n",
		length, success ? "" : "Cache-Control: no-store\r\n",
		date ? "Date: " : "", date ? date : "", date ? "\r\n" : "",
		expires ? "Expires: " : "", expires ? expires : "", expires ? "\r\n" : "");

	if (header_length > 0 && (size_t)header_length < sizeof(header) &&
	    write_all(connfd, (const unsigned char *)header, (size_t)header_length) &&
	    write_all(connfd, der, (size_t)length))
		result = PKI_OK;
	if (conf->debug)
		PKI_log_debug("OCSP Response Bytes = %d, HTTP Header Bytes = %d", length, header_length);

	if (date) PKI_Free(date);
	if (expires) PKI_Free(expires);
	if (now) PKI_TIME_free(now);
	if (expiry) PKI_TIME_free(expiry);
	OPENSSL_free(der);
	return result;
}

CA_LIST_ENTRY *OCSPD_CA_ENTRY_find(OCSPD_CONFIG *conf, OCSP_CERTID *cid)
{
	if (!conf || !conf->ca_list || !cid) return NULL;

	int elements = PKI_STACK_elements(conf->ca_list);
	for (int i = 0; i < elements; i++) {
		CA_LIST_ENTRY *ca = PKI_STACK_get_num(conf->ca_list, i);
		if (!ca || !ca->issuer_ids) continue;

		for (int j = 0; j < sk_OCSP_CERTID_num(ca->issuer_ids); j++) {
			OCSP_CERTID *issuer_id = sk_OCSP_CERTID_value(ca->issuer_ids, j);

			/* Match the digest OID and both issuer hashes. */
			if (OCSP_id_issuer_cmp(issuer_id, cid) == 0) return ca;
		}
	}

	return NULL;
}

X509_REVOKED *OCSPD_REVOKED_find (CA_LIST_ENTRY *ca, ASN1_INTEGER *serial) {

	X509_REVOKED *r = NULL;

	int curr = 0;
	int start = 0;
	int cont = 1;
	int end, cmp_val;
	int found = 0;

	/* If no entries are in the list, return directly */
	if( !(ca) || !(ca->crl) || !(ca->crl_list)) return (r);
 
	/* Set the end point to the last one */
	end = sk_X509_REVOKED_num(ca->crl_list) - 1;
	if( end < 0 ) return (r);

	while( cont == 1 ) {
		/* We have not found the entry */
		if( end < start ) break;

		/* Calculate the middle between start and end */
		curr = (int) ((end - start) / 2) + start;

		/* Get the entry from the stack */
		r = sk_X509_REVOKED_value(ca->crl_list, curr);

		/* Compare the two serials */
#if OPENSSL_VERSION_NUMBER >= 0x1010000fL
		cmp_val = ASN1_INTEGER_cmp(X509_REVOKED_get0_serialNumber(r), serial);
#else
		cmp_val = ASN1_INTEGER_cmp(r->serialNumber, serial);
#endif

		if( cmp_val > 0 ) {
			end = curr - 1;
			continue;
		} else if ( cmp_val < 0 ) {
			start = curr + 1;
			continue;
		} else {
			/* Entry Found ! */
			cont = 0;
			found = 1;
			break;
		}
	}
	if( found )
		return (r);
	else
		return(NULL);

}

