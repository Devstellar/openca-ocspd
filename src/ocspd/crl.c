/*
 * OCSP responder
 * by Massimiliano Pala (madwolf@openca.org)
 * OpenCA project 2001
 *
 * Copyright (c) 2001 The OpenCA Project.  All rights reserved.
 *
 * ====================================================================
 *
 * This product includes cryptographic software written by Eric Young
 * (eay@cryptsoft.com).  This product includes software written by Tim
 * Hudson (tjh@cryptsoft.com).
 *
 */

#include "general.h"

#include <curl/curl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>

#define CRL_DOWNLOAD_LIMIT (64L * 1024 * 1024)

static int no_password(char *buffer, int size, int writing, void *data)
{
	(void)buffer;
	(void)size;
	(void)writing;
	(void)data;
	return 0;
}

static X509_CRL *read_crl_bio(BIO *input)
{
	X509_CRL *crl;

	if (!input) return NULL;
	crl = PEM_read_bio_X509_CRL(input, NULL, no_password, NULL);
	if (!crl && BIO_reset(input) > -1) {
		ERR_clear_error();
		crl = d2i_X509_CRL_bio(input, NULL);
	}
	BIO_free(input);
	ERR_clear_error();
	return crl;
}

struct crl_body {
	BIO *buffer;
	size_t remaining;
};

static size_t append_crl(char *data, size_t size, size_t count, void *output)
{
	struct crl_body *body = output;
	if (size && count > body->remaining / size) return 0;
	size_t length = size * count;
	if (BIO_write(body->buffer, data, (int)length) != (int)length) return 0;
	body->remaining -= length;
	return length;
}

static int same_url_part(CURLU *origin, CURLU *target, CURLUPart part)
{
	char *a = NULL, *b = NULL;
	unsigned flags = part == CURLUPART_PORT ? CURLU_DEFAULT_PORT : 0;
	CURLUcode first = curl_url_get(origin, part, &a, flags);
	CURLUcode second = curl_url_get(target, part, &b, flags);
	int equal = 0;

	if (first == CURLUE_OK && second == CURLUE_OK) {
		/* IPv6 interface names are case-sensitive, unlike host and scheme. */
		equal = part == CURLUPART_ZONEID ? strcmp(a, b) == 0 : curl_strequal(a, b);
	} else if (part == CURLUPART_ZONEID) {
		equal = first == CURLUE_NO_ZONEID && second == CURLUE_NO_ZONEID;
	}
	curl_free(a);
	curl_free(b);
	return equal;
}

static int same_origin(CURLU *origin, CURLU *target)
{
	return same_url_part(origin, target, CURLUPART_SCHEME) &&
		same_url_part(origin, target, CURLUPART_HOST) &&
		same_url_part(origin, target, CURLUPART_PORT) &&
		same_url_part(origin, target, CURLUPART_ZONEID);
}

static X509_CRL *download_crl(const char *url, unsigned int timeout)
{
	struct crl_body body = { .buffer = BIO_new(BIO_s_mem()), .remaining = CRL_DOWNLOAD_LIMIT };
	CURL *curl = curl_easy_init();
	CURLU *origin = curl_url(), *target = NULL;
	X509_CRL *crl = NULL;
	struct timespec deadline;
	const char *ca_file = getenv("SSL_CERT_FILE");

	if (!body.buffer || !curl || !origin || curl_url_set(origin, CURLUPART_URL, url, 0) ||
	    clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) goto done;
	deadline.tv_sec += timeout;
	target = curl_url_dup(origin);
	if (!target) goto done;
#if LIBCURL_VERSION_NUM >= 0x075500
	if (curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https")) goto done;
#else
	if (curl_easy_setopt(curl, CURLOPT_PROTOCOLS, (long)(CURLPROTO_HTTP | CURLPROTO_HTTPS))) goto done;
#endif
	if (curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L) ||
	    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L) ||
	    curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L) ||
	    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L) ||
	    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L) ||
	    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, append_crl) ||
	    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body))
		goto done;
	if (ca_file && *ca_file && curl_easy_setopt(curl, CURLOPT_CAINFO, ca_file))
		goto done;

	for (int redirects = 0; ; redirects++) {
		struct timespec now;
		long status;
		char *location = NULL;
		if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) break;
		long remaining_ms = ocspd_remaining_ms(&deadline, &now);
		if (!remaining_ms) {
			ocspd_log_err("CRL download timed out");
			break;
		}
		if (curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, remaining_ms) ||
		    curl_easy_setopt(curl, CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)body.remaining) ||
		    curl_easy_setopt(curl, CURLOPT_CURLU, target)) break;
		CURLcode result = curl_easy_perform(curl);
		if (result != CURLE_OK) {
			ocspd_log_err("CRL download failed: %s", curl_easy_strerror(result));
			break;
		}
		if (curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status)) break;
		if (status >= 200 && status < 300) {
			char *bytes;
			long length = BIO_get_mem_data(body.buffer, &bytes);
			if (length > 0) crl = read_crl_bio(BIO_new_mem_buf(bytes, (int)length));
			break;
		}
		if ((status < 300 || status > 303) && status != 307 && status != 308) break;
		if (curl_easy_getinfo(curl, CURLINFO_REDIRECT_URL, &location) || !location) break;
		if (redirects >= 5) {
			ocspd_log_err("CRL download exceeded five redirects");
			break;
		}
		/* libcurl resolves Location against the previous transfer. Use the same
		 * parsed URL for the origin check and the next transfer. */
		if (curl_url_set(target, CURLUPART_URL, location, 0) || !same_origin(origin, target)) {
			ocspd_log_err("CRL redirect rejected: invalid URL or different origin");
			break;
		}
		if (!body.remaining || BIO_reset(body.buffer) <= 0) break;
	}

done:
	if (curl) curl_easy_cleanup(curl);
	curl_url_cleanup(target);
	curl_url_cleanup(origin);
	BIO_free(body.buffer);
	return crl;
}

X509_CRL *ocspd_read_crl(const char *source, unsigned int timeout)
{
	if (strncmp(source, "http://", 7) == 0 || strncmp(source, "https://", 8) == 0)
		return download_crl(source, timeout);
	return read_crl_bio(BIO_new_file(source, "rb"));
}

const char *ocspd_crl_error(const X509_CRL *crl)
{
	const ASN1_TIME *last_update;
	const ASN1_TIME *next_update;
	int comparison;

	if (!crl) return "no verified CRL available";

	last_update = X509_CRL_get0_lastUpdate(crl);
	comparison = last_update ? X509_cmp_current_time(last_update) : 0;
	if (comparison == 0) return "missing or invalid thisUpdate";
	if (comparison > 0) return "CRL not yet valid";

	next_update = X509_CRL_get0_nextUpdate(crl);
	comparison = next_update ? X509_cmp_current_time(next_update) : 0;
	if (comparison == 0) return "missing or invalid nextUpdate";
	if (comparison < 0) return "CRL expired";

	return NULL;
}

/* Absence is allowed. A present but invalid number must never fall back to dates. */
static const char *read_crl_number(X509_CRL *crl, ASN1_INTEGER **number)
{
	int critical = -1;
	*number = X509_CRL_get_ext_d2i(crl, NID_crl_number, &critical, NULL);
	if (!*number)
		return critical == -1 ? NULL : "invalid or duplicate CRL number";
	return ASN1_STRING_type(*number) == V_ASN1_NEG_INTEGER ? "negative CRL number" : NULL;
}

static const char *check_crl_scope(X509_CRL *crl)
{
	for (int i = 0; i < X509_CRL_get_ext_count(crl); i++) {
		X509_EXTENSION *ext = X509_CRL_get_ext(crl, i);
		int nid = OBJ_obj2nid(X509_EXTENSION_get_object(ext));

		if (nid == NID_delta_crl) return "delta CRL is not a complete CRL";
		if (nid == NID_issuing_distribution_point) return "unsupported issuing distribution point";
		if (X509_EXTENSION_get_critical(ext)) return "unsupported critical CRL extension";
	}

	STACK_OF(X509_REVOKED) *entries = X509_CRL_get_REVOKED(crl);
	for (int i = 0; i < sk_X509_REVOKED_num(entries); i++) {
		const X509_REVOKED *entry = sk_X509_REVOKED_value(entries, i);
		for (int j = 0; j < X509_REVOKED_get_ext_count(entry); j++) {
			X509_EXTENSION *ext = X509_REVOKED_get_ext(entry, j);
			if (OBJ_obj2nid(X509_EXTENSION_get_object(ext)) == NID_certificate_issuer)
				return "indirect CRL entry is not supported";
			if (X509_EXTENSION_get_critical(ext)) return "unsupported critical CRL entry extension";
		}
	}
	return NULL;
}

const char *ocspd_validate_crl(X509_CRL *crl, X509 *issuer)
{
	const char *error = ocspd_crl_error(crl);
	EVP_PKEY *key;

	if (error) return error;
	key = X509_get0_pubkey(issuer);
	if (X509_NAME_cmp(X509_CRL_get_issuer(crl), X509_get_subject_name(issuer)) != 0 ||
	    !(X509_get_key_usage(issuer) & KU_CRL_SIGN) ||
	    !key || X509_CRL_verify(crl, key) != 1)
		return "CRL issuer or signature verification failed";
	error = check_crl_scope(crl);
	if (error) return error;
	ASN1_INTEGER *number = NULL;
	error = read_crl_number(crl, &number);
	ASN1_INTEGER_free(number);
	return error;
}

static const char *check_replacement(X509_CRL *active, X509_CRL *candidate)
{
	ASN1_INTEGER *old_number = NULL, *new_number = NULL;
	const char *error;
	int order;

	if (!active) return NULL;
	order = ASN1_TIME_compare(X509_CRL_get0_lastUpdate(candidate), X509_CRL_get0_lastUpdate(active));
	if (order < 0) return "CRL thisUpdate moved backwards or is invalid";
	error = read_crl_number(active, &old_number);
	if (!error) error = read_crl_number(candidate, &new_number);
	if (!error && old_number) {
		if (!new_number) {
			error = "replacement lost its CRL number";
		} else {
			order = ASN1_INTEGER_cmp(new_number, old_number);
			if (order < 0) error = "CRL number moved backwards";
		}
	}
	ASN1_INTEGER_free(old_number);
	ASN1_INTEGER_free(new_number);

	if (!error && order == 0) {
		unsigned char a[EVP_MAX_MD_SIZE], b[EVP_MAX_MD_SIZE];
		unsigned int alen, blen;
		if (!X509_CRL_digest(active, EVP_sha256(), a, &alen) ||
		    !X509_CRL_digest(candidate, EVP_sha256(), b, &blen) ||
		    alen != blen || memcmp(a, b, alen) != 0)
			return "different CRL at the same revision";
	}
	return error;
}

X509_REVOKED *ocspd_find_revoked(CA_LIST_ENTRY *ca, const ASN1_INTEGER *serial)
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

int ocspd_delegated_signer_revoked(CA_LIST_ENTRY *ca, X509 *certificate)
{
	return X509_cmp(ca->ca_cert, certificate) != 0 &&
		ocspd_find_revoked(ca, X509_get0_serialNumber(certificate)) != NULL;
}

static int compare_revoked(const X509_REVOKED *const *a, const X509_REVOKED *const *b)
{
	return ASN1_INTEGER_cmp(X509_REVOKED_get0_serialNumber(*a),
				X509_REVOKED_get0_serialNumber(*b));
}

int ocspd_load_ca_crl(CA_LIST_ENTRY *ca, OCSPD_CONFIG *conf)
{
	X509_CRL *candidate = ocspd_read_crl(ca->crl_source, conf->max_timeout_secs);
	STACK_OF(X509_REVOKED) *borrowed, *entries = NULL, *previous_entries;
	X509_CRL *previous_crl;
	const char *error;
	int count = 0;

	if (!candidate) {
		ocspd_log_err("Cannot read CRL [CA: %s]", ca->ca_id);
		return 0;
	}
	error = ocspd_validate_crl(candidate, ca->ca_cert);
	/* Startup and the single maintenance thread are the only publishers. */
	if (!error) error = check_replacement(ca->crl, candidate);
	if (error) {
		ocspd_log_err("CRL rejected [CA: %s, Error: %s]", ca->ca_id, error);
		X509_CRL_free(candidate);
		return 0;
	}

	borrowed = X509_CRL_get_REVOKED(candidate);
	if (borrowed) {
		entries = sk_X509_REVOKED_dup(borrowed);
		if (!entries) {
			X509_CRL_free(candidate);
			return 0;
		}
		sk_X509_REVOKED_set_cmp_func(entries, compare_revoked);
		sk_X509_REVOKED_sort(entries);
		count = sk_X509_REVOKED_num(entries);
	}

	/* Publish the verified CRL and its index in a single transaction. */
	pthread_rwlock_wrlock(&conf->crl_lock);
	previous_crl = ca->crl;
	previous_entries = ca->crl_list;
	ca->crl = candidate;
	ca->crl_list = entries;
	pthread_rwlock_unlock(&conf->crl_lock);

	sk_X509_REVOKED_free(previous_entries);
	X509_CRL_free(previous_crl);
	if (ocspd_delegated_signer_revoked(ca, ca->signer->certificate))
		ocspd_log(LOG_WARNING, "Delegated OCSP signer revoked [CA: %s]", ca->ca_id);
	ocspd_log(LOG_INFO, "CRL loaded and activated successfully [CA: %s, Entries: %d]",
		  ca->ca_id, count);
	return 1;
}

static void reload_crls(OCSPD_CONFIG *conf, int only_unavailable)
{
	for (size_t i = 0; i < conf->issuer_count; i++) {
		CA_LIST_ENTRY *ca = &conf->issuers[i];

		/* After startup this thread is the only one that replaces CRLs. */
		if (only_unavailable && !ocspd_crl_error(ca->crl)) continue;

		ocspd_log(LOG_INFO, "Reloading CRL for CA [Num: %zu (of %zu), CA: %s]",
			  i + 1, conf->issuer_count, ca->ca_id);
		if (!ocspd_load_ca_crl(ca, conf))
			ocspd_log_err("Can not reload CRL for CA [Num: %zu (of %zu), CA: %s]",
				      i + 1, conf->issuer_count, ca->ca_id);
	}
}

static void crl_signals(sigset_t *signals)
{
	sigemptyset(signals);
	sigaddset(signals, SIGHUP);
	sigaddset(signals, SIGALRM);
}

static void *crl_maintenance(void *arg)
{
	OCSPD_CONFIG *conf = arg;
	unsigned int reload_interval = conf->crl_auto_reload;
	unsigned int check_interval = conf->crl_reload_expired ? conf->crl_check_validity : 0;
	unsigned int until_reload = reload_interval;
	unsigned int interval = check_interval;
	sigset_t signals;

	if (!interval || (reload_interval && reload_interval < interval))
		interval = reload_interval;

	crl_signals(&signals);
	if (interval) alarm(interval);

	for (;;) {
		int signo;
		int error = sigwait(&signals, &signo);
		if (error != 0) {
			ocspd_log_err("CRL maintenance signal wait failed [Code: %d]", error);
			return NULL;
		}

		if (signo == SIGHUP) {
			ocspd_log(LOG_INFO, "Forced CRL reloading detected");
			reload_crls(conf, 0);
			continue;
		}

		if (!interval) continue;
		if (reload_interval && until_reload <= interval) {
			reload_crls(conf, 0);
			until_reload = reload_interval;
		} else {
			if (reload_interval) until_reload -= interval;
			if (check_interval) reload_crls(conf, 1);
		}
		alarm(interval);
	}
}

int ocspd_start_crl_maintenance(OCSPD_CONFIG *conf)
{
	sigset_t signals;
	struct sigaction action = { .sa_handler = SIG_DFL };
	pthread_t thread;
	int error;

	/* Request threads inherit this mask. Only sigwait consumes the signals. */
	crl_signals(&signals);
	error = pthread_sigmask(SIG_BLOCK, &signals, NULL);
	/* A launcher may have set SIGHUP or SIGALRM to SIG_IGN. */
	sigemptyset(&action.sa_mask);
	if (error == 0 && (sigaction(SIGHUP, &action, NULL) < 0 ||
	                   sigaction(SIGALRM, &action, NULL) < 0))
		error = errno;
	if (error == 0) error = pthread_create(&thread, NULL, crl_maintenance, conf);
	if (error != 0) {
		ocspd_log_err("Cannot start CRL maintenance thread [Code: %d]", error);
		return 0;
	}
	pthread_detach(thread);
	return 1;
}
