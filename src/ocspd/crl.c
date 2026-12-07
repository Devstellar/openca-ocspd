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

static size_t append_crl(char *data, size_t size, size_t count, void *output)
{
	BIO *body = output;
	size_t length;

	if (size && count > SIZE_MAX / size) return 0;
	length = size * count;
	if (length > CRL_DOWNLOAD_LIMIT - BIO_ctrl_pending(body)) return 0;
	return BIO_write(body, data, (int)length) == (int)length ? length : 0;
}

static X509_CRL *download_crl(const char *url, unsigned int timeout)
{
	BIO *body = BIO_new(BIO_s_mem());
	CURL *curl = curl_easy_init();
	X509_CRL *crl = NULL;

	if (!body || !curl) goto done;

	int https = strncmp(url, "https://", 8) == 0;
	const char *ca_file = getenv("SSL_CERT_FILE");
#if LIBCURL_VERSION_NUM >= 0x075500
	if (curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https") ||
	    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, https ? "https" : "http,https"))
		goto done;
#else
	if (curl_easy_setopt(curl, CURLOPT_PROTOCOLS, (long)(CURLPROTO_HTTP | CURLPROTO_HTTPS)) ||
	    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS,
			     (long)(https ? CURLPROTO_HTTPS : (CURLPROTO_HTTP | CURLPROTO_HTTPS))))
		goto done;
#endif
	if (curl_easy_setopt(curl, CURLOPT_URL, url) ||
	    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L) ||
	    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 5L) ||
	    curl_easy_setopt(curl, CURLOPT_TIMEOUT, (long)timeout) ||
	    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L) ||
	    curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L) ||
	    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L) ||
	    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L) ||
	    curl_easy_setopt(curl, CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)CRL_DOWNLOAD_LIMIT) ||
	    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, append_crl) ||
	    curl_easy_setopt(curl, CURLOPT_WRITEDATA, body))
		goto done;
	if (ca_file && *ca_file && curl_easy_setopt(curl, CURLOPT_CAINFO, ca_file))
		goto done;

	CURLcode result = curl_easy_perform(curl);
	if (result == CURLE_OK) {
		char *bytes;
		long length = BIO_get_mem_data(body, &bytes);

		if (length > 0) crl = read_crl_bio(BIO_new_mem_buf(bytes, (int)length));
	} else {
		ocspd_log_err("CRL download failed: %s", curl_easy_strerror(result));
	}

done:
	if (curl) curl_easy_cleanup(curl);
	BIO_free(body);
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
	return NULL;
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
