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

#include <errno.h>
#include <signal.h>
#include <unistd.h>

const char *ocspd_crl_error(const PKI_X509_CRL *crl)
{
	const ASN1_TIME *last_update;
	const ASN1_TIME *next_update;
	int comparison;

	if (!crl || !crl->value) return "no verified CRL available";

	last_update = PKI_X509_CRL_get_data(crl, PKI_X509_DATA_LASTUPDATE);
	comparison = last_update ? X509_cmp_current_time(last_update) : 0;
	if (comparison == 0) return "missing or invalid thisUpdate";
	if (comparison > 0) return "CRL not yet valid";

	next_update = PKI_X509_CRL_get_data(crl, PKI_X509_DATA_NEXTUPDATE);
	comparison = next_update ? X509_cmp_current_time(next_update) : 0;
	if (comparison == 0) return "missing or invalid nextUpdate";
	if (comparison < 0) return "CRL expired";

	return NULL;
}

static int crl_issued_by(X509_CRL *crl, X509 *issuer)
{
	EVP_PKEY *key;
	int verified;

	if (!issuer || X509_NAME_cmp(X509_CRL_get_issuer(crl),
	                            X509_get_subject_name(issuer)) != 0)
		return 0;

	key = X509_get_pubkey(issuer);
	if (!key) return 0;
	verified = X509_CRL_verify(crl, key);
	EVP_PKEY_free(key);
	return verified == 1;
}

int ocspd_load_ca_crl(CA_LIST_ENTRY *ca, OCSPD_CONFIG *conf)
{
	PKI_X509_CRL *candidate;
	PKI_X509_CRL *previous;
	STACK_OF(X509_REVOKED) *entries;
	const char *error;
	int entry_count = 0;

	if (!ca || !conf || !ca->crl_url || !ca->ca_cert) return PKI_ERR;

	candidate = PKI_X509_CRL_get_url(ca->crl_url, PKI_DATA_FORMAT_UNKNOWN,
	                                NULL, NULL);
	if (!candidate) {
		PKI_log_err("Cannot read CRL [CA: %s]", ca->ca_id);
		return PKI_ERR;
	}

	error = ocspd_crl_error(candidate);
	if (!error && !crl_issued_by(candidate->value, ca->ca_cert->value))
		error = "CRL issuer or signature verification failed";
	if (error) {
		PKI_log_err("CRL rejected [CA: %s, Error: %s]", ca->ca_id, error);
		PKI_X509_CRL_free(candidate);
		return PKI_ERR;
	}

	entries = X509_CRL_get_REVOKED(candidate->value);
	if (entries) {
		sk_X509_REVOKED_sort(entries);
		entry_count = sk_X509_REVOKED_num(entries);
	}

	/* Publish the verified CRL and its borrowed entry list together. */
	PKI_RWLOCK_write_lock(&conf->crl_lock);
	previous = ca->crl;
	ca->crl = candidate;
	ca->crl_list = entries;
	PKI_RWLOCK_release_write(&conf->crl_lock);

	if (previous) PKI_X509_CRL_free(previous);
	PKI_log(PKI_LOG_INFO, "CRL loaded and activated successfully [CA: %s, Entries: %d]",
	        ca->ca_id, entry_count);
	return PKI_OK;
}

static void reload_crls(OCSPD_CONFIG *conf, int only_unavailable)
{
	int total = PKI_STACK_elements(conf->ca_list);

	for (int i = 0; i < total; i++) {
		CA_LIST_ENTRY *ca = PKI_STACK_get_num(conf->ca_list, i);
		if (!ca) continue;

		/* After startup this thread is the only one that replaces CRLs. */
		if (only_unavailable && !ocspd_crl_error(ca->crl)) continue;

		PKI_log(PKI_LOG_INFO, "Reloading CRL for CA [Num: %d (of %d), CA: %s]",
		        i + 1, total, ca->ca_id);
		if (ocspd_load_ca_crl(ca, conf) != PKI_OK)
			PKI_log_err("Can not reload CRL for CA [Num: %d (of %d), CA: %s]",
			            i + 1, total, ca->ca_id);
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
			PKI_log_err("CRL maintenance signal wait failed [Code: %d]", error);
			return NULL;
		}

		if (signo == SIGHUP) {
			PKI_log(PKI_LOG_INFO, "Forced CRL reloading detected");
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
		PKI_log_err("Cannot start CRL maintenance thread [Code: %d]", error);
		return PKI_ERR;
	}
	pthread_detach(thread);
	return PKI_OK;
}
