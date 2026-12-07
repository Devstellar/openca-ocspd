#ifndef OCSPD_GENERAL_H
#define OCSPD_GENERAL_H

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include "ocspdv.h"

#include <pthread.h>
#include <stddef.h>
#include <sys/types.h>
#include <syslog.h>
#include <time.h>

#include <openssl/ocsp.h>

#define OCSPD_DEFAULT_MAX_REQUEST 65535

struct ocspd_signer {
	X509 *certificate;
	X509 *issuer;
	EVP_PKEY *key;
	STACK_OF(X509) *chain;
};

typedef struct {
	char *ca_id;
	char *crl_source;
	X509 *ca_cert;
	STACK_OF(OCSP_CERTID) *issuer_ids;
	X509_CRL *crl;
	STACK_OF(X509_REVOKED) *crl_list;
	struct ocspd_signer *signer;
	int compromised;
	int add_issuer_cert;
} CA_LIST_ENTRY;

typedef struct {
	char *cnf_filename;
	char *pidfile;
	char *user;
	char *group;
	char *chroot_dir;
	char *listen_host;
	char *listen_port;
	const char *http_version;
	int listenfd;
	unsigned int max_timeout_secs;
	size_t max_req_size;
	int nthreads;
	int verbose;
	int debug;
	int testmode;
	int response_validity_seconds;
	const EVP_MD *digest;
	const EVP_MD *sigDigest;
	int responder_id_by_key;
	int add_issuer_cert;
	int crl_auto_reload;
	int crl_check_validity;
	int crl_reload_expired;
	struct ocspd_signer *signers;
	size_t signer_count;
	struct ocspd_signer *default_signer;
	CA_LIST_ENTRY *issuers;
	size_t issuer_count;
	pthread_rwlock_t crl_lock;
} OCSPD_CONFIG;

struct connection {
	int fd;
	struct timespec deadline;
};

extern int ocspd_log_level;
extern int ocspd_log_stdout;

void ocspd_log(int level, const char *format, ...)
	__attribute__((format(printf, 2, 3)));
#define ocspd_log_err(...) ocspd_log(LOG_ERR, __VA_ARGS__)
#define ocspd_log_debug(...) ocspd_log(LOG_DEBUG, __VA_ARGS__)

int ocspd_listen(const OCSPD_CONFIG *conf);
int ocspd_drop_privileges(const OCSPD_CONFIG *conf);
int ocspd_run(OCSPD_CONFIG *conf, int ready_fd);

int ocspd_connection_init(struct connection *conn, int fd, unsigned int timeout);
ssize_t ocspd_connection_read(struct connection *conn, void *data, size_t size);
int ocspd_connection_write(struct connection *conn, const void *data, size_t size);
OCSP_REQUEST *ocspd_req_get_socket(struct connection *conn, const OCSPD_CONFIG *conf);
OCSP_RESPONSE *make_ocsp_response(OCSP_REQUEST *request, OCSPD_CONFIG *conf);
int ocspd_resp_send_socket(struct connection *conn, OCSP_RESPONSE *response, const OCSPD_CONFIG *conf);

const char *ocspd_crl_error(const X509_CRL *crl);
const char *ocspd_validate_crl(X509_CRL *crl, X509 *issuer);
X509_CRL *ocspd_read_crl(const char *source, unsigned int timeout);
int ocspd_load_ca_crl(CA_LIST_ENTRY *ca, OCSPD_CONFIG *conf);
int ocspd_start_crl_maintenance(OCSPD_CONFIG *conf);

#endif
