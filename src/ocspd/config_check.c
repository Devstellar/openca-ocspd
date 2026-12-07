#include "config_check.h"
#include "tomlc17.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

struct setting {
	const char *name;
	toml_type_t type;
	int required;
	int minimum;
};

static const struct setting root_settings[] = {
	{"server", TOML_TABLE, 1, 0},
	{"response", TOML_TABLE, 0, 0},
	{"revocation", TOML_TABLE, 0, 0},
	{"signers", TOML_TABLE, 1, 0},
	{"issuers", TOML_TABLE, 1, 0},
	{NULL}
};

static const struct setting server_settings[] = {
	{"listen", TOML_STRING, 1, 0},
	{"threads", TOML_INT64, 0, 1},
	{"timeout_seconds", TOML_INT64, 0, 1},
	{"http_version", TOML_STRING, 0, 0},
	{"pid_file", TOML_STRING, 0, 0},
	{"user", TOML_STRING, 0, 0},
	{"group", TOML_STRING, 0, 0},
	{"chroot", TOML_STRING, 0, 0},
	{NULL}
};

static const struct setting response_settings[] = {
	{"max_request_bytes", TOML_INT64, 0, 1},
	{"additional_certid_digest", TOML_STRING, 0, 0},
	{"signature_digest", TOML_STRING, 0, 0},
	{"responder_id", TOML_STRING, 0, 0},
	{"include_signer_cert", TOML_BOOLEAN, 0, 0},
	{"include_issuer_cert", TOML_BOOLEAN, 0, 0},
	{"validity_seconds", TOML_INT64, 0, 0},
	{NULL}
};

static const struct setting revocation_settings[] = {
	{"reload_interval_seconds", TOML_INT64, 0, 0},
	{"validity_check_interval_seconds", TOML_INT64, 0, 0},
	{"reload_expired", TOML_BOOLEAN, 0, 0},
	{NULL}
};

static const struct setting signer_settings[] = {
	{"certificate", TOML_STRING, 1, 0},
	{"private_key", TOML_STRING, 1, 0},
	{"passphrase_env", TOML_STRING, 0, 0},
	{"issuer_certificate", TOML_STRING, 0, 0},
	{"additional_certificates", TOML_STRING, 0, 0},
	{NULL}
};

static const struct setting issuer_settings[] = {
	{"certificate", TOML_STRING, 0, 0},
	{"certificate_pem", TOML_STRING, 0, 0},
	{"crl", TOML_STRING, 1, 0},
	{"signer", TOML_STRING, 1, 0},
	{"compromised", TOML_BOOLEAN, 0, 0},
	{"include_signer_cert", TOML_BOOLEAN, 0, 0},
	{"include_issuer_cert", TOML_BOOLEAN, 0, 0},
	{NULL}
};

static int diagnostic(const char *scope, const char *key, const char *message)
{
	fprintf(stderr, "%s: %s: %s\n", scope, key, message);
	return 0;
}

static int validate_table(toml_datum_t table, const struct setting *rules,
			  const char *scope)
{
	int i;
	const struct setting *rule;

	for (i = 0; i < table.u.tab.size; i++) {
		const char *key = table.u.tab.key[i];
		const toml_datum_t value = table.u.tab.value[i];

		for (rule = rules; rule->name; rule++) {
			if ((size_t)table.u.tab.len[i] == strlen(rule->name) &&
			    strcmp(key, rule->name) == 0)
				break;
		}
		if (!rule->name)
			return diagnostic(scope, key, "unknown setting");
		if (value.type != rule->type)
			return diagnostic(scope, key, "wrong value type");
		if (value.type == TOML_STRING &&
		    (value.u.str.len == 0 || strlen(value.u.str.ptr) != (size_t)value.u.str.len))
			return diagnostic(scope, key, "expected a nonempty string without NUL");
		if (value.type == TOML_INT64 &&
		    (value.u.int64 < rule->minimum || value.u.int64 > INT_MAX))
			return diagnostic(scope, key, "integer outside the allowed range");
	}
	for (rule = rules; rule->name; rule++) {
		if (rule->required && toml_get(table, rule->name).type == TOML_UNKNOWN)
			return diagnostic(scope, rule->name, "required setting");
	}
	return 1;
}

static BIO *open_relative(const char *config, const char *path)
{
	const char *last_slash = strrchr(config, '/');
	size_t dirlen = last_slash && path[0] != '/' ? (size_t)(last_slash - config) + 1 : 0;
	char *resolved = malloc(dirlen + strlen(path) + 1);
	BIO *bio;

	if (!resolved)
		return NULL;
	memcpy(resolved, config, dirlen);
	strcpy(resolved + dirlen, path);
	bio = BIO_new_file(resolved, "rb");
	free(resolved);
	return bio;
}

/* Disable OpenSSL's interactive password prompt, including with stdin closed. */
static int key_password(char *buffer, int size, int writing, void *data)
{
	const char *password = data;
	size_t length = password ? strlen(password) : 0;

	(void)writing;
	if (!length || length > (size_t)size)
		return -1;
	memcpy(buffer, password, length);
	return (int)length;
}

static X509 *read_certificate(BIO *bio)
{
	X509 *cert;

	if (!bio)
		return NULL;
	cert = PEM_read_bio_X509(bio, NULL, key_password, NULL);
	if (!cert && BIO_reset(bio) == 0) {
		ERR_clear_error();
		cert = d2i_X509_bio(bio, NULL);
	}
	BIO_free(bio);
	return cert;
}

static EVP_PKEY *read_private_key(BIO *bio, const char *password)
{
	EVP_PKEY *key;

	if (!bio)
		return NULL;
	key = PEM_read_bio_PrivateKey(bio, NULL, key_password, (void *)password);
	if (!key && BIO_reset(bio) == 0) {
		ERR_clear_error();
		key = d2i_PrivateKey_bio(bio, NULL);
	}
	BIO_free(bio);
	return key;
}

static int certificate_is_current(X509 *cert)
{
	return X509_cmp_current_time(X509_get0_notBefore(cert)) < 0 &&
	       X509_cmp_current_time(X509_get0_notAfter(cert)) > 0;
}

static X509 *check_signer(const char *config, const char *name, toml_datum_t signer)
{
	toml_datum_t env;
	const char *password = NULL;
	X509 *cert;
	EVP_PKEY *key;
	int match;

	if (!validate_table(signer, signer_settings, name))
		return NULL;

	env = toml_get(signer, "passphrase_env");
	if (env.type == TOML_STRING) {
		password = getenv(env.u.s);
		if (!password || !*password) {
			diagnostic(name, "passphrase_env", "environment variable is empty or unset");
			return NULL;
		}
	}
	cert = read_certificate(open_relative(config, toml_get(signer, "certificate").u.s));
	if (!cert) {
		diagnostic(name, "certificate", "cannot read a PEM or DER certificate");
		return NULL;
	}
	if (!certificate_is_current(cert)) {
		diagnostic(name, "certificate", "certificate is outside its validity period");
		goto fail;
	}

	key = read_private_key(open_relative(config, toml_get(signer, "private_key").u.s), password);
	if (!key) {
		diagnostic(name, "private_key", "cannot load the private key");
		goto fail;
	}
	if (!EVP_PKEY_can_sign(key)) {
		EVP_PKEY_free(key);
		diagnostic(name, "private_key", "key does not support signing");
		goto fail;
	}
	match = X509_check_private_key(cert, key);
	EVP_PKEY_free(key);
	if (match != 1) {
		diagnostic(name, "private_key", "private key does not match the signer certificate");
		goto fail;
	}

	const char *references[] = {"issuer_certificate", "additional_certificates", NULL};
	for (int i = 0; references[i]; i++) {
		toml_datum_t path = toml_get(signer, references[i]);
		if (path.type == TOML_STRING) {
			X509 *extra = read_certificate(open_relative(config, path.u.s));
			if (!extra) {
				diagnostic(name, references[i], "cannot read a PEM or DER certificate");
				goto fail;
			}
			X509_free(extra);
		}
	}
	return cert;

fail:
	X509_free(cert);
	return NULL;
}

static int check_crl(const char *config, const char *name, const char *path, X509 *issuer)
{
	BIO *bio;
	X509_CRL *crl;
	int valid;

	if (strstr(path, "://"))
		return diagnostic(name, "crl", "the checker requires a local CRL file");
	bio = open_relative(config, path);
	if (!bio)
		return diagnostic(name, "crl", "cannot open CRL file");
	crl = PEM_read_bio_X509_CRL(bio, NULL, key_password, NULL);
	if (!crl && BIO_reset(bio) == 0) {
		ERR_clear_error();
		crl = d2i_X509_CRL_bio(bio, NULL);
	}
	BIO_free(bio);
	if (!crl)
		return diagnostic(name, "crl", "cannot read a PEM or DER CRL");

	const ASN1_TIME *last = X509_CRL_get0_lastUpdate(crl);
	const ASN1_TIME *next = X509_CRL_get0_nextUpdate(crl);
	EVP_PKEY *key = X509_get0_pubkey(issuer);
	uint32_t usage = X509_get_key_usage(issuer);
	if (X509_NAME_cmp(X509_CRL_get_issuer(crl), X509_get_subject_name(issuer)) != 0 ||
	    !(usage & KU_CRL_SIGN) || !key || X509_CRL_verify(crl, key) != 1)
		valid = diagnostic(name, "crl", "issuer or CRL signature verification failed");
	else if (!last || !next ||
		 X509_cmp_current_time(last) >= 0 || X509_cmp_current_time(next) <= 0)
		valid = diagnostic(name, "crl", "CRL is outside its validity period or has no nextUpdate");
	else
		valid = 1;
	X509_CRL_free(crl);
	return valid;
}

static int signer_is_authorized(X509 *issuer, X509 *signer)
{
	EVP_PKEY *key;
	uint32_t usage = X509_get_key_usage(signer);

	if (!(usage & KU_DIGITAL_SIGNATURE))
		return 0;
	if (X509_cmp(issuer, signer) == 0)
		return 1;
	key = X509_get0_pubkey(issuer);
	return (X509_get_extended_key_usage(signer) & XKU_OCSP_SIGN) &&
	       (X509_get_extension_flags(signer) & EXFLAG_XKUSAGE) &&
	       X509_check_issued(issuer, signer) == X509_V_OK &&
	       key && X509_verify(signer, key) == 1;
}

static int check_issuer(const char *config, const char *name, toml_datum_t entry,
			toml_datum_t signers, X509 *const *certificates)
{
	toml_datum_t path, pem;
	const char *signer;
	X509 *issuer;
	int valid = 0;
	int i;

	if (!validate_table(entry, issuer_settings, name))
		return 0;

	path = toml_get(entry, "certificate");
	pem = toml_get(entry, "certificate_pem");
	if ((path.type == TOML_STRING) == (pem.type == TOML_STRING))
		return diagnostic(name, "certificate", "set exactly one of certificate and certificate_pem");

	signer = toml_get(entry, "signer").u.s;
	for (i = 0; i < signers.u.tab.size; i++) {
		if (strcmp(signer, signers.u.tab.key[i]) == 0)
			break;
	}
	if (i == signers.u.tab.size)
		return diagnostic(name, "signer", "unknown signer");

	issuer = read_certificate(path.type == TOML_STRING ? open_relative(config, path.u.s) :
				  BIO_new_mem_buf(pem.u.str.ptr, pem.u.str.len));
	if (!issuer)
		return diagnostic(name, "certificate", "cannot read the issuer certificate");
	if (!X509_check_ca(issuer))
		diagnostic(name, "certificate", "certificate is not a CA");
	else if (!signer_is_authorized(issuer, certificates[i]))
		diagnostic(name, "signer", "signer is not authorized by this CA");
	else
		valid = check_crl(config, name, toml_get(entry, "crl").u.s, issuer);
	X509_free(issuer);
	return valid;
}

static int validate_list(toml_datum_t table, const char *name)
{
	if (!table.u.tab.size)
		return diagnostic(name, "table", "at least one entry is required");

	for (int i = 0; i < table.u.tab.size; i++) {
		const char *id = table.u.tab.key[i];
		if (!*id || strlen(id) != (size_t)table.u.tab.len[i])
			return diagnostic(name, "entry", "expected a nonempty name without NUL");
		if (table.u.tab.value[i].type != TOML_TABLE)
			return diagnostic(name, id, "expected a table");
	}
	return 1;
}

static int check_listen(const char *listen)
{
	const char *sep = strrchr(listen, ':');
	char *end;
	long port;

	if (!sep || sep == listen || !isdigit((unsigned char)sep[1]))
		return 0;
	port = strtol(sep + 1, &end, 10);
	if (*end || port < 1 || port > 65535)
		return 0;
	if (*listen == '[')
		return sep - listen > 2 && sep[-1] == ']' &&
		       strcspn(listen, " \t\n\r/") >= (size_t)(sep - listen);
	return strcspn(listen, ": \t\n\r/[]") == (size_t)(sep - listen);
}

static int validate_settings(toml_datum_t root)
{
	toml_datum_t server = toml_get(root, "server");
	toml_datum_t response = toml_get(root, "response");
	toml_datum_t revocation = toml_get(root, "revocation");
	toml_datum_t value;

	if (!validate_table(server, server_settings, "server") ||
	    !validate_table(response, response_settings, "response") ||
	    !validate_table(revocation, revocation_settings, "revocation"))
		return 0;
	if (!check_listen(toml_get(server, "listen").u.s))
		return diagnostic("server", "listen", "expected host:port or [IPv6]:port");
	value = toml_get(server, "http_version");
	if (value.type == TOML_STRING && strcmp(value.u.s, "1.0") && strcmp(value.u.s, "1.1"))
		return diagnostic("server", "http_version", "expected 1.0 or 1.1");
	value = toml_get(response, "responder_id");
	if (value.type == TOML_STRING && strcmp(value.u.s, "name") && strcmp(value.u.s, "keyid"))
		return diagnostic("response", "responder_id", "expected name or keyid");

	const char *digests[] = {"additional_certid_digest", "signature_digest", NULL};
	for (int i = 0; digests[i]; i++) {
		value = toml_get(response, digests[i]);
		if (value.type == TOML_STRING) {
			EVP_MD *digest = EVP_MD_fetch(NULL, value.u.s, NULL);
			int supported = digest && !(EVP_MD_get_flags(digest) & EVP_MD_FLAG_XOF);
			EVP_MD_free(digest);
			if (!supported)
				return diagnostic("response", digests[i], "digest is unavailable or variable length");
		}
	}
	return 1;
}

static int check_config(const char *filename, toml_datum_t root)
{
	toml_datum_t signers, issuers;
	X509 **certificates;
	int valid = 0;

	if (!validate_table(root, root_settings, "config") || !validate_settings(root))
		return 1;

	signers = toml_get(root, "signers");
	issuers = toml_get(root, "issuers");
	if (!validate_list(signers, "signers") || !validate_list(issuers, "issuers"))
		return 1;

	certificates = calloc((size_t)signers.u.tab.size, sizeof(*certificates));
	if (!certificates) {
		fputs("ocspd: cannot allocate signer list\n", stderr);
		return 1;
	}
	for (int i = 0; i < signers.u.tab.size; i++) {
		certificates[i] = check_signer(filename, signers.u.tab.key[i], signers.u.tab.value[i]);
		if (!certificates[i])
			goto done;
	}

	for (int i = 0; i < issuers.u.tab.size; i++) {
		if (!check_issuer(filename, issuers.u.tab.key[i], issuers.u.tab.value[i],
				  signers, certificates))
			goto done;
	}

	printf("Configuration OK (%d signer(s), %d issuer(s))\n", signers.u.tab.size, issuers.u.tab.size);
	valid = 1;

done:
	for (int i = 0; i < signers.u.tab.size; i++)
		X509_free(certificates[i]);
	free(certificates);
	return valid ? 0 : 1;
}

int ocspd_check_config(const char *filename)
{
	toml_result_t parsed = toml_parse_file_ex(filename);
	int status;

	if (parsed.ok)
		status = check_config(filename, parsed.toptab);
	else {
		fprintf(stderr, "%s: %s\n", filename, parsed.errmsg);
		status = 1;
	}
	toml_free(parsed);
	ERR_clear_error();
	return status;
}
