#include "general.h"
#include "config_toml.h"
#include "tomlc17.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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
	{"trusted_proxies", TOML_ARRAY, 0, 0},
	{"default_signer", TOML_STRING, 0, 0},
	{"max_connections", TOML_INT64, 0, 1},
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
	{"profile", TOML_STRING, 0, 0},
	{"max_certids", TOML_INT64, 0, 1},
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

static char *config_path(const char *config, const char *path)
{
	const char *last_slash = strrchr(config, '/');
	size_t dirlen = last_slash ? (size_t)(last_slash - config) + 1 : 0;
	char *cwd = NULL;
	char *resolved;
	size_t cwdlen = 0;

	if (*path == '/') return strdup(path);
	if (*config != '/') {
		cwd = getcwd(NULL, 0);
		if (!cwd) return NULL;
		cwdlen = strlen(cwd);
	}

	resolved = malloc(cwdlen + (cwd != NULL) + dirlen + strlen(path) + 1);
	if (resolved) {
		char *end = resolved;
		if (cwd) {
			memcpy(end, cwd, cwdlen);
			end += cwdlen;
			*end++ = '/';
		}
		memcpy(end, config, dirlen);
		strcpy(end + dirlen, path);
	}
	free(cwd);
	return resolved;
}

static BIO *open_relative(const char *config, const char *path)
{
	char *resolved = config_path(config, path);
	BIO *bio = resolved ? BIO_new_file(resolved, "rb") : NULL;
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

static STACK_OF(X509) *read_certificate_chain(BIO *input)
{
	STACK_OF(X509) *chain;
	STACK_OF(X509_INFO) *pem;

	if (!input) return NULL;
	chain = sk_X509_new_null();
	if (!chain) {
		BIO_free(input);
		return NULL;
	}

	pem = PEM_X509_INFO_read_bio(input, NULL, key_password, NULL);
	if (pem && sk_X509_INFO_num(pem) > 0) {
		for (int i = 0; i < sk_X509_INFO_num(pem); i++) {
			X509_INFO *info = sk_X509_INFO_value(pem, i);

			if (!info->x509 || info->x_pkey || info->crl ||
			    !sk_X509_push(chain, info->x509)) {
				sk_X509_pop_free(chain, X509_free);
				chain = NULL;
				break;
			}
			info->x509 = NULL;
		}
		BIO_free(input);
	} else if (BIO_reset(input) > -1) {
		X509 *cert = read_certificate(input);
		if (!cert || !sk_X509_push(chain, cert)) {
			X509_free(cert);
			sk_X509_free(chain);
			chain = NULL;
		}
	} else {
		BIO_free(input);
		sk_X509_free(chain);
		chain = NULL;
	}
	sk_X509_INFO_pop_free(pem, X509_INFO_free);
	ERR_clear_error();
	return chain;
}

static int load_signer(const char *config, const char *name, toml_datum_t signer,
		       struct ocspd_signer *material)
{
	const char *password = NULL;
	toml_datum_t env, path;

	if (!validate_table(signer, signer_settings, name))
		return 0;

	env = toml_get(signer, "passphrase_env");
	if (env.type == TOML_STRING) {
		password = getenv(env.u.s);
		if (!password || !*password)
			return diagnostic(name, "passphrase_env", "environment variable is empty or unset");
	}

	path = toml_get(signer, "certificate");
	material->certificate = read_certificate(open_relative(config, path.u.s));
	if (!material->certificate)
		return diagnostic(name, "certificate", "cannot read a PEM or DER certificate");
	if (!certificate_is_current(material->certificate))
		return diagnostic(name, "certificate", "certificate is outside its validity period");

	path = toml_get(signer, "private_key");
	material->key = read_private_key(open_relative(config, path.u.s), password);
	if (!material->key)
		return diagnostic(name, "private_key", "cannot load the private key");
	if (!EVP_PKEY_can_sign(material->key))
		return diagnostic(name, "private_key", "key does not support signing");
	if (X509_check_private_key(material->certificate, material->key) != 1)
		return diagnostic(name, "private_key", "private key does not match the signer certificate");

	path = toml_get(signer, "issuer_certificate");
	if (path.type == TOML_STRING) {
		material->issuer = read_certificate(open_relative(config, path.u.s));
		if (!material->issuer)
			return diagnostic(name, "issuer_certificate", "cannot read a PEM or DER certificate");
	}

	path = toml_get(signer, "additional_certificates");
	if (path.type == TOML_STRING) {
		material->chain = read_certificate_chain(open_relative(config, path.u.s));
		if (!material->chain)
			return diagnostic(name, "additional_certificates", "cannot read a PEM or DER certificate chain");
	}
	return 1;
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

static int lookup_signer(toml_datum_t signers, const char *name)
{
	for (int i = 0; i < signers.u.tab.size; i++) {
		if (strcmp(name, signers.u.tab.key[i]) == 0)
			return i;
	}
	return -1;
}

static X509 *load_issuer(const char *config, const char *name, toml_datum_t entry,
			 toml_datum_t signers, const struct ocspd_signer *materials,
			 int *signer_index)
{
	toml_datum_t path, pem;
	X509 *issuer;

	if (!validate_table(entry, issuer_settings, name))
		return NULL;

	path = toml_get(entry, "certificate");
	pem = toml_get(entry, "certificate_pem");
	if ((path.type == TOML_STRING) == (pem.type == TOML_STRING)) {
		diagnostic(name, "certificate", "set exactly one of certificate and certificate_pem");
		return NULL;
	}

	*signer_index = lookup_signer(signers, toml_get(entry, "signer").u.s);
	if (*signer_index < 0) {
		diagnostic(name, "signer", "unknown signer");
		return NULL;
	}

	issuer = read_certificate(path.type == TOML_STRING ? open_relative(config, path.u.s) :
				  BIO_new_mem_buf(pem.u.str.ptr, pem.u.str.len));
	if (!issuer) {
		diagnostic(name, "certificate", "cannot read the issuer certificate");
		return NULL;
	}
	if (!X509_check_ca(issuer))
		diagnostic(name, "certificate", "certificate is not a CA");
	else if (!signer_is_authorized(issuer, materials[*signer_index].certificate))
		diagnostic(name, "signer", "signer is not authorized by this CA");
	else
		return issuer;
	X509_free(issuer);
	return NULL;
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
	value = toml_get(response, "profile");
	if (value.type == TOML_STRING && strcmp(value.u.s, "rfc9919") != 0 &&
	    strcmp(value.u.s, "legacy") != 0)
		return diagnostic("response", "profile", "expected rfc9919 or legacy");

	value = toml_get(response, "responder_id");
	if (value.type == TOML_STRING && strcmp(value.u.s, "name") && strcmp(value.u.s, "keyid"))
		return diagnostic("response", "responder_id", "expected name or keyid");

	const char *digests[] = {"additional_certid_digest", "signature_digest", NULL};
	for (int i = 0; digests[i]; i++) {
		value = toml_get(response, digests[i]);
		if (value.type == TOML_STRING) {
			EVP_MD *digest = EVP_MD_fetch(NULL, value.u.s, NULL);
			int supported = digest && EVP_get_digestbyname(value.u.s) &&
					!(EVP_MD_get_flags(digest) & EVP_MD_FLAG_XOF);
			EVP_MD_free(digest);
			if (!supported)
				return diagnostic("response", digests[i], "digest is unavailable or variable length");
		}
	}
	return 1;
}

static int integer_setting(toml_datum_t table, const char *key, int fallback)
{
	toml_datum_t value = toml_get(table, key);
	return value.type == TOML_INT64 ? (int)value.u.int64 : fallback;
}

static int boolean_setting(toml_datum_t table, const char *key, int fallback)
{
	toml_datum_t value = toml_get(table, key);
	return value.type == TOML_BOOLEAN ? value.u.boolean : fallback;
}

static int string_setting(toml_datum_t table, const char *key, char **dest,
			  const char *relative_to)
{
	toml_datum_t value = toml_get(table, key);
	if (value.type != TOML_STRING) return 1;
	*dest = relative_to ? config_path(relative_to, value.u.s) : strdup(value.u.s);
	return *dest != NULL;
}

static int load_trusted_proxies(OCSPD_CONFIG *conf, toml_datum_t proxies)
{
	if (proxies.type != TOML_ARRAY || !proxies.u.arr.size) return 1;
	conf->trusted_proxy_count = (size_t)proxies.u.arr.size;
	conf->trusted_proxies = calloc(conf->trusted_proxy_count, sizeof(*conf->trusted_proxies));
	if (!conf->trusted_proxies)
		return diagnostic("server", "trusted_proxies", "cannot allocate proxy addresses");

	for (size_t i = 0; i < conf->trusted_proxy_count; i++) {
		toml_datum_t address = proxies.u.arr.elem[i];

		if (address.type != TOML_STRING || strlen(address.u.str.ptr) != (size_t)address.u.str.len ||
		    !ocspd_parse_ip(address.u.str.ptr, &conf->trusted_proxies[i]))
			return diagnostic("server", "trusted_proxies", "expected IPv4 or IPv6 literals");
	}
	return 1;
}

static int apply_settings(OCSPD_CONFIG *conf, toml_datum_t root)
{
	toml_datum_t server = toml_get(root, "server");
	toml_datum_t response = toml_get(root, "response");
	toml_datum_t revocation = toml_get(root, "revocation");
	toml_datum_t value;
	const char *separator, *host;

	conf->max_connections = integer_setting(server, "max_connections", 128);
	conf->nthreads = integer_setting(server, "threads", conf->nthreads);
	conf->max_timeout_secs = (unsigned int)integer_setting(
		server, "timeout_seconds", (int)conf->max_timeout_secs);
	if (!string_setting(server, "user", &conf->user, NULL) ||
	    !string_setting(server, "group", &conf->group, NULL) ||
	    !string_setting(server, "pid_file", &conf->pidfile, conf->cnf_filename) ||
	    !string_setting(server, "chroot", &conf->chroot_dir, conf->cnf_filename))
		return 0;
	if (!conf->user) conf->user = strdup(OCSPD_CONFIGURED_USER);
	if (!conf->group) conf->group = strdup(OCSPD_CONFIGURED_GROUP);
	if (!conf->user || !conf->group) return 0;

	value = toml_get(server, "http_version");
	conf->http_version = value.type == TOML_STRING && strcmp(value.u.s, "1.1") == 0 ? "1.1" : "1.0";

	host = toml_get(server, "listen").u.s;
	separator = strrchr(host, ':');
	if (*host == '[') {
		conf->listen_host = strndup(host + 1, (size_t)(separator - host - 2));
	} else {
		conf->listen_host = strndup(host, (size_t)(separator - host));
	}
	conf->listen_port = strdup(separator + 1);
	if (!conf->listen_host || !conf->listen_port) return 0;
	if (!load_trusted_proxies(conf, toml_get(server, "trusted_proxies"))) return 0;

	conf->max_certids = integer_setting(response, "max_certids", 16);
	conf->max_req_size = (size_t)integer_setting(response, "max_request_bytes", OCSPD_DEFAULT_MAX_REQUEST);
	value = toml_get(response, "profile");
	conf->rfc9919 = value.type == TOML_UNKNOWN || strcmp(value.u.s, "legacy") != 0;
	conf->response_validity_seconds = integer_setting(response, "validity_seconds",
							  conf->rfc9919 ? 300 : 0);
	conf->add_issuer_cert = boolean_setting(response, "include_issuer_cert", 0);
	value = toml_get(response, "responder_id");
	if (value.type == TOML_STRING && strcmp(value.u.s, "name") == 0)
		conf->responder_id_by_key = 0;
	if (conf->rfc9919 && !conf->responder_id_by_key)
		return diagnostic("response", "responder_id", "rfc9919 requires keyid");
	if (conf->rfc9919 && !conf->response_validity_seconds)
		return diagnostic("response", "validity_seconds", "rfc9919 requires a positive validity");

	value = toml_get(response, "additional_certid_digest");
	if (value.type == TOML_STRING)
		conf->digest = EVP_get_digestbyname(value.u.s);
	value = toml_get(response, "signature_digest");
	if (value.type == TOML_STRING)
		conf->sigDigest = EVP_get_digestbyname(value.u.s);

	conf->crl_auto_reload = integer_setting(revocation, "reload_interval_seconds",
						conf->crl_auto_reload);
	conf->crl_check_validity = integer_setting(revocation, "validity_check_interval_seconds",
						  conf->crl_check_validity);
	conf->crl_reload_expired = boolean_setting(revocation, "reload_expired",
						   conf->crl_reload_expired);
	return 1;
}

static STACK_OF(OCSP_CERTID) *issuer_ids_new(X509 *certificate, const EVP_MD *configured_digest)
{
	const EVP_MD *digests[] = { EVP_sha1(), EVP_sha256(), EVP_sha384(), EVP_sha512(), NULL };
	size_t count = sizeof(digests) / sizeof(*digests) - 1;
	STACK_OF(OCSP_CERTID) *ids = sk_OCSP_CERTID_new_null();

	if (!ids) return NULL;
	if (configured_digest) {
		size_t i = 0;

		while (i < count && EVP_MD_type(digests[i]) != EVP_MD_type(configured_digest)) i++;
		if (i == count) digests[count++] = configured_digest;
	}

	for (size_t i = 0; i < count; i++) {
		OCSP_CERTID *id = OCSP_cert_to_id(digests[i], NULL, certificate);

		if (!id || !sk_OCSP_CERTID_push(ids, id)) {
			OCSP_CERTID_free(id);
			sk_OCSP_CERTID_pop_free(ids, OCSP_CERTID_free);
			return NULL;
		}
	}
	return ids;
}

static int check_crl(const CA_LIST_ENTRY *issuer, unsigned int timeout)
{
	X509_CRL *crl;
	const char *error;

	if (strstr(issuer->crl_source, "://"))
		return diagnostic(issuer->ca_id, "crl", "the checker requires a local CRL file");
	crl = ocspd_read_crl(issuer->crl_source, timeout);
	if (!crl)
		return diagnostic(issuer->ca_id, "crl", "cannot open CRL file or decode its contents");
	error = ocspd_validate_crl(crl, issuer->ca_cert);
	X509 *signer = issuer->signer->certificate;
	if (!error && X509_cmp(issuer->ca_cert, signer) != 0 &&
	    X509_CRL_get0_by_serial(crl, NULL, X509_get0_serialNumber(signer)) != 0)
		error = "delegated OCSP signer revoked";
	X509_CRL_free(crl);
	return error ? diagnostic(issuer->ca_id, "crl", error) : 1;
}

static char *crl_source(const char *config, const char *source)
{
	if (!strstr(source, "://")) return config_path(config, source);
	if ((strncmp(source, "http://", 7) && strncmp(source, "https://", 8)) ||
	    strpbrk(source, "\r\n\t "))
		return NULL;
	return strdup(source);
}

static int load_configuration(toml_datum_t root, OCSPD_CONFIG *conf, int check_only)
{
	toml_datum_t signers = toml_get(root, "signers");
	toml_datum_t issuers = toml_get(root, "issuers");
	toml_datum_t selection = toml_get(toml_get(root, "server"), "default_signer");
	int default_index;

	if (!validate_list(signers, "signers") || !validate_list(issuers, "issuers"))
		return 0;
	if (selection.type == TOML_UNKNOWN && signers.u.tab.size > 1)
		return diagnostic("server", "default_signer", "required when there is more than one signer");
	default_index = selection.type == TOML_STRING ? lookup_signer(signers, selection.u.s) : 0;
	if (default_index < 0)
		return diagnostic("server", "default_signer", "unknown signer");

	conf->signers = calloc((size_t)signers.u.tab.size, sizeof(*conf->signers));
	conf->issuers = calloc((size_t)issuers.u.tab.size, sizeof(*conf->issuers));
	if (!conf->signers || !conf->issuers)
		return diagnostic(conf->cnf_filename, "config", "cannot allocate signers or issuers");
	conf->signer_count = (size_t)signers.u.tab.size;
	conf->issuer_count = (size_t)issuers.u.tab.size;
	conf->default_signer = &conf->signers[default_index];

	for (size_t i = 0; i < conf->signer_count; i++) {
		if (!load_signer(conf->cnf_filename, signers.u.tab.key[i],
				 signers.u.tab.value[i], &conf->signers[i]))
			return 0;
	}

	for (size_t i = 0; i < conf->issuer_count; i++) {
		const char *name = issuers.u.tab.key[i];
		const toml_datum_t entry = issuers.u.tab.value[i];
		CA_LIST_ENTRY *ca = &conf->issuers[i];
		int signer_index;

		ca->ca_cert = load_issuer(conf->cnf_filename, name, entry, signers, conf->signers, &signer_index);
		if (!ca->ca_cert) return 0;
		ca->ca_id = strdup(name);
		ca->issuer_ids = issuer_ids_new(ca->ca_cert, conf->digest);
		ca->crl_source = crl_source(conf->cnf_filename, toml_get(entry, "crl").u.s);
		ca->signer = &conf->signers[signer_index];
		ca->compromised = boolean_setting(entry, "compromised", 0);
		ca->add_issuer_cert = boolean_setting(entry, "include_issuer_cert", 0);
		if (!ca->ca_id || !ca->issuer_ids || !ca->crl_source)
			return diagnostic(name, "issuer", "cannot configure issuer certificate or CRL source");
		if (!ca->signer->issuer) {
			if (!X509_up_ref(ca->ca_cert)) return 0;
			ca->signer->issuer = ca->ca_cert;
		}

		if (check_only) {
			if (!check_crl(ca, conf->max_timeout_secs)) return 0;
		} else if (!ocspd_load_ca_crl(ca, conf))
			ocspd_log_err("No verified CRL available at startup [CA: %s]", name);
	}
	return 1;
}

void ocspd_free_config(OCSPD_CONFIG *conf)
{
	if (!conf) return;
	for (size_t i = 0; i < conf->issuer_count; i++) {
		CA_LIST_ENTRY *ca = &conf->issuers[i];

		free(ca->ca_id);
		free(ca->crl_source);
		X509_free(ca->ca_cert);
		sk_OCSP_CERTID_pop_free(ca->issuer_ids, OCSP_CERTID_free);
		sk_X509_REVOKED_free(ca->crl_list);
		X509_CRL_free(ca->crl);
	}
	for (size_t i = 0; i < conf->signer_count; i++) {
		struct ocspd_signer *signer = &conf->signers[i];

		X509_free(signer->certificate);
		X509_free(signer->issuer);
		EVP_PKEY_free(signer->key);
		sk_X509_pop_free(signer->chain, X509_free);
	}
	free(conf->issuers);
	free(conf->signers);
	free(conf->cnf_filename);
	free(conf->pidfile);
	free(conf->user);
	free(conf->group);
	free(conf->chroot_dir);
	free(conf->listen_host);
	free(conf->listen_port);
	free(conf->trusted_proxies);
	pthread_rwlock_destroy(&conf->crl_lock);
	free(conf);
}

static OCSPD_CONFIG *read_configuration(const char *filename, int check_only)
{
	OCSPD_CONFIG *conf;
	toml_result_t parsed;
	int valid = 0;
	size_t length = strlen(filename);

	if (length >= 4 && strcmp(filename + length - 4, ".xml") == 0) {
		diagnostic(filename, "config", "convert XML to TOML with ocspd-xml-to-toml before starting OCSPD");
		return NULL;
	}
	conf = calloc(1, sizeof(*conf));
	if (!conf) return NULL;
	if (pthread_rwlock_init(&conf->crl_lock, NULL) != 0) {
		free(conf);
		return NULL;
	}
	conf->listenfd = -1;
	conf->cnf_filename = strdup(filename);
	conf->nthreads = 5;
	conf->max_timeout_secs = 5;
	conf->crl_auto_reload = 3600;
	conf->crl_check_validity = 600;
	conf->crl_reload_expired = 1;
	conf->responder_id_by_key = 1;
	if (!conf->cnf_filename) goto done;

	parsed = toml_parse_file_ex(filename);
	if (parsed.ok) {
		valid = validate_table(parsed.toptab, root_settings, "config") &&
			validate_settings(parsed.toptab) && apply_settings(conf, parsed.toptab) &&
			load_configuration(parsed.toptab, conf, check_only);
	} else {
		fprintf(stderr, "%s: %s\n", filename, parsed.errmsg);
	}
	toml_free(parsed);
	ERR_clear_error();

done:
	if (!valid) {
		ocspd_free_config(conf);
		return NULL;
	}
	return conf;
}

int ocspd_check_config(const char *filename)
{
	OCSPD_CONFIG *conf = read_configuration(filename, 1);

	if (!conf) return 1;
	printf("Configuration OK (%zu signer(s), %zu issuer(s))\n", conf->signer_count, conf->issuer_count);
	ocspd_free_config(conf);
	return 0;
}

OCSPD_CONFIG *ocspd_load_toml_config(const char *filename)
{
	OCSPD_CONFIG *conf = read_configuration(filename, 0);

	if (conf) ocspd_log(LOG_INFO, "Loaded TOML configuration [%s]", filename);
	return conf;
}
