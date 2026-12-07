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
	{"default_signer", TOML_STRING, 0, 0},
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

struct signer_material {
	X509 *certificate;
	X509 *issuer;
	EVP_PKEY *key;
};

static int load_signer(const char *config, const char *name, toml_datum_t signer,
		       struct signer_material *material)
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
		X509 *extra = read_certificate(open_relative(config, path.u.s));
		if (!extra)
			return diagnostic(name, "additional_certificates", "cannot read a PEM or DER certificate");
		X509_free(extra);
	}
	return 1;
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

static int lookup_signer(toml_datum_t signers, const char *name)
{
	for (int i = 0; i < signers.u.tab.size; i++) {
		if (strcmp(name, signers.u.tab.key[i]) == 0)
			return i;
	}
	return -1;
}

static X509 *load_issuer(const char *config, const char *name, toml_datum_t entry,
			 toml_datum_t signers, const struct signer_material *materials,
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

static PKI_X509_CERT *retain_certificate(X509 *certificate)
{
	PKI_X509_CERT *wrapped;

	if (!certificate || X509_up_ref(certificate) != 1)
		return NULL;
	wrapped = PKI_X509_new_value(PKI_DATATYPE_X509_CERT, certificate, NULL);
	if (!wrapped) X509_free(certificate);
	return wrapped;
}

static PKI_TOKEN *software_token(const char *config, toml_datum_t entry,
				const struct signer_material *material)
{
	PKI_TOKEN *token = PKI_TOKEN_new_null();
	PKI_X509_KEYPAIR *key;
	toml_datum_t bundle;

	if (!token) return NULL;
	token->cert = retain_certificate(material->certificate);
	if (!token->cert) goto fail;

	if (material->issuer) {
		token->cacert = retain_certificate(material->issuer);
		if (!token->cacert) goto fail;
	}

	if (EVP_PKEY_up_ref(material->key) != 1) goto fail;
	key = PKI_X509_new_value(PKI_DATATYPE_X509_KEYPAIR, material->key, NULL);
	if (!key) {
		EVP_PKEY_free(material->key);
		goto fail;
	}
	if (PKI_TOKEN_set_keypair(token, key) != PKI_OK) {
		PKI_X509_KEYPAIR_free(key);
		goto fail;
	}

	bundle = toml_get(entry, "additional_certificates");
	if (bundle.type == TOML_STRING) {
		char *path = config_path(config, bundle.u.s);
		PKI_X509_CERT_STACK *certs = path ? PKI_X509_CERT_STACK_get(
			path, PKI_DATA_FORMAT_UNKNOWN, NULL, NULL) : NULL;

		free(path);
		if (!certs) goto fail;
		PKI_STACK_X509_CERT_free_all(token->otherCerts);
		token->otherCerts = certs;
	}

	return token;

fail:
	PKI_TOKEN_free(token);
	return NULL;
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

static int apply_settings(OCSPD_CONFIG *conf, toml_datum_t root)
{
	toml_datum_t server = toml_get(root, "server");
	toml_datum_t response = toml_get(root, "response");
	toml_datum_t revocation = toml_get(root, "revocation");
	toml_datum_t value;
	char *address;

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
	if (value.type == TOML_STRING) {
		char *version = strdup(value.u.s);
		if (!version) return 0;
		free(conf->http_proto);
		conf->http_proto = version;
	}

	value = toml_get(server, "listen");
	size_t address_size = strlen(value.u.s) + sizeof("http://");
	address = malloc(address_size);
	if (!address) return 0;
	snprintf(address, address_size, "http://%s", value.u.s);
	conf->bindUrl = URL_new(address);
	free(address);
	if (!conf->bindUrl)
		return diagnostic("server", "listen", "cannot configure listen address");

	conf->max_req_size = integer_setting(response, "max_request_bytes", 0);
	conf->response_validity_seconds = integer_setting(response, "validity_seconds", 0);
	conf->add_signer_cert = boolean_setting(response, "include_signer_cert", 0);
	conf->add_issuer_cert = boolean_setting(response, "include_issuer_cert", 0);
	value = toml_get(response, "responder_id");
	if (value.type == TOML_STRING && strcmp(value.u.s, "name") == 0)
		conf->responder_id_type = PKI_X509_OCSP_RESPID_TYPE_BY_NAME;

	value = toml_get(response, "additional_certid_digest");
	if (value.type == TOML_STRING)
		conf->digest = (PKI_DIGEST_ALG *)EVP_get_digestbyname(value.u.s);
	value = toml_get(response, "signature_digest");
	if (value.type == TOML_STRING)
		conf->sigDigest = (PKI_DIGEST_ALG *)EVP_get_digestbyname(value.u.s);

	conf->crl_auto_reload = integer_setting(revocation, "reload_interval_seconds",
						conf->crl_auto_reload);
	conf->crl_check_validity = integer_setting(revocation, "validity_check_interval_seconds",
						  conf->crl_check_validity);
	conf->crl_reload_expired = boolean_setting(revocation, "reload_expired",
						   conf->crl_reload_expired);
	return 1;
}

static int add_issuer(OCSPD_CONFIG *conf, const char *name, toml_datum_t entry,
		      X509 *issuer, PKI_TOKEN *token)
{
	CA_LIST_ENTRY *ca = CA_LIST_ENTRY_new();
	const char *source = toml_get(entry, "crl").u.s;
	char *crl;

	if (!ca) return 0;

	ca->ca_id = strdup(name);
	ca->ca_cert = retain_certificate(issuer);
	ca->issuer_ids = ca_issuer_ids_new(ca->ca_cert, conf->digest);
	ca->token = token;
	ca->token_borrowed = 1;
	ca->compromised = boolean_setting(entry, "compromised", 0);
	ca->add_signer_cert = boolean_setting(entry, "include_signer_cert", 0);
	ca->add_issuer_cert = boolean_setting(entry, "include_issuer_cert", 0);

	if (strncmp(source, "http://", 7) == 0 || strncmp(source, "https://", 8) == 0)
		crl = strdup(source);
	else if (!strstr(source, "://"))
		crl = config_path(conf->cnf_filename, source);
	else
		crl = NULL;
	ca->crl_url = crl ? URL_new(crl) : NULL;
	free(crl);

	if (!ca->ca_id || !ca->ca_cert || !ca->issuer_ids || !ca->crl_url) {
		CA_LIST_ENTRY_free(ca);
		return diagnostic(name, "issuer", "cannot configure issuer certificate or CRL source");
	}
	if (!token->cacert) {
		token->cacert = retain_certificate(issuer);
		if (!token->cacert) {
			CA_LIST_ENTRY_free(ca);
			return 0;
		}
	}
	if (PKI_STACK_push(conf->ca_list, ca) <= 0) {
		CA_LIST_ENTRY_free(ca);
		return 0;
	}

	/* A missing or invalid CRL must allow recovery by reloading it. */
	if (ocspd_load_ca_crl(ca, conf) != PKI_OK)
		PKI_log_err("No verified CRL available at startup [CA: %s]", ca->ca_id);
	return 1;
}

static void free_startup_config(OCSPD_CONFIG *conf)
{
	if (!conf) return;
	if (conf->ca_list) PKI_STACK_free_all(conf->ca_list);
	if (conf->loaded_signers) PKI_STACK_TOKEN_free_all(conf->loaded_signers);
	if (conf->bindUrl) URL_free(conf->bindUrl);
	free(conf->cnf_filename);
	free(conf->pidfile);
	free(conf->user);
	free(conf->group);
	free(conf->chroot_dir);
	free(conf->http_proto);

	for (size_t i = 0; i < sizeof(conf->mutexes) / sizeof(*conf->mutexes); i++)
		PKI_MUTEX_destroy(&conf->mutexes[i]);
	for (size_t i = 0; i < sizeof(conf->condVars) / sizeof(*conf->condVars); i++)
		PKI_COND_destroy(&conf->condVars[i]);
	PKI_RWLOCK_destroy(&conf->crl_lock);
	free(conf);
}

static int load_configuration(const char *filename, toml_datum_t root, OCSPD_CONFIG *conf)
{
	toml_datum_t signers, issuers, default_signer;
	struct signer_material *materials;
	int default_index;
	int valid = 0;

	signers = toml_get(root, "signers");
	issuers = toml_get(root, "issuers");
	if (!validate_list(signers, "signers") || !validate_list(issuers, "issuers"))
		return 0;
	default_signer = toml_get(toml_get(root, "server"), "default_signer");
	if (default_signer.type == TOML_UNKNOWN && signers.u.tab.size > 1)
		return diagnostic("server", "default_signer", "required when there is more than one signer");
	default_index = default_signer.type == TOML_STRING ? lookup_signer(signers, default_signer.u.s) : 0;
	if (default_index < 0)
		return diagnostic("server", "default_signer", "unknown signer");

	materials = calloc((size_t)signers.u.tab.size, sizeof(*materials));
	if (!materials)
		return diagnostic(filename, "signers", "cannot allocate signer list");

	for (int i = 0; i < signers.u.tab.size; i++) {
		const char *name = signers.u.tab.key[i];
		const toml_datum_t entry = signers.u.tab.value[i];
		if (!load_signer(filename, name, entry, &materials[i]))
			goto done;

		if (conf) {
			PKI_TOKEN *token = software_token(filename, entry, &materials[i]);
			if (!token || PKI_STACK_TOKEN_push(conf->loaded_signers, token) <= 0) {
				if (token) PKI_TOKEN_free(token);
				diagnostic(name, "signer", "cannot initialize software signer");
				goto done;
			}
			if (i == default_index) conf->token = token;
		}
	}

	for (int i = 0; i < issuers.u.tab.size; i++) {
		const char *name = issuers.u.tab.key[i];
		const toml_datum_t entry = issuers.u.tab.value[i];
		int signer_index;
		X509 *issuer = load_issuer(filename, name, entry, signers, materials, &signer_index);
		if (!issuer) goto done;

		int accepted;
		if (conf) {
			PKI_TOKEN *token = PKI_STACK_TOKEN_get_num(conf->loaded_signers, signer_index);
			accepted = add_issuer(conf, name, entry, issuer, token);
		} else {
			accepted = check_crl(filename, name, toml_get(entry, "crl").u.s, issuer);
		}
		X509_free(issuer);
		if (!accepted) goto done;
	}

	if (!conf)
		printf("Configuration OK (%d signer(s), %d issuer(s))\n", signers.u.tab.size, issuers.u.tab.size);
	valid = 1;

done:
	for (int i = 0; i < signers.u.tab.size; i++) {
		X509_free(materials[i].certificate);
		X509_free(materials[i].issuer);
		EVP_PKEY_free(materials[i].key);
	}
	free(materials);
	return valid;
}

static int read_configuration(const char *filename, OCSPD_CONFIG *conf)
{
	toml_result_t parsed = toml_parse_file_ex(filename);
	int valid = 0;

	if (parsed.ok) {
		if (validate_table(parsed.toptab, root_settings, "config") &&
		    validate_settings(parsed.toptab) && (!conf || apply_settings(conf, parsed.toptab)))
			valid = load_configuration(filename, parsed.toptab, conf);
	} else {
		fprintf(stderr, "%s: %s\n", filename, parsed.errmsg);
	}
	toml_free(parsed);
	ERR_clear_error();
	return valid;
}

int ocspd_check_config(const char *filename)
{
	return read_configuration(filename, NULL) ? 0 : 1;
}

OCSPD_CONFIG *ocspd_load_toml_config(const char *filename)
{
	OCSPD_CONFIG *conf = ocspd_config_new(filename);
	if (!conf) return NULL;

	conf->loaded_signers = PKI_STACK_TOKEN_new();
	conf->ca_list = PKI_STACK_new((void (*)(void *))CA_LIST_ENTRY_free);
	if (!conf->loaded_signers || !conf->ca_list || !read_configuration(filename, conf)) {
		free_startup_config(conf);
		return NULL;
	}

	PKI_log(PKI_LOG_INFO, "Loaded TOML configuration [%s]", filename);
	return conf;
}
