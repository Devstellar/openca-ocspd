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

/* Functions prototypes*/

#ifndef _OCSPD_CONFIGURATION
#define _OCSPD_CONFIGURATION

#include "general.h"

OCSPD_CONFIG * OCSPD_load_config(const char *configfile);
OCSPD_CONFIG *ocspd_load_toml_config(const char *filename);
OCSPD_CONFIG *ocspd_config_new(const char *filename);
STACK_OF(OCSP_CERTID) *ca_issuer_ids_new(const PKI_X509_CERT *certificate,
                                       const EVP_MD *configured_digest);

int OCSPD_build_ca_list ( OCSPD_CONFIG *handler,
				PKI_CONFIG_STACK *ca_conf_sk);

int ocspd_reload_all_ca ( OCSPD_CONFIG *conf );

int ocspd_load_ca_section ( OCSPD_CONFIG *conf, char *dbms_section );

CA_LIST_ENTRY * CA_LIST_ENTRY_new ( void );

void CA_LIST_ENTRY_free ( CA_LIST_ENTRY *ca );

CA_LIST_ENTRY * OCSPD_ca_entry_new ( OCSPD_CONFIG *handler,
				PKI_X509_CERT *x, PKI_CONFIG *cnf );

#endif
