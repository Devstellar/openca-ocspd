#ifndef OCSPD_CONFIG_TOML_H
#define OCSPD_CONFIG_TOML_H

#include "general.h"

int ocspd_check_config(const char *filename);
OCSPD_CONFIG *ocspd_load_toml_config(const char *filename);
void ocspd_free_config(OCSPD_CONFIG *conf);

#endif
