#ifndef OCSPD_CONFIG_CHECK_H
#define OCSPD_CONFIG_CHECK_H

/* Returns zero if the TOML configuration and its local files pass validation. */
int ocspd_check_config(const char *filename);

#endif
