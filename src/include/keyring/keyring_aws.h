/*
 * AWS KMS based keyring provider
 */

#ifndef KEYRING_AWS_H
#define KEYRING_AWS_H

#include "keyring/keyring_api.h"

extern KeyData *keyring_aws_kms_get_key(GenericKeyring *keyring, const char *key_name, KeyringReturnCode *returnCode);
extern void keyring_aws_kms_set_key(GenericKeyring *keyring, const char *key_name, const KeyData *key);
extern void keyring_aws_kms_validate(GenericKeyring *keyring);

#endif							/* KEYRING_AWS_H */
