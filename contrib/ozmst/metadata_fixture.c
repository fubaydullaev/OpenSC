/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* Synthetic metadata-only PKCS#11 module for inventory tests. No cryptography or real token. */
#define CRYPTOKI_EXPORTS
#include "pkcs11/pkcs11.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static CK_FUNCTION_LIST functions;

static void
trace(const char *name)
{
	const char *path = getenv("OZMST_INVENTORY_AUDIT");
	FILE *output;
	if (!path)
		return;
	output = fopen(path, "a");
	if (output) {
		fprintf(output, "%s\n", name);
		fclose(output);
	}
}

static CK_RV
initialize(CK_VOID_PTR args)
{
	(void)args;
	trace("C_Initialize");
	return getenv("OZMST_INVENTORY_FAIL_INIT") ? CKR_DEVICE_ERROR : CKR_OK;
}

static CK_RV
finalize(CK_VOID_PTR args)
{
	(void)args;
	trace("C_Finalize");
	return CKR_OK;
}

static CK_RV
info(CK_INFO *value)
{
	trace("C_GetInfo");
	if (!value)
		return CKR_ARGUMENTS_BAD;
	memset(value, 0, sizeof(*value));
	value->cryptokiVersion.major = 2;
	value->cryptokiVersion.minor = 40;
	memset(value->manufacturerID, ' ', sizeof(value->manufacturerID));
	memcpy(value->manufacturerID, "INVENTORY TEST FIXTURE", 22);
	memset(value->libraryDescription, ' ', sizeof(value->libraryDescription));
	memcpy(value->libraryDescription, "METADATA ONLY", 13);
	value->libraryVersion.major = 1;
	return CKR_OK;
}

static CK_RV
slots(CK_BBOOL present, CK_SLOT_ID *values, CK_ULONG *count)
{
	trace("C_GetSlotList");
	if (!count)
		return CKR_ARGUMENTS_BAD;
	if (present && getenv("OZMST_INVENTORY_NO_TOKEN")) {
		*count = 0;
		return CKR_OK;
	}
	if (values) {
		if (*count < 1) {
			*count = 1;
			return CKR_BUFFER_TOO_SMALL;
		}
		values[0] = 17;
	}
	*count = 1;
	return CKR_OK;
}

static CK_RV
slot_info(CK_SLOT_ID slot, CK_SLOT_INFO *value)
{
	trace("C_GetSlotInfo");
	if (slot != 17)
		return CKR_SLOT_ID_INVALID;
	if (!value)
		return CKR_ARGUMENTS_BAD;
	memset(value, 0, sizeof(*value));
	memset(value->slotDescription, ' ', sizeof(value->slotDescription));
	memcpy(value->slotDescription, "SYNTHETIC SLOT 17", 17);
	memset(value->manufacturerID, ' ', sizeof(value->manufacturerID));
	value->flags = getenv("OZMST_INVENTORY_NO_TOKEN") ? 0 : CKF_TOKEN_PRESENT;
	return CKR_OK;
}

static CK_RV
token_info(CK_SLOT_ID slot, CK_TOKEN_INFO *value)
{
	trace("C_GetTokenInfo");
	if (slot != 17)
		return CKR_SLOT_ID_INVALID;
	if (getenv("OZMST_INVENTORY_NO_TOKEN"))
		return CKR_TOKEN_NOT_PRESENT;
	if (!value)
		return CKR_ARGUMENTS_BAD;
	memset(value, 0, sizeof(*value));
	memset(value->label, ' ', sizeof(value->label));
	memcpy(value->label, "SYNTHETIC INVENTORY TOKEN", 25);
	memset(value->manufacturerID, ' ', sizeof(value->manufacturerID));
	memset(value->model, ' ', sizeof(value->model));
	memcpy(value->model, "TEST ONLY", 9);
	memset(value->serialNumber, '0', sizeof(value->serialNumber));
	memset(value->utcTime, ' ', sizeof(value->utcTime));
	value->flags = CKF_TOKEN_INITIALIZED;
	value->ulMaxSessionCount = 8;
	value->ulMaxRwSessionCount = 8;
	value->ulMinPinLen = 4;
	value->ulMaxPinLen = 16;
	return CKR_OK;
}

static CK_RV
mechanisms(CK_SLOT_ID slot, CK_MECHANISM_TYPE *values, CK_ULONG *count)
{
	trace("C_GetMechanismList");
	if (slot != 17)
		return CKR_SLOT_ID_INVALID;
	if (getenv("OZMST_INVENTORY_NO_TOKEN"))
		return CKR_TOKEN_NOT_PRESENT;
	if (!count)
		return CKR_ARGUMENTS_BAD;
	if (values) {
		if (*count < 2) {
			*count = 2;
			return CKR_BUFFER_TOO_SMALL;
		}
		values[0] = CKM_SHA256;
		values[1] = CKM_VENDOR_DEFINED | 0x1234;
	}
	*count = 2;
	return CKR_OK;
}

static CK_RV
mechanism_info(CK_SLOT_ID slot, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO *value)
{
	trace("C_GetMechanismInfo");
	if (slot != 17)
		return CKR_SLOT_ID_INVALID;
	if (!value)
		return CKR_ARGUMENTS_BAD;
	memset(value, 0, sizeof(*value));
	if (type == CKM_SHA256)
		value->flags = CKF_DIGEST;
	else if (type == (CKM_VENDOR_DEFINED | 0x1234))
		value->flags = CKF_SIGN;
	else
		return CKR_MECHANISM_INVALID;
	return CKR_OK;
}

static CK_RV
open_session(CK_SLOT_ID slot, CK_FLAGS flags, CK_VOID_PTR app, CK_NOTIFY notify, CK_SESSION_HANDLE *session)
{
	(void)slot;
	(void)flags;
	(void)app;
	(void)notify;
	(void)session;
	trace("FORBIDDEN C_OpenSession");
	return CKR_FUNCTION_NOT_SUPPORTED;
}

static CK_RV
login(CK_SESSION_HANDLE session, CK_USER_TYPE user, CK_UTF8CHAR *pin, CK_ULONG length)
{
	(void)session;
	(void)user;
	(void)pin;
	(void)length;
	trace("FORBIDDEN C_Login");
	return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_SPEC CK_RV
C_GetFunctionList(CK_FUNCTION_LIST **value)
{
	trace("C_GetFunctionList");
	if (!value)
		return CKR_ARGUMENTS_BAD;
	memset(&functions, 0, sizeof(functions));
	functions.version.major = 2;
	functions.version.minor = 40;
	functions.C_Initialize = initialize;
	functions.C_Finalize = finalize;
	functions.C_GetInfo = info;
	functions.C_GetFunctionList = C_GetFunctionList;
	functions.C_GetSlotList = slots;
	functions.C_GetSlotInfo = slot_info;
	functions.C_GetTokenInfo = token_info;
	functions.C_GetMechanismList = mechanisms;
	functions.C_GetMechanismInfo = mechanism_info;
	functions.C_OpenSession = open_session;
	functions.C_Login = login;
	*value = &functions;
	return CKR_OK;
}
