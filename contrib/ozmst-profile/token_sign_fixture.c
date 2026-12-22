/* Synthetic PKCS#11 signing fixture. Public test scalar; never deploy as a token. */
#define CRYPTOKI_EXPORTS
#include "pkcs11/pkcs11.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern void *crypto_ozmst286_alg2_domain_new(const unsigned char *, const unsigned char *, const unsigned char *,
    const unsigned char *, unsigned int, const unsigned char *, const unsigned char *);
extern void crypto_ozmst286_alg2_domain_free(void *);
extern int crypto_ozmst286_alg2_public(void *, const unsigned char *, unsigned char *);
extern int crypto_ozmst286_alg2_sign(void *, const unsigned char *, const unsigned char *, unsigned char *);
extern int crypto_ozmst286_alg2_verify(void *, const unsigned char *, const unsigned char *, const unsigned char *);

#define TEST_MECHANISM (CKM_VENDOR_DEFINED | 0x4f5a)
static CK_FUNCTION_LIST functions;
static void *domain;
static unsigned char scalar[32] = { [31] = 3 };
static int initialized, opened, logged_in, active;

static CK_RV initialize(CK_VOID_PTR args) {
    (void)args;
    if (initialized) return CKR_CRYPTOKI_ALREADY_INITIALIZED;
    if (!domain) return CKR_DEVICE_ERROR;
    initialized = 1;
    return CKR_OK;
}
static CK_RV finalize(CK_VOID_PTR args) {
    if (args) return CKR_ARGUMENTS_BAD;
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
    initialized = opened = logged_in = active = 0;
    return CKR_OK;
}
static CK_RV slots(CK_BBOOL present, CK_SLOT_ID *list, CK_ULONG *count) {
    (void)present;
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
    if (!count) return CKR_ARGUMENTS_BAD;
    if (!list) { *count=1; return CKR_OK; }
    if (*count < 1) { *count=1; return CKR_BUFFER_TOO_SMALL; }
    list[0]=1; *count=1; return CKR_OK;
}
static CK_RV mechanisms(CK_SLOT_ID slot, CK_MECHANISM_TYPE *list, CK_ULONG *count) {
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
    if (slot != 1) return CKR_SLOT_ID_INVALID;
    if (!count) return CKR_ARGUMENTS_BAD;
    if (!list) { *count=1; return CKR_OK; }
    if (*count < 1) { *count=1; return CKR_BUFFER_TOO_SMALL; }
    list[0]=TEST_MECHANISM; *count=1; return CKR_OK;
}
static CK_RV open_session(CK_SLOT_ID slot, CK_FLAGS flags, CK_VOID_PTR app, CK_NOTIFY notify, CK_SESSION_HANDLE *session) {
    (void)app; (void)notify;
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
    if (slot != 1) return CKR_SLOT_ID_INVALID;
    if (!(flags & CKF_SERIAL_SESSION)) return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
    if (!session) return CKR_ARGUMENTS_BAD;
    if (opened) return CKR_SESSION_COUNT;
    opened=1; *session=1; return CKR_OK;
}
static CK_RV close_session(CK_SESSION_HANDLE session) {
    if (!opened || session != 1) return CKR_SESSION_HANDLE_INVALID;
    opened=logged_in=active=0; return CKR_OK;
}
static CK_RV login(CK_SESSION_HANDLE session, CK_USER_TYPE user, CK_UTF8CHAR *pin, CK_ULONG length) {
    if (!opened || session != 1) return CKR_SESSION_HANDLE_INVALID;
    if (user != CKU_USER) return CKR_USER_TYPE_INVALID;
    if (logged_in) return CKR_USER_ALREADY_LOGGED_IN;
    if (length != 4 || !pin || memcmp(pin,"1234",4)) return CKR_PIN_INCORRECT;
    logged_in=1; return CKR_OK;
}
static CK_RV logout(CK_SESSION_HANDLE session) {
    if (!opened || session != 1) return CKR_SESSION_HANDLE_INVALID;
    if (!logged_in) return CKR_USER_NOT_LOGGED_IN;
    logged_in=active=0; return CKR_OK;
}
static CK_RV sign_init(CK_SESSION_HANDLE session, CK_MECHANISM *mechanism, CK_OBJECT_HANDLE key) {
    if (!opened || session != 1) return CKR_SESSION_HANDLE_INVALID;
    if (!logged_in) return CKR_USER_NOT_LOGGED_IN;
    if (active) return CKR_OPERATION_ACTIVE;
    if (!mechanism || mechanism->mechanism != TEST_MECHANISM) return CKR_MECHANISM_INVALID;
    if (mechanism->pParameter || mechanism->ulParameterLen) return CKR_MECHANISM_PARAM_INVALID;
    if (key != 1) return CKR_KEY_HANDLE_INVALID;
    active=1; return CKR_OK;
}
static CK_RV sign_digest(CK_SESSION_HANDLE session, CK_BYTE *digest, CK_ULONG length, CK_BYTE *signature, CK_ULONG *size) {
    if (!opened || session != 1) return CKR_SESSION_HANDLE_INVALID;
    if (!active) return CKR_OPERATION_NOT_INITIALIZED;
    if (!size || !digest || length != 32) { active=0; return CKR_DATA_LEN_RANGE; }
    if (!signature) { *size=64; return CKR_OK; }
    if (*size < 64) { *size=64; return CKR_BUFFER_TOO_SMALL; }
    active=0; *size=64;
    return crypto_ozmst286_alg2_sign(domain,digest,scalar,signature)==1 ? CKR_OK : CKR_DEVICE_ERROR;
}
CK_SPEC CK_RV C_GetFunctionList(CK_FUNCTION_LIST **value) {
    if (!value) return CKR_ARGUMENTS_BAD;
    functions.version.major=2; functions.version.minor=40;
    functions.C_Initialize=initialize; functions.C_Finalize=finalize;
    functions.C_GetFunctionList=C_GetFunctionList; functions.C_GetSlotList=slots;
    functions.C_GetMechanismList=mechanisms; functions.C_OpenSession=open_session;
    functions.C_CloseSession=close_session; functions.C_Login=login; functions.C_Logout=logout;
    functions.C_SignInit=sign_init; functions.C_Sign=sign_digest;
    *value=&functions; return CKR_OK;
}
static int decode(const char *s, unsigned char *out) {
    if (strlen(s)!=64) return 0;
    for (int i=0;i<32;i++) {
        unsigned int x;
        if (sscanf(s+2*i,"%2x",&x)!=1) return 0;
        out[i]=(unsigned char)x;
    }
    return 1;
}
#define CHECK(call,expected) do { CK_RV result=(call); if(result!=(expected)) { fprintf(stderr,"%s: %lx\n",#call,(unsigned long)result); return 1; } } while(0)
int main(int argc, char **argv) {
    /* Read one explicitly identified public TC26-A vector. */
    char line[1024],*f; unsigned char v[11][32],signature[64],public_key[64],digest[32];
    FILE *input=argc==2?fopen(argv[1],"r"):NULL;
    if(!input || !fgets(line,sizeof(line),input)) return 1;
    fclose(input);
    f=strtok(line,"|"); if(!f || strcmp(f,"0")) return 1;
    f=strtok(NULL,"|"); if(!f || strcmp(f,"TC26-A")) return 1;
    for(int i=0;i<11;i++){f=strtok(NULL,"|\r\n");if(!f || !decode(f,v[i])) return 1;}
    domain=crypto_ozmst286_alg2_domain_new(v[0],v[1],v[2],v[3],4,v[5],v[6]);
    if(!domain) return 1;
    memcpy(digest,v[10],32);
    CK_FUNCTION_LIST *api; CK_ULONG size=0; CK_SLOT_ID slot;
    CK_SESSION_HANDLE session; CK_MECHANISM_TYPE type; CK_MECHANISM mechanism={TEST_MECHANISM,NULL,0};
    CHECK(C_GetFunctionList(&api),CKR_OK);
    CHECK(api->C_Initialize(NULL),CKR_OK);
    CHECK(api->C_GetSlotList(1,NULL,&size),CKR_OK);
    CHECK(api->C_GetSlotList(1,&slot,&size),CKR_OK);
    CHECK(api->C_GetMechanismList(slot,NULL,&size),CKR_OK);
    CHECK(api->C_GetMechanismList(slot,&type,&size),CKR_OK);
    if(type!=TEST_MECHANISM) return 1;
    CHECK(api->C_OpenSession(slot,CKF_SERIAL_SESSION,NULL,NULL,&session),CKR_OK);
    CHECK(api->C_SignInit(session,&mechanism,1),CKR_USER_NOT_LOGGED_IN);
    CHECK(api->C_Login(session,CKU_USER,(CK_UTF8CHAR *)"0000",4),CKR_PIN_INCORRECT);
    CHECK(api->C_Login(session,CKU_USER,(CK_UTF8CHAR *)"1234",4),CKR_OK);
    CHECK(api->C_SignInit(session,&mechanism,1),CKR_OK);
    CHECK(api->C_Sign(session,digest,32,NULL,&size),CKR_OK);
    if(size!=64) return 1;
    size=1;
    CHECK(api->C_Sign(session,digest,32,signature,&size),CKR_BUFFER_TOO_SMALL);
    CHECK(api->C_Sign(session,digest,32,signature,&size),CKR_OK);
    CHECK(api->C_Sign(session,digest,32,signature,&size),CKR_OPERATION_NOT_INITIALIZED);
    if(crypto_ozmst286_alg2_public(domain,scalar,public_key)!=1 ||
       crypto_ozmst286_alg2_verify(domain,digest,public_key,signature)!=1) return 1;
    CHECK(api->C_SignInit(session,&mechanism,1),CKR_OK);
    CHECK(api->C_Sign(session,digest,31,signature,&size),CKR_DATA_LEN_RANGE);
    CHECK(api->C_Sign(session,digest,32,signature,&size),CKR_OPERATION_NOT_INITIALIZED);
    CHECK(api->C_Logout(session),CKR_OK);
    CHECK(api->C_CloseSession(session),CKR_OK);
    CHECK(api->C_Finalize(NULL),CKR_OK);
    crypto_ozmst286_alg2_domain_free(domain);
    puts("Synthetic PKCS#11 raw signing lifecycle passed");
    return 0;
}
