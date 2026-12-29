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
#ifdef OZMST_WRONG_SIGNER
static int wrong_signer;
#endif
static CK_SESSION_HANDLE current_session;
static CK_OBJECT_HANDLE current_key;
static void *domain;
static unsigned char scalar[32] = { [31] = 3 };
#ifdef OZMST_MULTI_SLOT
static int grew;
#endif
static int initialized, opened, logged_in, active, find_active, find_pending;

#ifdef OZMST_TOKEN_MODULE
static int decode(const char *s, unsigned char *out);
static int module_domain(void) {
    static const char *hex[] = {
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd97",
        "c2173f1513981673af4892c23035a27ce25e2013bf95aa33b22c656f277e7335",
        "295f9bae7428ed9ccc20e7c359a9d41a22fccd9108e17bf7ba9337a6f8ae9513",
        "400000000000000000000000000000000fd8cddfc87b6635c115af556c360c67",
        "91e38443a5e82c0d880923425712b2bb658b9196932e02c78b2582fe742daa28",
        "32879423ab1a0375895786c4bb46e9565fde0b5344766740af268adb32322e5c"
    };
    unsigned char v[6][32];
    for (int i=0; i<6; i++) if (!decode(hex[i],v[i])) return 0;
    domain=crypto_ozmst286_alg2_domain_new(v[0],v[1],v[2],v[3],4,v[4],v[5]);
    return domain != NULL;
}
#endif

#ifdef OZMST_REMOVAL
static int absent;
#ifdef OZMST_REPLACEMENT
/* Swap only while disconnected. Both test objects have CKA_ID 1. */
__declspec(dllexport) CK_RV OzmstFixtureReplace(CK_BBOOL other) {
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
    if (!absent) return CKR_OPERATION_ACTIVE;
    scalar[31]=other ? 4 : 3;
    return CKR_OK;
}
#endif
__declspec(dllexport) CK_RV OzmstFixturePresent(CK_BBOOL present) {
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
    if (!present) {
        absent=1;
        opened=logged_in=active=find_active=find_pending=0;
    } else {
        absent=0;
    }
    return CKR_OK;
}
#endif
static CK_RV initialize(CK_VOID_PTR args) {
    (void)args;
    if (initialized) return CKR_CRYPTOKI_ALREADY_INITIALIZED;
#ifdef OZMST_TOKEN_MODULE
    if (!module_domain()) return CKR_DEVICE_ERROR;
#endif
    if (!domain) return CKR_DEVICE_ERROR;
#ifdef OZMST_MULTI_SLOT
    grew=0;
#endif
#ifdef OZMST_REMOVAL
    absent=0;
    scalar[31]=3;
#endif
#ifdef OZMST_WRONG_SIGNER
    wrong_signer=1;
#endif
    initialized = 1;
    return CKR_OK;
}
static CK_RV finalize(CK_VOID_PTR args) {
    if (args) return CKR_ARGUMENTS_BAD;
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
    initialized = opened = logged_in = active = find_active = find_pending = 0;
#ifdef OZMST_TOKEN_MODULE
    crypto_ozmst286_alg2_domain_free(domain); domain=NULL;
#endif
    return CKR_OK;
}
#ifdef OZMST_TOKEN_MODULE
__declspec(dllexport) void OzmstSyntheticToken(void) {}
#ifdef OZMST_WRONG_SIGNER
__declspec(dllexport) void OzmstFixtureWrongSigner(void) {}
#endif
#endif

#ifdef OZMST_MULTI_SLOT
static CK_RV slots(CK_BBOOL present, CK_SLOT_ID *list, CK_ULONG *count) {
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
    if (!present || !count) return CKR_ARGUMENTS_BAD;
#ifdef OZMST_EMPTY_SLOTS
    *count=0;
    return CKR_OK;
#endif
    if (!list) { *count=grew ? 4 : 1; return CKR_OK; }
#ifdef OZMST_UNSTABLE_SLOTS
    ++*count;
    return CKR_BUFFER_TOO_SMALL;
#endif
    grew=1;
    if (*count < 4) { *count=4; return CKR_BUFFER_TOO_SMALL; }
    list[0]=13; list[1]=19; list[2]=1; list[3]=27;
    *count=4;
    return CKR_OK;
}
#else
static CK_RV slots(CK_BBOOL present, CK_SLOT_ID *list, CK_ULONG *count) {
    (void)present;
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
    if (!count) return CKR_ARGUMENTS_BAD;
#ifdef OZMST_REMOVAL
    if (present && absent) { *count=0; return CKR_OK; }
#endif
    if (!list) { *count=1; return CKR_OK; }
    if (*count < 1) { *count=1; return CKR_BUFFER_TOO_SMALL; }
    list[0]=1; *count=1; return CKR_OK;
}
#endif

static CK_RV mechanism_info(CK_SLOT_ID slot, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO *info) {
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
    if (!info) return CKR_ARGUMENTS_BAD;
    if (type != TEST_MECHANISM) return CKR_MECHANISM_INVALID;
    info->ulMinKeySize=info->ulMaxKeySize=256;
    info->flags=CKF_SIGN;
#ifdef OZMST_MULTI_SLOT
#ifdef OZMST_DEVICE_FAILURE
    if (slot == 27) return CKR_DEVICE_ERROR;
#endif
    if (slot == 13) return CKR_TOKEN_NOT_PRESENT;
    if (slot == 19) return CKR_MECHANISM_INVALID;
    if (slot == 27) {
#ifndef OZMST_AMBIGUOUS
        info->flags=CKF_VERIFY;
#endif
        return CKR_OK;
    }
#endif
    if (slot != 1) return CKR_SLOT_ID_INVALID;
#ifdef OZMST_REMOVAL
    if (absent) return CKR_TOKEN_NOT_PRESENT;
#endif
#ifdef OZMST_VERIFY_ONLY
    info->flags=CKF_VERIFY;
#endif
    return CKR_OK;
}
static CK_RV mechanisms(CK_SLOT_ID slot, CK_MECHANISM_TYPE *list, CK_ULONG *count) {
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
#ifdef OZMST_MULTI_SLOT
    if (!count) return CKR_ARGUMENTS_BAD;
    if (slot == 13) return CKR_TOKEN_NOT_PRESENT;
    if (slot != 1 && slot != 19 && slot != 27) return CKR_SLOT_ID_INVALID;
    if (!list) { *count = 2; return CKR_OK; }
    if (*count < 2) { *count = 2; return CKR_BUFFER_TOO_SMALL; }
    list[0] = CKM_SHA256;
    list[1] = slot == 19 ? CKM_SHA512 : TEST_MECHANISM;
    *count = 2;
    return CKR_OK;
#else
    if (slot != 1) return CKR_SLOT_ID_INVALID;
#ifdef OZMST_REMOVAL
    if (absent) return CKR_TOKEN_NOT_PRESENT;
#endif
    if (!count) return CKR_ARGUMENTS_BAD;
    if (!list) { *count=1; return CKR_OK; }
    if (*count < 1) { *count=1; return CKR_BUFFER_TOO_SMALL; }
    list[0]=TEST_MECHANISM; *count=1; return CKR_OK;
#endif
}
static CK_RV open_session(CK_SLOT_ID slot, CK_FLAGS flags, CK_VOID_PTR app, CK_NOTIFY notify, CK_SESSION_HANDLE *session) {
    (void)app; (void)notify;
    if (!initialized) return CKR_CRYPTOKI_NOT_INITIALIZED;
    if (slot != 1) return CKR_SLOT_ID_INVALID;
#ifdef OZMST_REMOVAL
    if (absent) return CKR_TOKEN_NOT_PRESENT;
#endif
    if (!(flags & CKF_SERIAL_SESSION)) return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
    if (!session) return CKR_ARGUMENTS_BAD;
    if (opened) return CKR_SESSION_COUNT;
    opened=1;
    *session=++current_session;
    ++current_key;
    return CKR_OK;
}
static CK_RV close_session(CK_SESSION_HANDLE session) {
    if (!opened || session != current_session) return CKR_SESSION_HANDLE_INVALID;
    opened=logged_in=active=find_active=find_pending=0; return CKR_OK;
}
static CK_RV login(CK_SESSION_HANDLE session, CK_USER_TYPE user, CK_UTF8CHAR *pin, CK_ULONG length) {
    if (!opened || session != current_session) return CKR_SESSION_HANDLE_INVALID;
    if (user != CKU_USER) return CKR_USER_TYPE_INVALID;
    if (logged_in) return CKR_USER_ALREADY_LOGGED_IN;
    if (length != 4 || !pin || memcmp(pin,"1234",4)) return CKR_PIN_INCORRECT;
    logged_in=1; return CKR_OK;
}
static CK_RV logout(CK_SESSION_HANDLE session) {
    if (!opened || session != current_session) return CKR_SESSION_HANDLE_INVALID;
    if (!logged_in) return CKR_USER_NOT_LOGGED_IN;
    logged_in=active=find_active=find_pending=0; return CKR_OK;
}
static CK_RV find_init(CK_SESSION_HANDLE session, CK_ATTRIBUTE *attrs, CK_ULONG count) {
    if (!opened || session != current_session) return CKR_SESSION_HANDLE_INVALID;
    if (find_active) return CKR_OPERATION_ACTIVE;
    if (count && !attrs) return CKR_ARGUMENTS_BAD;
    find_pending=logged_in;
    for (CK_ULONG i=0;i<count;i++) {
        CK_OBJECT_CLASS kind=CKO_PRIVATE_KEY;
        CK_BYTE id=1;
        const char label[]="Public synthetic signing key";
        const void *value=NULL;
        CK_ULONG length=0;
        switch (attrs[i].type) {
            case CKA_CLASS: value=&kind; length=sizeof(kind); break;
            case CKA_ID: value=&id; length=sizeof(id); break;
            case CKA_LABEL: value=label; length=sizeof(label)-1; break;
            default: break;
        }
        if (!value || attrs[i].ulValueLen!=length || !attrs[i].pValue ||
            memcmp(attrs[i].pValue,value,length)!=0) find_pending=0;
    }
    find_active=1;
    return CKR_OK;
}
static CK_RV find_objects(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE *objects, CK_ULONG max, CK_ULONG *count) {
#ifdef OZMST_REMOVAL
    if (absent && session == current_session) return CKR_DEVICE_REMOVED;
#endif
    if (!opened || session!=current_session) return CKR_SESSION_HANDLE_INVALID;
    if (!find_active) return CKR_OPERATION_NOT_INITIALIZED;
    if (!count || (max && !objects)) return CKR_ARGUMENTS_BAD;
    *count=0;
    if (max && find_pending) {objects[0]=current_key;*count=1;find_pending=0;}
    return CKR_OK;
}
static CK_RV find_final(CK_SESSION_HANDLE session) {
    if (!opened || session!=current_session) return CKR_SESSION_HANDLE_INVALID;
    if (!find_active) return CKR_OPERATION_NOT_INITIALIZED;
    find_active=find_pending=0;
    return CKR_OK;
}
static CK_RV attributes(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object, CK_ATTRIBUTE *attrs, CK_ULONG count) {
    CK_RV status=CKR_OK;
    if (!opened || session!=current_session) return CKR_SESSION_HANDLE_INVALID;
    if (object!=current_key || !logged_in) return CKR_OBJECT_HANDLE_INVALID;
    if (count && !attrs) return CKR_ARGUMENTS_BAD;
    for (CK_ULONG i=0;i<count;i++) {
        CK_OBJECT_CLASS kind=CKO_PRIVATE_KEY;
        CK_BYTE point[64];
        CK_KEY_TYPE key_type=CKK_VENDOR_DEFINED|0x4f5a;
        CK_BBOOL yes=CK_TRUE,no=CK_FALSE;
        CK_BYTE id=1;
        const char label[]="Public synthetic signing key";
        const void *value=NULL;
        CK_ULONG length=0;
        switch (attrs[i].type) {
            case CKA_CLASS: value=&kind;length=sizeof(kind);break;
            /* Fixture-only uncompressed X || Y, not an assigned vendor attribute. */
            case CKA_VENDOR_DEFINED|0x4f5a:
                if (crypto_ozmst286_alg2_public(domain,scalar,point)!=1) return CKR_DEVICE_ERROR;
                value=point;length=sizeof(point);break;
            case CKA_KEY_TYPE: value=&key_type;length=sizeof(key_type);break;
            case CKA_ID: value=&id;length=sizeof(id);break;
            case CKA_LABEL: value=label;length=sizeof(label)-1;break;
            case CKA_SIGN: case CKA_PRIVATE: case CKA_SENSITIVE: value=&yes;length=sizeof(yes);break;
            case CKA_EXTRACTABLE: value=&no;length=sizeof(no);break;
            case CKA_VALUE:
                attrs[i].ulValueLen=CK_UNAVAILABLE_INFORMATION;status=CKR_ATTRIBUTE_SENSITIVE;continue;
            default:
                attrs[i].ulValueLen=CK_UNAVAILABLE_INFORMATION;
                if(status!=CKR_ATTRIBUTE_SENSITIVE)status=CKR_ATTRIBUTE_TYPE_INVALID;
                continue;
        }
        if (!attrs[i].pValue) {attrs[i].ulValueLen=length;continue;}
        if (attrs[i].ulValueLen<length) {
            attrs[i].ulValueLen=CK_UNAVAILABLE_INFORMATION;
            if(status==CKR_OK)status=CKR_BUFFER_TOO_SMALL;
            continue;
        }
        memcpy(attrs[i].pValue,value,length);attrs[i].ulValueLen=length;
    }
    return status;
}
static CK_RV sign_init(CK_SESSION_HANDLE session, CK_MECHANISM *mechanism, CK_OBJECT_HANDLE key) {
    if (!opened || session != current_session) return CKR_SESSION_HANDLE_INVALID;
    if (!logged_in) return CKR_USER_NOT_LOGGED_IN;
    if (active) return CKR_OPERATION_ACTIVE;
    if (!mechanism || mechanism->mechanism != TEST_MECHANISM) return CKR_MECHANISM_INVALID;
    if (mechanism->pParameter || mechanism->ulParameterLen) return CKR_MECHANISM_PARAM_INVALID;
    if (key != current_key) return CKR_KEY_HANDLE_INVALID;
    active=1; return CKR_OK;
}
static CK_RV sign_digest(CK_SESSION_HANDLE session, CK_BYTE *digest, CK_ULONG length, CK_BYTE *signature, CK_ULONG *size) {
#ifdef OZMST_REMOVAL
    if (absent && session == current_session) return CKR_DEVICE_REMOVED;
#endif
    if (!opened || session != current_session) return CKR_SESSION_HANDLE_INVALID;
    if (!active) return CKR_OPERATION_NOT_INITIALIZED;
    if (!size || !digest || length != 32) { active=0; return CKR_DATA_LEN_RANGE; }
    if (!signature) { *size=64; return CKR_OK; }
    if (*size < 64) { *size=64; return CKR_BUFFER_TOO_SMALL; }
    active=0; *size=64;
#ifdef OZMST_WRONG_SIGNER
    /* Negative control: stale metadata and a different synthetic signer. */
    if (wrong_signer) {
        unsigned char alternate[32] = { [31] = 4 };
        wrong_signer=0;
        return crypto_ozmst286_alg2_sign(domain,digest,alternate,signature)==1 ? CKR_OK : CKR_DEVICE_ERROR;
    }
#endif
    return crypto_ozmst286_alg2_sign(domain,digest,scalar,signature)==1 ? CKR_OK : CKR_DEVICE_ERROR;
}
CK_SPEC CK_RV C_GetFunctionList(CK_FUNCTION_LIST **value) {
    if (!value) return CKR_ARGUMENTS_BAD;
    functions.version.major=2; functions.version.minor=40;
    functions.C_Initialize=initialize; functions.C_Finalize=finalize;
    functions.C_GetFunctionList=C_GetFunctionList; functions.C_GetSlotList=slots;
    functions.C_GetMechanismInfo=mechanism_info;
    functions.C_GetMechanismList=mechanisms; functions.C_OpenSession=open_session;
    functions.C_CloseSession=close_session; functions.C_Login=login; functions.C_Logout=logout;
    functions.C_FindObjectsInit=find_init; functions.C_FindObjects=find_objects; functions.C_FindObjectsFinal=find_final;
    functions.C_GetAttributeValue=attributes;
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
#ifndef OZMST_TOKEN_MODULE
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
#endif
