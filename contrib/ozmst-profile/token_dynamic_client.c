/* Public synthetic fixture loader. Calls the DLL through its PKCS#11 ABI. */
#include "pkcs11/pkcs11.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
typedef CK_RV (*get_list_fn)(CK_FUNCTION_LIST **);
extern void *crypto_ozmst286_alg2_domain_new(const unsigned char *,const unsigned char *,const unsigned char *,
    const unsigned char *,unsigned int,const unsigned char *,const unsigned char *);
extern void crypto_ozmst286_alg2_domain_free(void *);
extern int crypto_ozmst286_alg2_public(void *,const unsigned char *,unsigned char *);
extern int crypto_ozmst286_alg2_verify(void *,const unsigned char *,const unsigned char *,const unsigned char *);
#define CHECK(call,expected) do { CK_RV rv=(call); if(rv!=(expected)) {fprintf(stderr,"%s: %lx\n",#call,(unsigned long)rv);return 1;} } while(0)
static int decode(const char *s,unsigned char *out) {
    if(strlen(s)!=64) return 0;
    for(int i=0;i<32;i++){
        unsigned int x;
        if(sscanf(s+2*i,"%2x",&x)!=1)return 0;
        out[i]=(unsigned char)x;
    }
    return 1;
}
static CK_RV supports_signing(CK_FUNCTION_LIST *api, CK_SLOT_ID slot, CK_MECHANISM_TYPE type) {
    for(unsigned int attempt = 0; attempt < 4; ++attempt) {
        CK_ULONG count = 0;
        CK_RV rv = api->C_GetMechanismList(slot, NULL, &count);
        if(rv != CKR_OK) return rv;
        if(count == 0) return CKR_MECHANISM_INVALID;
        if(count > SIZE_MAX / sizeof(CK_MECHANISM_TYPE)) return CKR_HOST_MEMORY;
        CK_MECHANISM_TYPE *types = calloc(count, sizeof(*types));
        if(!types) return CKR_HOST_MEMORY;
        rv = api->C_GetMechanismList(slot, types, &count);
        if(rv == CKR_OK) {
            rv = CKR_MECHANISM_INVALID;
            for(CK_ULONG i = 0; i < count; ++i) {
                if(types[i] == type) {
                    CK_MECHANISM_INFO info;
                    rv = api->C_GetMechanismInfo(slot, type, &info);
                    if(rv == CKR_OK && !(info.flags & CKF_SIGN)) rv = CKR_MECHANISM_INVALID;
                    break;
                }
            }
        }
        free(types);
        if(rv != CKR_BUFFER_TOO_SMALL) return rv;
    }
    return CKR_BUFFER_TOO_SMALL;
}

/* Select a unique signer before opening any session, even if slots change. */
static CK_RV select_signer(CK_FUNCTION_LIST *api, CK_MECHANISM_TYPE type, CK_SLOT_ID *selected) {
    for(unsigned int attempt = 0; attempt < 4; ++attempt) {
        CK_ULONG count = 0;
        CK_RV rv = api->C_GetSlotList(CK_TRUE, NULL, &count);
        if(rv != CKR_OK) return rv;
        if(count == 0) return CKR_TOKEN_NOT_PRESENT;
        if(count > SIZE_MAX / sizeof(CK_SLOT_ID)) return CKR_HOST_MEMORY;
        CK_SLOT_ID *slots = calloc(count, sizeof(*slots));
        if(!slots) return CKR_HOST_MEMORY;
        rv = api->C_GetSlotList(CK_TRUE, slots, &count);
        if(rv == CKR_BUFFER_TOO_SMALL) {
            free(slots);
            continue;
        }
        CK_ULONG matches = 0;
        for(CK_ULONG i = 0; rv == CKR_OK && i < count; ++i) {
            rv = supports_signing(api, slots[i], type);
            if(rv == CKR_MECHANISM_INVALID || rv == CKR_TOKEN_NOT_PRESENT || rv == CKR_SLOT_ID_INVALID) {
                rv = CKR_OK;
                continue;
            }
            if(rv == CKR_OK) {
                *selected = slots[i];
                ++matches;
            }
        }
        free(slots);
        if(rv != CKR_OK) return rv;
        if(matches == 0) return CKR_MECHANISM_INVALID;
        if(matches != 1) return CKR_ARGUMENTS_BAD;
        return CKR_OK;
    }
    return CKR_BUFFER_TOO_SMALL;
}
/* Compare to the public fixture point independently pinned by the caller. */
static CK_RV check_identity(CK_FUNCTION_LIST *api, CK_SESSION_HANDLE session,
                            CK_OBJECT_HANDLE key, const unsigned char expected[64]) {
    CK_BYTE point[64];
    CK_ATTRIBUTE attr={CKA_VENDOR_DEFINED|0x4f5a,point,sizeof(point)};
    CK_RV rv=api->C_GetAttributeValue(session,key,&attr,1);
    if(rv!=CKR_OK)return rv;
    if(attr.ulValueLen!=sizeof(point) || memcmp(point,expected,sizeof(point)))return CKR_KEY_HANDLE_INVALID;
    return CKR_OK;
}

int main(int argc,char **argv) {
    if(argc!=3)return 1;
    HMODULE module=LoadLibraryA(argv[1]);
    if(!module){fprintf(stderr,"LoadLibrary failed: %lu\n",GetLastError());return 1;}
    /* This program uses a public test PIN. Never send it to a vendor module. */
    if(!GetProcAddress(module,"OzmstSyntheticToken")) {
        fprintf(stderr,"Expected the synthetic test DLL\n");
        FreeLibrary(module);
        return 1;
    }
    get_list_fn get_list=(get_list_fn)GetProcAddress(module,"C_GetFunctionList");
    if(!get_list)return 1;
    FILE *input=fopen(argv[2],"r");
    char line[1024],*f; unsigned char v[11][32],signature[64],public_key[64],scalar[32]={0};
    if(!input||!fgets(line,sizeof(line),input))return 1;
    fclose(input);
    f=strtok(line,"|");if(!f||strcmp(f,"0"))return 1;
    f=strtok(NULL,"|");if(!f||strcmp(f,"TC26-A"))return 1;
    for(int i=0;i<11;i++){f=strtok(NULL,"|\r\n");if(!f||!decode(f,v[i]))return 1;}
    void *domain=crypto_ozmst286_alg2_domain_new(v[0],v[1],v[2],v[3],4,v[5],v[6]);
    if(!domain)return 1;
    scalar[31]=3;
    CK_FUNCTION_LIST *api; CK_ULONG size=0; CK_SLOT_ID slot; CK_SESSION_HANDLE session;
    CK_MECHANISM mech={CKM_VENDOR_DEFINED|0x4f5a,NULL,0};
    typedef CK_RV (*presence_fn)(CK_BBOOL);
    presence_fn presence=(presence_fn)GetProcAddress(module,"OzmstFixturePresent");
    presence_fn replace=(presence_fn)GetProcAddress(module,"OzmstFixtureReplace");
    if(!crypto_ozmst286_alg2_public(domain,scalar,public_key))return 1;
    CHECK(get_list(&api),CKR_OK);
    for(int cycle=0;cycle<2;cycle++){
        CHECK(api->C_Initialize(NULL),CKR_OK);
        CK_RV selected = select_signer(api, mech.mechanism, &slot);
        if(selected != CKR_OK) {
            fprintf(stderr,"Slot selection: %lx\n",(unsigned long)selected);
            CHECK(api->C_Finalize(NULL),CKR_OK);
            FreeLibrary(module);
            crypto_ozmst286_alg2_domain_free(domain);
            return 2;
        }
        CHECK(api->C_OpenSession(slot,CKF_SERIAL_SESSION,NULL,NULL,&session),CKR_OK);
        CHECK(api->C_SignInit(session,&mech,1),CKR_USER_NOT_LOGGED_IN);
        CHECK(api->C_Login(session,CKU_USER,(CK_UTF8CHAR *)"1234",4),CKR_OK);
        CK_OBJECT_CLASS kind=CKO_PRIVATE_KEY;
        CK_BYTE id=1;
        CK_ATTRIBUTE filter[]={{CKA_CLASS,&kind,sizeof(kind)},{CKA_ID,&id,sizeof(id)}};
        CK_OBJECT_HANDLE key=0; CK_ULONG found=0;
        CHECK(api->C_FindObjectsInit(session,filter,2),CKR_OK);
        if(presence) {
            CK_SESSION_HANDLE searching=session;
            CK_OBJECT_HANDLE untouched=0;
            CK_ULONG count=0;
            CHECK(presence(CK_FALSE),CKR_OK);
            CHECK(api->C_FindObjects(searching,&untouched,1,&count),CKR_DEVICE_REMOVED);
            if(untouched || count)return 1;
            CHECK(presence(CK_TRUE),CKR_OK);
            CHECK(select_signer(api,mech.mechanism,&slot),CKR_OK);
            CHECK(api->C_OpenSession(slot,CKF_SERIAL_SESSION,NULL,NULL,&session),CKR_OK);
            CHECK(api->C_FindObjectsFinal(searching),CKR_SESSION_HANDLE_INVALID);
            CHECK(api->C_Login(session,CKU_USER,(CK_UTF8CHAR *)"1234",4),CKR_OK);
            CHECK(api->C_FindObjects(session,&key,1,&found),CKR_OPERATION_NOT_INITIALIZED);
            CHECK(api->C_FindObjectsInit(session,filter,2),CKR_OK);
            puts("Discarded interrupted discovery");
        }
        CHECK(api->C_FindObjects(session,&key,1,&found),CKR_OK);
        if(found!=1)return 1;
        CHECK(api->C_FindObjectsFinal(session),CKR_OK);
        CHECK(check_identity(api,session,key,public_key),CKR_OK);
        CK_BBOOL exportable=CK_TRUE;
        CK_ATTRIBUTE attrs[]={{CKA_EXTRACTABLE,&exportable,sizeof(exportable)},{CKA_VALUE,NULL,0}};
        CHECK(api->C_GetAttributeValue(session,key,attrs,2),CKR_ATTRIBUTE_SENSITIVE);
        if(exportable!=CK_FALSE||attrs[1].ulValueLen!=CK_UNAVAILABLE_INFORMATION)return 1;
        CHECK(api->C_SignInit(session,&mech,key),CKR_OK);
        CHECK(api->C_Sign(session,v[10],32,NULL,&size),CKR_OK);
        if(size!=64)return 1;
        if(presence) {
            CK_SESSION_HANDLE old=session;
            CK_OBJECT_HANDLE old_key=key;
            unsigned char untouched[64]={0};
            memset(signature,0,sizeof(signature));
            CHECK(presence(CK_FALSE),CKR_OK);
            CHECK(api->C_Sign(old,v[10],32,signature,&size),CKR_DEVICE_REMOVED);
            if(memcmp(signature,untouched,sizeof(signature)) || size!=64)return 1;
            CHECK(select_signer(api,mech.mechanism,&slot),CKR_TOKEN_NOT_PRESENT);
            CHECK(api->C_OpenSession(slot,CKF_SERIAL_SESSION,NULL,NULL,&session),CKR_TOKEN_NOT_PRESENT);
            if(replace)CHECK(replace(CK_TRUE),CKR_OK);
            CHECK(presence(CK_TRUE),CKR_OK);
            CHECK(select_signer(api,mech.mechanism,&slot),CKR_OK);
            CHECK(api->C_OpenSession(slot,CKF_SERIAL_SESSION,NULL,NULL,&session),CKR_OK);
            CHECK(api->C_Sign(old,v[10],32,signature,&size),CKR_SESSION_HANDLE_INVALID);
            CHECK(api->C_CloseSession(old),CKR_SESSION_HANDLE_INVALID);
            CHECK(api->C_SignInit(session,&mech,old_key),CKR_USER_NOT_LOGGED_IN);
            CHECK(api->C_Login(session,CKU_USER,(CK_UTF8CHAR *)"1234",4),CKR_OK);
            CHECK(api->C_Sign(session,v[10],32,signature,&size),CKR_OPERATION_NOT_INITIALIZED);
            CHECK(api->C_SignInit(session,&mech,old_key),CKR_KEY_HANDLE_INVALID);
            CHECK(api->C_FindObjectsInit(session,filter,2),CKR_OK);
            CHECK(api->C_FindObjects(session,&key,1,&found),CKR_OK);
            CHECK(api->C_FindObjectsFinal(session),CKR_OK);
            if(found!=1 || key==old_key)return 1;
            if(replace) {
                CHECK(check_identity(api,session,key,public_key),CKR_KEY_HANDLE_INVALID);
                CHECK(api->C_Sign(session,v[10],32,signature,&size),CKR_OPERATION_NOT_INITIALIZED);
                CHECK(api->C_Logout(session),CKR_OK);
                CHECK(api->C_CloseSession(session),CKR_OK);
                puts("Rejected replacement with identical object ID");
                CHECK(presence(CK_FALSE),CKR_OK);
                CHECK(replace(CK_FALSE),CKR_OK);
                CHECK(presence(CK_TRUE),CKR_OK);
                CHECK(select_signer(api,mech.mechanism,&slot),CKR_OK);
                CHECK(api->C_OpenSession(slot,CKF_SERIAL_SESSION,NULL,NULL,&session),CKR_OK);
                CHECK(api->C_Login(session,CKU_USER,(CK_UTF8CHAR *)"1234",4),CKR_OK);
                CHECK(api->C_FindObjectsInit(session,filter,2),CKR_OK);
                CHECK(api->C_FindObjects(session,&key,1,&found),CKR_OK);
                CHECK(api->C_FindObjectsFinal(session),CKR_OK);
                if(found!=1)return 1;
            }
            CHECK(check_identity(api,session,key,public_key),CKR_OK);
            CHECK(api->C_SignInit(session,&mech,key),CKR_OK);
            CHECK(api->C_Sign(session,v[10],32,NULL,&size),CKR_OK);
            if(size!=64)return 1;
            puts("Reinserted synthetic signer with fresh session and object");
        }
        size=1;
        CHECK(api->C_Sign(session,v[10],32,signature,&size),CKR_BUFFER_TOO_SMALL);
        CHECK(api->C_Sign(session,v[10],32,signature,&size),CKR_OK);
        if(GetProcAddress(module,"OzmstFixtureWrongSigner")) {
            unsigned char alternate[32] = { [31] = 4 }, other[64];
            if(crypto_ozmst286_alg2_verify(domain,v[10],public_key,signature)!=0 ||
               crypto_ozmst286_alg2_public(domain,alternate,other)!=1 ||
               crypto_ozmst286_alg2_verify(domain,v[10],other,signature)!=1)return 1;
            puts("Discarded mismatched signature before output");
            CHECK(api->C_Sign(session,v[10],32,signature,&size),CKR_OPERATION_NOT_INITIALIZED);
            CHECK(check_identity(api,session,key,public_key),CKR_OK);
            CHECK(api->C_SignInit(session,&mech,key),CKR_OK);
            CHECK(api->C_Sign(session,v[10],32,signature,&size),CKR_OK);
        }
        if(size!=64 || crypto_ozmst286_alg2_verify(domain,v[10],public_key,signature)!=1)return 1;
        printf("signature="); for(int i=0;i<64;i++)printf("%02x",signature[i]); puts("");
        CHECK(api->C_Sign(session,v[10],32,signature,&size),CKR_OPERATION_NOT_INITIALIZED);
        CHECK(api->C_Logout(session),CKR_OK);
        CHECK(api->C_CloseSession(session),CKR_OK);
        CHECK(api->C_Finalize(NULL),CKR_OK);
    }
    crypto_ozmst286_alg2_domain_free(domain);
    FreeLibrary(module);
    puts("Dynamic PKCS#11 module: two complete signing and reinitialization cycles passed");
    return 0;
}
