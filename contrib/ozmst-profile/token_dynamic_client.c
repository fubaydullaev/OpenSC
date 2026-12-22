/* Public synthetic fixture loader. Calls the DLL through its PKCS#11 ABI. */
#include "pkcs11/pkcs11.h"
#include <windows.h>
#include <stdio.h>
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
int main(int argc,char **argv) {
    if(argc!=3)return 1;
    HMODULE module=LoadLibraryA(argv[1]);
    if(!module){fprintf(stderr,"LoadLibrary failed: %lu\n",GetLastError());return 1;}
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
    CK_MECHANISM_TYPE type; CK_MECHANISM mech={CKM_VENDOR_DEFINED|0x4f5a,NULL,0};
    CHECK(get_list(&api),CKR_OK);
    for(int cycle=0;cycle<2;cycle++){
        CHECK(api->C_Initialize(NULL),CKR_OK);
        CHECK(api->C_GetSlotList(1,NULL,&size),CKR_OK);
        CHECK(api->C_GetSlotList(1,&slot,&size),CKR_OK);
        CHECK(api->C_GetMechanismList(slot,NULL,&size),CKR_OK);
        CHECK(api->C_GetMechanismList(slot,&type,&size),CKR_OK);
        if(type!=mech.mechanism)return 1;
        CHECK(api->C_OpenSession(slot,CKF_SERIAL_SESSION,NULL,NULL,&session),CKR_OK);
        CHECK(api->C_SignInit(session,&mech,1),CKR_USER_NOT_LOGGED_IN);
        CHECK(api->C_Login(session,CKU_USER,(CK_UTF8CHAR *)"1234",4),CKR_OK);
        CK_OBJECT_CLASS kind=CKO_PRIVATE_KEY;
        CK_BYTE id=1;
        CK_ATTRIBUTE filter[]={{CKA_CLASS,&kind,sizeof(kind)},{CKA_ID,&id,sizeof(id)}};
        CK_OBJECT_HANDLE key=0; CK_ULONG found=0;
        CHECK(api->C_FindObjectsInit(session,filter,2),CKR_OK);
        CHECK(api->C_FindObjects(session,&key,1,&found),CKR_OK);
        if(found!=1)return 1;
        CHECK(api->C_FindObjectsFinal(session),CKR_OK);
        CK_BBOOL exportable=CK_TRUE;
        CK_ATTRIBUTE attrs[]={{CKA_EXTRACTABLE,&exportable,sizeof(exportable)},{CKA_VALUE,NULL,0}};
        CHECK(api->C_GetAttributeValue(session,key,attrs,2),CKR_ATTRIBUTE_SENSITIVE);
        if(exportable!=CK_FALSE||attrs[1].ulValueLen!=CK_UNAVAILABLE_INFORMATION)return 1;
        CHECK(api->C_SignInit(session,&mech,key),CKR_OK);
        CHECK(api->C_Sign(session,v[10],32,NULL,&size),CKR_OK);
        if(size!=64)return 1;
        size=1;
        CHECK(api->C_Sign(session,v[10],32,signature,&size),CKR_BUFFER_TOO_SMALL);
        CHECK(api->C_Sign(session,v[10],32,signature,&size),CKR_OK);
        if(!crypto_ozmst286_alg2_public(domain,scalar,public_key) ||
           !crypto_ozmst286_alg2_verify(domain,v[10],public_key,signature))return 1;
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
