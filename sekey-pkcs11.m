#import <CommonCrypto/CommonDigest.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vendor/pkcs11.h"

// OpenSSH's PKCS#11 subset: one slot, one serial session, P-384 only.
enum { SLOT = 1, SESSION = 1, POINT_SIZE = 97, DIGEST_SIZE = 48, SIGNATURE_SIZE = 96,
    HASH_SIZE = 44, HASH_OFFSET = sizeof("sekey:") - 1 + 40 + 1 };

typedef struct {
	uint8_t der[2 + POINT_SIZE];
	char label[HASH_OFFSET + HASH_SIZE]; // sekey:<sc_auth hex ID>:<base64 SHA-256>
	bool selected;
} P384Key;

// Cache only public data. A SecKey can retain an authenticated LAContext.
static NSDictionary<NSData *, NSString *> *tokens;
static P384Key *keys;
static size_t countKeys;
static struct {
	bool open, finding, loggedIn;
	P384Key *signing;
	CK_OBJECT_HANDLE *matches;
	CK_ULONG remaining;
} session;

static NSArray *tokenKeys(LAContext *context)
{
	NSDictionary *query = @{
		(__bridge id)kSecClass: (__bridge id)kSecClassKey,
		(__bridge id)kSecAttrKeyClass: (__bridge id)kSecAttrKeyClassPrivate,
		(__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
		(__bridge id)kSecAttrAccessGroup: (__bridge id)kSecAttrAccessGroupToken,
		(__bridge id)kSecReturnRef: @YES,
		(__bridge id)kSecReturnAttributes: @YES,
		(__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitAll,
		(__bridge id)kSecUseAuthenticationContext: context,
	};
	CFTypeRef result = NULL;
	OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
	if (status != errSecSuccess) {
		fprintf(stderr, "sekey: token lookup failed (%d)\n", (int)status);
		return nil;
	}
	return CFBridgingRelease(result);
}

static NSData *publicPoint(SecKeyRef key)
{
	if (!key || CFGetTypeID(key) != SecKeyGetTypeID()) return nil;
	SecKeyRef pub = SecKeyCopyPublicKey(key);
	if (!pub) return nil;
	NSData *bytes = CFBridgingRelease(SecKeyCopyExternalRepresentation(pub, NULL));
	CFRelease(pub);
	return bytes;
}

static void discover(void)
{
	LAContext *context = [LAContext new];
	context.interactionNotAllowed = YES;
	NSMutableDictionary *found = [NSMutableDictionary dictionary];
	for (NSDictionary *item in tokenKeys(context)) {
		SecKeyRef key = (__bridge SecKeyRef)item[(__bridge id)kSecValueRef];
		NSString *token = item[(__bridge id)kSecAttrTokenID];
		NSData *point = publicPoint(key);
		if (!token.length || point.length != POINT_SIZE || ((const uint8_t *)point.bytes)[0] != 4 ||
		    !SecKeyIsAlgorithmSupported(key, kSecKeyOperationTypeSign,
		        kSecKeyAlgorithmECDSASignatureDigestRFC4754SHA384)) continue;
		found[point] = found[point] ? @"" : token;
	}
	[context invalidate];
	tokens = [found copy];
	keys = calloc(tokens.count, sizeof(P384Key));
	if (!keys) return;
	for (NSData *point in tokens) {
		if (!tokens[point].length) continue; // Ambiguous public point.
		P384Key *key = &keys[countKeys++];
		key->der[0] = 4;
		key->der[1] = POINT_SIZE;
		memcpy(key->der + 2, point.bytes, POINT_SIZE);

		// SHA-1 is only the CLI identifier. Selection uses the full SHA-256 digest.
		uint8_t identifier[CC_SHA1_DIGEST_LENGTH], hash[CC_SHA256_DIGEST_LENGTH];
		CC_SHA1(point.bytes, POINT_SIZE, identifier);
		CC_SHA256(point.bytes, POINT_SIZE, hash);
		NSMutableString *label = [NSMutableString stringWithString:@"sekey:"];
		for (size_t i = 0; i < sizeof(identifier); i++) [label appendFormat:@"%02X", identifier[i]];
		NSData *digest = [NSData dataWithBytes:hash length:sizeof(hash)];
		[label appendFormat:@":%@", [digest base64EncodedStringWithOptions:0]];
		memcpy(key->label, label.UTF8String, sizeof(key->label));
	}
}

static bool signDigest(const P384Key *selected, const uint8_t *digest, uint8_t *signature)
{
	LAContext *context = [LAContext new];
	context.touchIDAuthenticationAllowableReuseDuration = 0;
	context.localizedReason = @"use your sekey P-384 SSH key";
	NSData *point = [NSData dataWithBytes:selected->der + 2 length:POINT_SIZE];
	id match = nil;
	for (NSDictionary *item in tokenKeys(context)) {
		id ref = item[(__bridge id)kSecValueRef];
		if (![publicPoint((__bridge SecKeyRef)ref) isEqualToData:point]) continue;
		if (match || ![tokens[point] isEqual:item[(__bridge id)kSecAttrTokenID]]) {
			match = nil;
			break;
		}
		match = ref;
	}
	NSData *raw = nil;
	if (match) {
		NSData *input = [NSData dataWithBytes:digest length:DIGEST_SIZE];
		raw = CFBridgingRelease(SecKeyCreateSignature((__bridge SecKeyRef)match,
		    kSecKeyAlgorithmECDSASignatureDigestRFC4754SHA384, (__bridge CFDataRef)input, NULL));
	}
	[context invalidate];
	if (raw.length != SIGNATURE_SIZE) return false;
	memcpy(signature, raw.bytes, SIGNATURE_SIZE);
	return true;
}

// Odd handles are public, the next even handle represents the same signing key.
static P384Key *visible(CK_OBJECT_HANDLE object)
{
	if (!object || object > 2 * countKeys) return NULL;
	P384Key *key = &keys[(object - 1) / 2];
	if (session.loggedIn) return key->selected ? key : NULL;
	return object % 2 ? key : NULL; // ssh-keygen -D: public discovery only.
}

// DER OBJECT IDENTIFIER secp384r1.
static CK_BYTE params[] = { 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22 };
static CK_OBJECT_CLASS publicClass = CKO_PUBLIC_KEY, privateClass = CKO_PRIVATE_KEY;
static CK_KEY_TYPE keyType = CKK_EC;
static CK_BBOOL yes = CK_TRUE, no = CK_FALSE;

static CK_ATTRIBUTE attribute(P384Key *key, bool pub, CK_ATTRIBUTE_TYPE type)
{
	CK_ATTRIBUTE attrs[] = {
		{ CKA_CLASS, pub ? &publicClass : &privateClass, sizeof(publicClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_LABEL, key->label, sizeof(key->label) },
		{ CKA_ID, key->der + 2, POINT_SIZE },
		{ CKA_EC_PARAMS, params, sizeof(params) },
		{ CKA_EC_POINT, pub ? key->der : NULL, sizeof(key->der) },
		{ CKA_VERIFY, pub ? &yes : NULL, sizeof(yes) },
		{ CKA_SIGN, pub ? NULL : &yes, sizeof(yes) },
		{ CKA_ALWAYS_AUTHENTICATE, pub ? NULL : &no, sizeof(no) },
	};
	for (size_t i = 0; i < sizeof(attrs) / sizeof(attrs[0]); i++)
		if (attrs[i].type == type) return attrs[i];
	return (CK_ATTRIBUTE){0};
}

CK_RV C_Initialize(void *args)
{
	if (args) return CKR_ARGUMENTS_BAD;
	if (keys) return CKR_CRYPTOKI_ALREADY_INITIALIZED;
	@autoreleasepool { discover(); }
	if (!countKeys) {
		tokens = nil;
		free(keys);
		keys = NULL;
		return CKR_TOKEN_NOT_PRESENT;
	}
	return CKR_OK;
}

CK_RV C_Finalize(void *reserved)
{
	if (reserved) return CKR_ARGUMENTS_BAD;
	if (!keys) return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (session.open) C_CloseSession(SESSION);
	tokens = nil;
	free(keys);
	keys = NULL;
	countKeys = 0;
	return CKR_OK;
}

CK_RV C_GetInfo(CK_INFO *info)
{
	if (!info) return CKR_ARGUMENTS_BAD;
	*info = (CK_INFO){ .cryptokiVersion = {2, 40}, .libraryVersion = {0, 1} };
	memset(info->manufacturerID, ' ', sizeof(info->manufacturerID));
	memcpy(info->manufacturerID, "sekey", 5);
	memset(info->libraryDescription, ' ', sizeof(info->libraryDescription));
	memcpy(info->libraryDescription, "sekey P-384", 11);
	return CKR_OK;
}

CK_RV C_GetSlotList(CK_BBOOL present, CK_SLOT_ID *slots, CK_ULONG *count)
{
	(void)present;
	if (!keys) return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (!count) return CKR_ARGUMENTS_BAD;
	bool small = slots && *count < 1;
	*count = 1;
	if (small) return CKR_BUFFER_TOO_SMALL;
	if (slots) slots[0] = SLOT;
	return CKR_OK;
}

CK_RV C_GetTokenInfo(CK_SLOT_ID slot, CK_TOKEN_INFO *info)
{
	if (slot != SLOT) return CKR_SLOT_ID_INVALID;
	if (!info) return CKR_ARGUMENTS_BAD;
	*info = (CK_TOKEN_INFO){ .flags = CKF_TOKEN_INITIALIZED | CKF_LOGIN_REQUIRED,
	    .ulMaxSessionCount = 1, .ulMaxRwSessionCount = 1 };
	memset(info->label, ' ', sizeof(info->label));
	memcpy(info->label, "sekey P-384", 11);
	memset(info->manufacturerID, ' ', sizeof(info->manufacturerID));
	memcpy(info->manufacturerID, "Apple", 5);
	memset(info->model, ' ', sizeof(info->model));
	memcpy(info->model, "CryptoTokenKit", 14);
	memset(info->serialNumber, ' ', sizeof(info->serialNumber));
	return CKR_OK;
}

CK_RV C_OpenSession(CK_SLOT_ID slot, CK_FLAGS flags, void *app, CK_NOTIFY notify,
    CK_SESSION_HANDLE *handle)
{
	(void)app;
	(void)notify;
	if (!keys) return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (slot != SLOT) return CKR_SLOT_ID_INVALID;
	if (!handle) return CKR_ARGUMENTS_BAD;
	if (!(flags & CKF_SERIAL_SESSION)) return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
	if (session.open) return CKR_SESSION_COUNT;
	session.matches = calloc(2 * countKeys, sizeof(CK_OBJECT_HANDLE));
	if (!session.matches) return CKR_HOST_MEMORY;
	session.open = true;
	*handle = SESSION;
	return CKR_OK;
}

CK_RV C_CloseSession(CK_SESSION_HANDLE handle)
{
	if (!session.open || handle != SESSION) return CKR_SESSION_HANDLE_INVALID;
	free(session.matches);
	memset(&session, 0, sizeof(session));
	return CKR_OK;
}

// The PIN field carries public selectors only. The trailing dot detects a
// truncated list even when the cut happens exactly after a complete hash.
CK_RV C_Login(CK_SESSION_HANDLE handle, CK_USER_TYPE user, CK_UTF8CHAR *pin, CK_ULONG n)
{
	if (!session.open || handle != SESSION) return CKR_SESSION_HANDLE_INVALID;
	if (user != CKU_USER) return CKR_USER_TYPE_INVALID;
	if (session.loggedIn) return CKR_USER_ALREADY_LOGGED_IN;
	if (session.finding) return CKR_OPERATION_ACTIVE;
	if (!pin || n < 6 + HASH_SIZE + 1 || n > 1023 || memcmp(pin, "sekey:", 6) ||
	    (n - 6) % (HASH_SIZE + 1)) return CKR_PIN_INVALID;
	for (size_t i = 0; i < countKeys; i++) keys[i].selected = false;
	for (size_t offset = 6; offset < n; offset += HASH_SIZE + 1) {
		size_t end = offset + HASH_SIZE;
		if (pin[end] != (end == n - 1 ? '.' : ';')) return CKR_PIN_INVALID;
		size_t matches = 0;
		for (size_t i = 0; i < countKeys; i++) {
			if (memcmp(keys[i].label + HASH_OFFSET, pin + offset, HASH_SIZE)) continue;
			if (keys[i].selected) return CKR_PIN_INVALID;
			keys[i].selected = true;
			matches++;
		}
		if (matches != 1) return CKR_PIN_INVALID;
	}
	session.loggedIn = true;
	return CKR_OK;
}

CK_RV C_GetAttributeValue(CK_SESSION_HANDLE handle, CK_OBJECT_HANDLE object,
    CK_ATTRIBUTE *attrs, CK_ULONG count)
{
	if (!session.open || handle != SESSION) return CKR_SESSION_HANDLE_INVALID;
	P384Key *key = visible(object);
	if (!key) return CKR_OBJECT_HANDLE_INVALID;
	if (!attrs && count) return CKR_ARGUMENTS_BAD;
	CK_RV result = CKR_OK;
	for (CK_ULONG i = 0; i < count; i++) {
		CK_ATTRIBUTE *out = &attrs[i];
		CK_ATTRIBUTE a = attribute(key, object % 2, out->type);
		if (!a.pValue || (out->pValue && out->ulValueLen < a.ulValueLen)) {
			out->ulValueLen = CK_UNAVAILABLE_INFORMATION;
			result = a.pValue ? CKR_BUFFER_TOO_SMALL : CKR_ATTRIBUTE_TYPE_INVALID;
			continue;
		}
		out->ulValueLen = a.ulValueLen;
		if (out->pValue) memcpy(out->pValue, a.pValue, a.ulValueLen);
	}
	return result;
}

CK_RV C_FindObjectsInit(CK_SESSION_HANDLE handle, CK_ATTRIBUTE *filter, CK_ULONG count)
{
	if (!session.open || handle != SESSION) return CKR_SESSION_HANDLE_INVALID;
	if (session.finding) return CKR_OPERATION_ACTIVE;
	if (!filter && count) return CKR_ARGUMENTS_BAD;
	session.finding = true;
	session.remaining = 0;
	for (CK_OBJECT_HANDLE object = 1; object <= 2 * countKeys; object++) {
		P384Key *key = visible(object);
		if (!key) continue;
		CK_ULONG i;
		for (i = 0; i < count; i++) {
			CK_ATTRIBUTE a = attribute(key, object % 2, filter[i].type);
			if (!a.pValue || !filter[i].pValue || filter[i].ulValueLen != a.ulValueLen ||
			    memcmp(a.pValue, filter[i].pValue, a.ulValueLen) != 0)
				break;
		}
		if (i == count) session.matches[session.remaining++] = object;
	}
	return CKR_OK;
}

CK_RV C_FindObjects(CK_SESSION_HANDLE handle, CK_OBJECT_HANDLE *objects,
    CK_ULONG max, CK_ULONG *count)
{
	if (!session.open || handle != SESSION) return CKR_SESSION_HANDLE_INVALID;
	if (!session.finding) return CKR_OPERATION_NOT_INITIALIZED;
	if (!objects || !count) return CKR_ARGUMENTS_BAD;
	*count = 0;
	while (*count < max && session.remaining)
		objects[(*count)++] = session.matches[--session.remaining];
	return CKR_OK;
}

CK_RV C_FindObjectsFinal(CK_SESSION_HANDLE handle)
{
	if (!session.open || handle != SESSION) return CKR_SESSION_HANDLE_INVALID;
	if (!session.finding) return CKR_OPERATION_NOT_INITIALIZED;
	session.finding = false;
	return CKR_OK;
}

CK_RV C_SignInit(CK_SESSION_HANDLE handle, CK_MECHANISM *mechanism, CK_OBJECT_HANDLE key)
{
	if (!session.open || handle != SESSION) return CKR_SESSION_HANDLE_INVALID;
	if (session.signing) return CKR_OPERATION_ACTIVE;
	if (key % 2 || !visible(key)) return CKR_KEY_HANDLE_INVALID;
	if (!mechanism || mechanism->mechanism != CKM_ECDSA) return CKR_MECHANISM_INVALID;
	if (mechanism->ulParameterLen) return CKR_MECHANISM_PARAM_INVALID;
	session.signing = visible(key);
	return CKR_OK;
}

CK_RV C_Sign(CK_SESSION_HANDLE handle, CK_BYTE *data, CK_ULONG length,
    CK_BYTE *signature, CK_ULONG *size)
{
	if (!session.open || handle != SESSION) return CKR_SESSION_HANDLE_INVALID;
	if (!session.signing) return CKR_OPERATION_NOT_INITIALIZED;
	if (!data || !size || length != DIGEST_SIZE) {
		session.signing = NULL;
		return (!data || !size) ? CKR_ARGUMENTS_BAD : CKR_DATA_LEN_RANGE;
	}
	bool small = signature && *size < SIGNATURE_SIZE;
	*size = SIGNATURE_SIZE;
	if (!signature) return CKR_OK;
	if (small) return CKR_BUFFER_TOO_SMALL;
	P384Key *key = session.signing;
	session.signing = NULL;
	@autoreleasepool {
		if (!signDigest(key, data, signature)) {
			*size = 0;
			return CKR_FUNCTION_FAILED;
		}
	}
	return CKR_OK;
}

__attribute__((visibility("default")))
CK_RV C_GetFunctionList(CK_FUNCTION_LIST **out)
{
	static CK_FUNCTION_LIST functions = {
		.version = {2, 40},
		.C_GetFunctionList = C_GetFunctionList,
		.C_Initialize = C_Initialize,
		.C_Finalize = C_Finalize,
		.C_GetInfo = C_GetInfo,
		.C_GetSlotList = C_GetSlotList,
		.C_GetTokenInfo = C_GetTokenInfo,
		.C_OpenSession = C_OpenSession,
		.C_CloseSession = C_CloseSession,
		.C_Login = C_Login,
		.C_GetAttributeValue = C_GetAttributeValue,
		.C_FindObjectsInit = C_FindObjectsInit,
		.C_FindObjects = C_FindObjects,
		.C_FindObjectsFinal = C_FindObjectsFinal,
		.C_SignInit = C_SignInit,
		.C_Sign = C_Sign,
	};
	if (!out) return CKR_ARGUMENTS_BAD;
	*out = &functions;
	return CKR_OK;
}
