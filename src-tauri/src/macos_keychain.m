// Saved sign-ins are unlocked ONCE per launch, with Touch ID or the Mac password, and stay unlocked until
// Frameleaf quits. Locking the screen, sleep, or a night unattended never ends that: AI help, video and
// backups keep running.
//
// DO NOT put kSecAccessControlUserPresence (or any SecAccessControl) back on these items. macOS then asks
// again on every read and every write, its approval lapses minutes after Touch ID, and everything stops
// the moment the Mac locks. That came back three times; `saved_sign_ins_unlock_once_per_launch` in
// macos_keychain.rs fails if it returns.
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import "macos_keychain.h"

#define KEY(x) ((__bridge id)(x))
static NSString *const service = @"app.frameleaf.desktop";
static LAContext *session;
static bool cancelled;
static bool unlocked; // The person has unlocked saved sign-ins in this launch. Never cleared.
static NSMutableSet<NSString *> *legacyCleared;

static NSMutableDictionary *query(NSString *account) {
    return [@{KEY(kSecClass): KEY(kSecClassGenericPassword), KEY(kSecAttrService): service,
              KEY(kSecAttrAccount): account, KEY(kSecUseDataProtectionKeychain): @YES,
              KEY(kSecUseAuthenticationContext): session} mutableCopy];
}

// AfterFirstUnlock, not WhenUnlocked: background work (AI help, video, backups, the server session) keeps
// reading these while the screen is locked.
#define accessible kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
CFStringRef frameleaf_keychain_accessible(void) { return accessible; }

// Every item, sign-ins included: readable by this app alone, with no check by macOS on each use.
static NSDictionary *protection(void) { return @{KEY(kSecAttrAccessible): KEY(accessible)}; }
bool frameleaf_keychain_rechecks_presence(void) { return protection()[KEY(kSecAttrAccessControl)] != nil; }

static OSStatus add(NSString *account, NSData *value) {
    NSMutableDictionary *item = query(account);
    [item addEntriesFromDictionary:protection()];
    item[KEY(kSecValueData)] = value;
    return SecItemAdd((__bridge CFDictionaryRef)item, NULL);
}

static OSStatus readModern(NSString *account, CFDataRef *output) {
    NSMutableDictionary *item = query(account);
    item[KEY(kSecReturnData)] = @YES;
    return SecItemCopyMatching((__bridge CFDictionaryRef)item, (CFTypeRef *)output);
}

// Whether macOS hands the item over with no approval at all, as it must while the Mac is locked.
static bool readable(NSString *account) {
    LAContext *nobody = [[LAContext alloc] init];
    nobody.interactionNotAllowed = YES;
    NSMutableDictionary *item = query(account);
    item[KEY(kSecUseAuthenticationContext)] = nobody;
    item[KEY(kSecReturnData)] = @YES;
    CFTypeRef data = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)item, &data);
    if (data) CFRelease(data);
    return !status;
}

// Items saved by earlier versions were WhenUnlocked, and sign-ins asked for user presence on every use.
// Move each once a launch, with the bytes a read just returned; a refusal is retried next launch.
static NSMutableSet<NSString *> *upgraded;
static void upgrade(NSString *account, NSData *value) {
    if ([upgraded containsObject:account]) return;
    [upgraded addObject:account];
    SecItemUpdate((__bridge CFDictionaryRef)query(account), (__bridge CFDictionaryRef)protection());
    if (readable(account)) return;
    // macOS would not change the item in place: replace it with the same bytes.
    if (!SecItemDelete((__bridge CFDictionaryRef)query(account))) add(account, value);
}

// Right after the unlock, while macOS still honours it, take user presence off every item an earlier
// version saved, so none is left to be refused later. Never prompts: one it cannot read is moved by the
// next read the person approves.
static void upgradeAll(void) {
    CFTypeRef found = NULL;
    NSDictionary *all = @{KEY(kSecClass): KEY(kSecClassGenericPassword), KEY(kSecAttrService): service,
                          KEY(kSecUseDataProtectionKeychain): @YES, KEY(kSecUseAuthenticationContext): session,
                          KEY(kSecMatchLimit): KEY(kSecMatchLimitAll), KEY(kSecReturnAttributes): @YES};
    if (SecItemCopyMatching((__bridge CFDictionaryRef)all, &found)) return;
    BOOL asked = session.interactionNotAllowed;
    session.interactionNotAllowed = YES;
    for (NSDictionary *item in (NSArray *)CFBridgingRelease(found)) {
        NSString *account = item[KEY(kSecAttrAccount)];
        if (![account isKindOfClass:[NSString class]]) continue;
        CFDataRef data = NULL;
        if (!readModern(account, &data)) upgrade(account, CFBridgingRelease(data));
    }
    session.interactionNotAllowed = asked;
}

// The one question per launch. Only a foreground read asks; background work waits for it, then never
// waits again.
static OSStatus unlock(bool interactive) {
    if (unlocked) return errSecSuccess;
    if (!interactive) return errSecInteractionNotAllowed;
    // A Mac with no password has nothing to ask with: its owner is never locked out.
    if ([session canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:NULL]) {
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        __block bool confirmed = false;
        [session evaluatePolicy:LAPolicyDeviceOwnerAuthentication
                localizedReason:@"unlock your saved Frameleaf sign-in"
                          reply:^(BOOL success, NSError *_Nullable failure) {
                              (void)failure;
                              confirmed = success;
                              dispatch_semaphore_signal(done);
                          }];
        dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
        if (!confirmed) return errSecUserCanceled;
    }
    unlocked = true;
    upgradeAll();
    return errSecSuccess;
}

// Limit legacy lookup to exactly the user-domain default Keychain used by keyring 3.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static OSStatus legacy(NSString *account, bool remove, bool interactive, NSData **value, NSData *expected) {
    Boolean previous;
    OSStatus status = SecKeychainGetUserInteractionAllowed(&previous);
    if (status) return status;
    status = SecKeychainSetUserInteractionAllowed(previous && interactive);
    if (status) return status;
    SecKeychainRef keychain = NULL;
    SecKeychainItemRef item = NULL;
    UInt32 size = 0;
    void *bytes = NULL;
    status = SecKeychainCopyDomainDefault(kSecPreferencesDomainUser, &keychain);
    if (!status) {
        status = SecKeychainFindGenericPassword(keychain, (UInt32)[service lengthOfBytesUsingEncoding:NSUTF8StringEncoding],
            service.UTF8String, (UInt32)[account lengthOfBytesUsingEncoding:NSUTF8StringEncoding], account.UTF8String,
            remove && !expected ? NULL : &size, remove && !expected ? NULL : &bytes, &item);
    }
    if (!status) {
        if (remove) {
            // An older installed version might have updated the classic record since migration.
            if (!expected || (expected.length == size && !memcmp(bytes, expected.bytes, size)))
                status = SecKeychainItemDelete(item);
            else status = errSecDataNotAvailable;
        }
        else *value = [NSData dataWithBytes:bytes length:size];
    }
    if (bytes) SecKeychainItemFreeContent(NULL, bytes);
    if (item) CFRelease(item);
    if (keychain) CFRelease(keychain);
    OSStatus restored = SecKeychainSetUserInteractionAllowed(previous);
    return restored ? restored : status;
}
#pragma clang diagnostic pop

static OSStatus readAccount(NSString *account, bool interactive, CFDataRef *output) {
    OSStatus status = readModern(account, output);
    if (!status && [legacyCleared containsObject:account]) return status;
    if (status != errSecItemNotFound && status != errSecSuccess) return status;
    if (status == errSecItemNotFound) {
        NSData *old = nil;
        status = legacy(account, false, false, &old, nil);
        bool approvedLegacy = status == errSecInteractionNotAllowed && interactive;
        if (approvedLegacy) status = legacy(account, false, true, &old, nil);
        if (status) return status;
        status = add(account, old);
        if (status && status != errSecDuplicateItem) return status;
        bool inserted = status == errSecSuccess;
        if (inserted && approvedLegacy) {
            // The OS just authorized this legacy read. Retain the original until a modern read succeeds.
            *output = (__bridge_retained CFDataRef)old;
            return errSecSuccess;
        }
        // A racing insert wins; only its real ACL can authorize returning bytes.
        status = readModern(account, output);
        if (status) return status;
        if (inserted && ![old isEqual:(__bridge NSData *)*output]) {
            CFRelease(*output);
            *output = NULL;
            return errSecDecode;
        }
    }
    // Resume an interrupted migration only after the new protected item is readable.
    status = legacy(account, true, false, NULL, (__bridge NSData *)*output);
    if (!status || status == errSecItemNotFound) [legacyCleared addObject:account];
    // A locked legacy ACL delays cleanup, not a separately authorized modern read.
    return errSecSuccess;
}

OSStatus frameleaf_keychain(FrameleafKeychainOperation operation, const char *name, bool presence, unsigned prompt,
                            const void *bytes, size_t size, CFDataRef *output) {
    @autoreleasepool {
        @synchronized ([LAContext class]) {
            if (!session) session = [[LAContext alloc] init];
            if (!legacyCleared) legacyCleared = [NSMutableSet set];
            if (!upgraded) upgraded = [NSMutableSet set];
            // Concurrent startup reads share both a successful context and a cancellation until an explicit retry.
            if (prompt == 2) cancelled = false; // An explicit user retry re-arms the sheet.
            bool interactive = prompt != 0 && !cancelled;
            session.interactionNotAllowed = !interactive || !presence;
            session.localizedReason = @"Unlock your saved Frameleaf sign-in";
            NSString *account = [NSString stringWithUTF8String:name];
            if (!account.length) return errSecParam;
            // `presence` marks a sign-in the person unlocks: once per launch, here, and not again.
            bool reads = operation == FrameleafKeychainRead || operation == FrameleafKeychainConfirm;
            OSStatus status = presence && reads ? unlock(interactive) : errSecSuccess;
            if (status) {
                // Still locked: nothing is read.
            } else if (operation == FrameleafKeychainRead) {
                status = readAccount(account, interactive, output);
                if (!status) upgrade(account, (__bridge NSData *)*output);
            } else if (operation == FrameleafKeychainConfirm) {
                // Verify the item just written; never consult a legacy item in its place.
                status = readModern(account, output);
            } else if (operation == FrameleafKeychainWrite) {
                NSData *value = [NSData dataWithBytesNoCopy:(void *)bytes length:size freeWhenDone:NO];
                status = add(account, value);
                if (status == errSecDuplicateItem) {
                    // An item an earlier version saved, overwritten before any read upgraded it, would
                    // keep WhenUnlocked and fail on a locked Mac: the update moves its protection too.
                    NSMutableDictionary *update = [@{KEY(kSecValueData): value} mutableCopy];
                    [update addEntriesFromDictionary:protection()];
                    status = SecItemUpdate((__bridge CFDictionaryRef)query(account), (__bridge CFDictionaryRef)update);
                    // An item an earlier version saved may refuse the access change; the data still goes.
                    if (status)
                        status = SecItemUpdate((__bridge CFDictionaryRef)query(account),
                            (__bridge CFDictionaryRef)@{KEY(kSecValueData): value});
                }
            } else if (operation == FrameleafKeychainDelete) {
                // Delete legacy first so an interrupted sign-out can never resurrect an old grant.
                status = legacy(account, true, false, NULL, nil);
                if (!status || status == errSecItemNotFound)
                    status = SecItemDelete((__bridge CFDictionaryRef)query(account));
            } else {
                return errSecParam;
            }
            session.interactionNotAllowed = YES;
            if (status == errSecUserCanceled || (interactive && status == errSecAuthFailed)) {
                cancelled = true;
                [session invalidate];
                session = nil;
            }
            return status;
        }
    }
}
