#import <Foundation/Foundation.h>
#include <stdbool.h>

// FL-868: Keep offline's "Remove These Files…" puts copies in the Bin, where they can still be got back.
bool frameleaf_move_to_trash(const char *path) {
    @autoreleasepool {
        NSString *string = [NSString stringWithUTF8String:path];
        if (string == nil) {
            return false;
        }
        NSURL *url = [NSURL fileURLWithPath:string isDirectory:NO];
        return [NSFileManager.defaultManager trashItemAtURL:url resultingItemURL:nil error:nil];
    }
}
