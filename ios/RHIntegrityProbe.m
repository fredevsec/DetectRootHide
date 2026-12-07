#import "RHIntegrityProbe.h"

#import <TargetConditionals.h>

#if TARGET_OS_IOS && !TARGET_OS_SIMULATOR && !TARGET_OS_MACCATALYST
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <stdatomic.h>
#include <string.h>
#include <unistd.h>

enum {
    RootHideLibraryLoaded = 1 << 0,
    RootHidePathLoaded = 1 << 1,
    RootlessPathLoaded = 1 << 2,
};

static atomic_uint observedImages = 0;

static BOOL hasRootHideSystemHook(const char *path) {
    static const char prefix[] = "/usr/lib/systemhook-";
    if (strncmp(path, prefix, sizeof(prefix) - 1) != 0) {
        return NO;
    }
    const char *identifier = path + sizeof(prefix) - 1;
    const size_t digits = strspn(identifier, "0123456789ABCDEF");
    return digits == 16 && strcmp(identifier + digits, ".dylib") == 0;
}

static BOOL hasRootHideDirectory(const char *path) {
    if (strncmp(path, "/private/", sizeof("/private/") - 1) == 0) {
        path += sizeof("/private") - 1;
    }
    const char *prefixes[] = {
        "/var/containers/Bundle/Application/.jbroot-",
        "/var/mobile/Containers/Shared/AppGroup/.jbroot-",
    };
    for (size_t index = 0; index < sizeof(prefixes) / sizeof(prefixes[0]); index++) {
        const size_t length = strlen(prefixes[index]);
        if (strncmp(path, prefixes[index], length) == 0) {
            const char *suffix = path + length;
            const size_t digits = strspn(suffix, "0123456789abcdefABCDEF");
            return digits == 16 && suffix[digits] == '/';
        }
    }
    return NO;
}

static void recordLoadedImage(const struct mach_header *header, intptr_t slide) {
    (void)slide;
    Dl_info image = {0};
    if (dladdr(header, &image) == 0 || image.dli_fname == NULL) {
        return;
    }

    const char *path = image.dli_fname;
    const char *lastSlash = strrchr(path, '/');
    const char *name = lastSlash == NULL ? path : lastSlash + 1;
    unsigned flags = 0;
    if (strcmp(name, "roothidehooks.dylib") == 0
        || strcmp(name, "libroothider.dylib") == 0
        || hasRootHideSystemHook(path)) {
        flags |= RootHideLibraryLoaded;
    }
    if (hasRootHideDirectory(path)) {
        flags |= RootHidePathLoaded;
    }
    if (strncmp(path, "/var/jb/", sizeof("/var/jb/") - 1) == 0
        || strncmp(path, "/private/var/jb/", sizeof("/private/var/jb/") - 1) == 0) {
        flags |= RootlessPathLoaded;
    }
    if (flags != 0) {
        atomic_fetch_or(&observedImages, flags);
    }
}
#endif

@implementation RHIntegrityProbe

+ (NSDictionary<NSString *, id> *)assess {
#if TARGET_OS_IOS && !TARGET_OS_SIMULATOR && !TARGET_OS_MACCATALYST
    static dispatch_once_t observer;
    dispatch_once(&observer, ^{
        _dyld_register_func_for_add_image(recordLoadedImage);
    });

    const unsigned images = atomic_load(&observedImages);
    NSMutableArray<NSString *> *signals = [NSMutableArray array];
    if ((images & RootHideLibraryLoaded) != 0) {
        [signals addObject:@"roothide_library_loaded"];
    }
    if ((images & RootHidePathLoaded) != 0) {
        [signals addObject:@"roothide_path_loaded"];
    }
    if ((images & RootlessPathLoaded) != 0) {
        [signals addObject:@"rootless_path_loaded"];
    }
    if (access("/var/jb", F_OK) == 0) {
        [signals addObject:@"rootless_path_visible"];
    }
    return @{
        @"status": signals.count == 0 ? @"no_visible_indicators" : @"indicators_found",
        @"signals": [signals copy],
    };
#else
    return @{@"status": @"unsupported", @"signals": @[]};
#endif
}

@end
