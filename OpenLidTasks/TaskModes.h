// Included by main.m. All media and file monitoring runs as the signed-in user.
#import <AVKit/AVKit.h>
#import <AVFoundation/AVFoundation.h>
#import <IOKit/IOKitLib.h>
#import <dlfcn.h>
#import <sys/event.h>

typedef NS_ENUM(NSInteger, TaskMode) { AITask, DownloadTask, ExportTask, MovieTask, TravelTask };

static NSString *modeName(TaskMode mode) {
    return (@[@"AI 任务合盖运行", @"等待下载", @"等待视频导出", @"电视播放", @"背包保护"])[mode];
}

static BOOL shouldStopForHeat(BOOL travel, NSProcessInfoThermalState heat) {
    return heat >= (travel ? NSProcessInfoThermalStateFair : NSProcessInfoThermalStateSerious);
}

static BOOL isPartialDownload(NSURL *url) {
    return [@[@"download", @"crdownload", @"part"] containsObject:url.pathExtension.lowercaseString];
}

// A descriptor tracks the original item, including Safari's package and a rename with
// a replacement at the old pathname. A download that was cancelled also releases the session.
@interface DownloadWatch : NSObject {
    int _descriptor;
    int _queue;
}
- (instancetype)initWithURL:(NSURL *)url;
- (BOOL)ended;
@end
@implementation DownloadWatch
- (instancetype)initWithURL:(NSURL *)url {
    self = [super init];
    if (self) {
        _queue = -1;
        _descriptor = open(url.fileSystemRepresentation, O_EVTONLY | O_CLOEXEC);
        if (_descriptor < 0) return nil;
        _queue = kqueue();
        if (_queue < 0) return nil;
        struct kevent change;
        EV_SET(&change, _descriptor, EVFILT_VNODE, EV_ADD | EV_CLEAR,
               NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE, 0, NULL);
        if (kevent(_queue, &change, 1, NULL, 0, NULL) < 0) return nil;
    }
    return self;
}
- (BOOL)ended {
    struct kevent event;
    struct timespec immediate = {0, 0};
    while (kevent(_queue, NULL, 0, &event, 1, &immediate) == 1) {
        if (event.fflags & (NOTE_DELETE | NOTE_REVOKE)) return YES;
        if (!(event.fflags & NOTE_RENAME)) continue;
        // A browser may rename the temporary file while it is still downloading (Chrome's
        // "Unconfirmed 123.crdownload" becomes "name.crdownload"). Only a new name without a
        // partial-download extension, or a move to the Trash, means the download is over.
        char path[MAXPATHLEN];
        if (fcntl(_descriptor, F_GETPATH, path) != 0) return YES;
        NSString *now = [NSString stringWithUTF8String:path];
        // The Trash is ~/.Trash on the startup disk and /Volumes/<disk>/.Trashes/<uid> elsewhere.
        if (!now || [now containsString:@"/.Trash/"] || [now containsString:@"/.Trashes/"] || !isPartialDownload([NSURL fileURLWithPath:now])) return YES;
    }
    return NO;
}
- (void)dealloc {
    if (_queue >= 0) close(_queue);
    if (_descriptor >= 0) close(_descriptor);
}
@end

// lsof exposes the access mode of individual descriptors. Other readers (e.g.
// Finder previews) must not hold up completion. An indeterminate scan cannot finish a job.
typedef NS_ENUM(NSInteger, WriterState) { ScanUnknown, NoWriter, HasWriter };
static WriterState parseWriters(NSString *output, int exitCode) {
    NSArray *lines = [output componentsSeparatedByString:@"\n"];
    if ([lines containsObject:@"aw"] || [lines containsObject:@"au"]) return HasWriter;
    if (exitCode == 0 || (exitCode == 1 && !output.length)) return NoWriter;
    return ScanUnknown;
}
static WriterState writersForURL(NSURL *url) {
    struct stat info;
    if (lstat(url.fileSystemRepresentation, &info) != 0) {
        // Gone from a folder that can still be read: the exporter removed or renamed it, so
        // nobody writes it any more. Anything else (an unplugged disk, a network volume that
        // stopped answering) says nothing about the export and must not count as "finished".
        struct stat folder;
        BOOL folderReadable = errno == ENOENT && stat(url.URLByDeletingLastPathComponent.fileSystemRepresentation, &folder) == 0;
        return folderReadable ? NoWriter : ScanUnknown;
    }
    int status = -1;
    NSString *result = run(@"/usr/sbin/lsof", @[@"-nP", @"-Fpa", @"--", url.path], &status);
    return parseWriters(result, status);
}
static BOOL exportEnded(WriterState state, BOOL *sawWriter, NSTimeInterval now, NSTimeInterval *quietSince) {
    if (state == HasWriter) *sawWriter = YES;
    if (state != NoWriter || !*sawWriter) { *quietSince = -1; return NO; }
    if (*quietSince < 0) *quietSince = now;
    return now - *quietSince >= 30;
}
static BOOL lidClosed(void) {
    io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPMrootDomain"));
    if (!service) return NO;
    id flag = CFBridgingRelease(IORegistryEntryCreateCFProperty(service, CFSTR("AppleClamshellState"), kCFAllocatorDefault, 0));
    IOObjectRelease(service);
    return [flag boolValue];
}
typedef int (*LockScreenFunction)(void);
static LockScreenFunction lockFunction(void) {
    static LockScreenFunction function;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *lib = dlopen("/System/Library/PrivateFrameworks/login.framework/Versions/Current/login", RTLD_LAZY);
        if (lib) function = (LockScreenFunction)dlsym(lib, "SACLockScreenImmediate");
    });
    return function;
}
// Whether the console session's screen is locked (the key is absent while unlocked).
static BOOL screenLocked(void) {
    NSDictionary *session = CFBridgingRelease(CGSessionCopyCurrentDictionary());
    return [session[@"CGSSessionScreenIsLocked"] boolValue];
}
static NSScreen *externalScreen(void) {
    for (NSScreen *screen in NSScreen.screens) {
        CGDirectDisplayID display = [screen.deviceDescription[@"NSScreenNumber"] unsignedIntValue];
        if (!CGDisplayIsBuiltin(display)) return screen;
    }
    return nil;
}

static BOOL modeSelfTest(void) {
    if (shouldStopForHeat(NO, NSProcessInfoThermalStateFair) ||
        !shouldStopForHeat(YES, NSProcessInfoThermalStateFair) ||
        !shouldStopForHeat(NO, NSProcessInfoThermalStateSerious)) return NO;
    if (parseWriters(@"p42\nf3\naw\n", 0) != HasWriter ||
        parseWriters(@"p42\nf3\nar\n", 0) != NoWriter ||
        parseWriters(@"unavailable", 1) != ScanUnknown) return NO;
    BOOL saw = NO;
    NSTimeInterval quiet = -1;
    if (exportEnded(NoWriter, &saw, 0, &quiet) || exportEnded(HasWriter, &saw, 1, &quiet) ||
        exportEnded(NoWriter, &saw, 2, &quiet) || exportEnded(ScanUnknown, &saw, 33, &quiet) ||
        exportEnded(NoWriter, &saw, 34, &quiet) || !exportEnded(NoWriter, &saw, 64, &quiet)) return NO;
    NSURL *dir = [[NSURL fileURLWithPath:NSTemporaryDirectory()] URLByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm createDirectoryAtURL:dir withIntermediateDirectories:NO attributes:nil error:nil]) return NO;
    NSURL *part = [dir URLByAppendingPathComponent:@"Unconfirmed 123.crdownload"];
    NSURL *renamed = [dir URLByAppendingPathComponent:@"example.crdownload"];
    NSURL *done = [dir URLByAppendingPathComponent:@"example.bin"];
    BOOL ok = [NSData.data writeToURL:part atomically:NO];
    DownloadWatch *watch = [[DownloadWatch alloc] initWithURL:part];
    ok = ok && isPartialDownload(part) && !isPartialDownload(done) && watch && !watch.ended &&
         [fm moveItemAtURL:part toURL:renamed error:nil] && !watch.ended &&   // still downloading
         [fm moveItemAtURL:renamed toURL:done error:nil] && watch.ended;
    // Export: a file removed from a readable folder has no writer; a path whose folder cannot be
    // reached is unknown, so it cannot complete an export.
    ok = ok && writersForURL([dir URLByAppendingPathComponent:@"removed.mov"]) == NoWriter &&
         writersForURL([dir URLByAppendingPathComponent:@"missing-folder/out.mov"]) == ScanUnknown;
    [fm removeItemAtURL:dir error:nil];
    if (ok) puts("PASS: thermal modes, writer detection, completion grace period, download renames.");
    return ok;
}
