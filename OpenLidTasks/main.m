#import <Cocoa/Cocoa.h>
#import <IOKit/pwr_mgt/IOPMLib.h>
#import <CommonCrypto/CommonDigest.h>
#import <signal.h>
#import <sys/stat.h>
#import <sys/time.h>
#import <unistd.h>
#import <errno.h>
#import <fcntl.h>
#import <poll.h>
#import <time.h>
#import <sys/wait.h>
#import <sys/sysctl.h>
#import <libproc.h>
#import <spawn.h>

extern char **environ;

// SHA-256 of the helper executable this app was built with (set by build.sh; empty in the helper itself).
#ifndef HELPER_SHA256
#define HELPER_SHA256 ""
#endif

static NSString *const StateDir = @"/var/run/local.openlidtasks.session";
// Session lock: the watchdog holds an fcntl write lock on this root-owned 0644 file for its whole
// life, and the kernel drops it when the holder dies. Other processes cannot take an fcntl write
// lock (that needs a descriptor opened for writing), but they can flock() the file, which a probe
// also reports as a write lock. So a lock only counts as "a session is running" when the kernel
// names its holder and that process belongs to root. The watchdog also touches the file's mtime
// every round as a progress stamp the guardian watches.
static NSString *const LockPath = @"/var/run/local.openlidtasks.session/session.lock";
// Written right before the watchdog sets SleepDisabled=1, removed once sleep is confirmed
// restored. /var/db is root-only and survives restarts, so a killed watchdog or a forced
// restart still leaves a record that the flag is ours to undo.
static NSString *const MarkerPath = @"/var/db/local.openlidtasks.sleep-disabled";
// Everything that runs as root runs from this copy of the helper executable. Every folder on the
// way to it is writable by root only, so no other program can replace it. The app (which runs as
// the user, from a folder the user can change) installs it with one administrator prompt and
// never asks for the password unless the installed file's SHA-256 matches the helper it was built with.
static NSString *const HelperDir = @"/Library/PrivilegedHelperTools";
static NSString *const HelperName = @"local.openlidtasks.helper";
static NSString *const HelperPath = @"/Library/PrivilegedHelperTools/local.openlidtasks.helper";
static char *const minimalEnvironment[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", NULL};
// Automatic mode: a launchd service (root) that keeps the Mac awake whenever an AI app asks the
// system not to idle-sleep, so the lid can be closed at any time without starting a session.
static NSString *const AutoLabel = @"local.openlidtasks.auto";
static NSString *const AutoPlistPath = @"/Library/LaunchDaemons/local.openlidtasks.auto.plist";
static NSString *const AutoStatusPath = @"/var/run/local.openlidtasks.session/auto.json";
// Switches the app (running as the user) sets for the service without a password. They can only
// ever make the Mac sleep more, never less, so anyone being able to create them is harmless.
static NSString *const SharedDir = @"/Users/Shared/OpenLidTasks";
static NSString *const AutoOffPath = @"/Users/Shared/OpenLidTasks/auto-off";
static NSString *const AutoPausePath = @"/Users/Shared/OpenLidTasks/sleep-this-time";
static const double AutoGrace = 120;            // keep awake this long after the last AI request
static const double AutoMaxKeep = 8 * 3600;     // then allow sleep until the lid is opened again
static const double AutoPauseExpiry = 12 * 3600;
static volatile sig_atomic_t interrupted = 0;
static void onSignal(int value) { interrupted = value; }

// Seconds on clocks that ignore wall-clock changes. The continuous clock keeps counting while
// the Mac sleeps; the awake clock stops. Their difference grows by exactly the time spent asleep.
static double continuousNow(void) { return (double)clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1e9; }
static double awakeNow(void) { return (double)clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1e9; }

// Runs a tool and returns its combined output. A tool that has not finished after `timeout`
// seconds is killed and reported with status -1. Uses posix_spawn and poll instead of NSTask:
// no autoreleased pipes pile up in the run-loop-less watchdog, and the GUI's run loop is not
// spun while waiting. The tool gets a fixed minimal environment and only descriptors 0, 1, 2.
// (A tool whose own child keeps the pipe open would wait for the full timeout; pmset and lsof
// start no children.)
static NSString *runWithTimeout(NSString *path, NSArray<NSString *> *arguments, int *status, double timeout) {
    int code = -1;
    int fds[2];
    if (pipe(fds) != 0) { if (status) *status = -1; return @""; }
    NSUInteger count = arguments.count;
    char **argv = calloc(count + 2, sizeof(char *));
    argv[0] = strdup(path.fileSystemRepresentation);
    for (NSUInteger i = 0; i < count; i++) argv[i + 1] = strdup(arguments[i].UTF8String ?: "");
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, fds[1], STDERR_FILENO);
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT);
    pid_t pid = -1;
    int spawned = posix_spawn(&pid, argv[0], &actions, &attr, argv, minimalEnvironment);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    for (NSUInteger i = 0; i <= count; i++) free(argv[i]);
    free(argv);
    close(fds[1]);
    NSMutableData *output = [[NSMutableData alloc] init];
    if (spawned == 0) {
        double limit = awakeNow() + timeout;
        BOOL timedOut = NO;
        char buffer[4096];
        for (;;) {
            double left = limit - awakeNow();
            if (left <= 0) { timedOut = YES; break; }
            struct pollfd poller = {fds[0], POLLIN, 0};
            int ready = poll(&poller, 1, (int)(left * 1000) + 1);
            if (ready < 0) { if (errno == EINTR) continue; break; }
            if (ready == 0) continue;
            ssize_t n = read(fds[0], buffer, sizeof buffer);
            if (n > 0) [output appendBytes:buffer length:(NSUInteger)n];
            else if (n == 0) break;
            else if (errno != EINTR) break;
        }
        int result = 0;
        for (;;) {
            pid_t done = waitpid(pid, &result, WNOHANG);
            if (done == pid) break;
            if (done < 0 && errno != EINTR) { result = -1; break; }
            if (timedOut || awakeNow() >= limit) { timedOut = YES; kill(pid, SIGKILL); while (waitpid(pid, &result, 0) < 0 && errno == EINTR) {} break; }
            usleep(10000);
        }
        if (!timedOut && result != -1 && WIFEXITED(result)) code = WEXITSTATUS(result);
    }
    close(fds[0]);
    if (status) *status = code;
    return [[NSString alloc] initWithData:output encoding:NSUTF8StringEncoding] ?: @"";
}
static NSString *run(NSString *path, NSArray<NSString *> *arguments, int *status) {
    return runWithTimeout(path, arguments, status, 15);
}
#import "TaskModes.h"

// The dictionary pmset prints as "System-wide power settings" (IOKit, not in the public headers).
// It comes back whole or not at all, unlike pmset's text output, which can be cut short.
extern CFDictionaryRef IOPMCopySystemPowerSettings(void);
// Unknown means the setting could not be read. Callers decide what an unknown result means
// instead of silently treating it as "off".
typedef NS_ENUM(NSInteger, SleepFlag) { SleepFlagUnknown, SleepFlagOff, SleepFlagOn };
static SleepFlag sleepFlagFromSettings(NSDictionary *settings) {
    if (![settings isKindOfClass:NSDictionary.class]) return SleepFlagUnknown;  // the call failed
    id value = settings[@"SleepDisabled"];
    if (!value) return SleepFlagOff;  // not set: the default, sleep is allowed
    if (![value isKindOfClass:NSNumber.class]) return SleepFlagUnknown;
    return [value boolValue] ? SleepFlagOn : SleepFlagOff;
}
static SleepFlag sleepFlag(void) { return sleepFlagFromSettings(CFBridgingRelease(IOPMCopySystemPowerSettings())); }
static BOOL disabled(void) { return sleepFlag() == SleepFlagOn; }
static BOOL setDisabled(BOOL value) {
    int status = -1;
    run(@"/usr/bin/pmset", @[@"-a", @"disablesleep", value ? @"1" : @"0"], &status);
    return status == 0 && sleepFlag() == (value ? SleepFlagOn : SleepFlagOff);
}
// The lock descriptor of this process when it holds the session lock; its mtime is the progress stamp.
static int progressFd = -1;
static void stampProgress(void) { if (progressFd >= 0) futimes(progressFd, NULL); }
// Runs disablesleep 0 even when the current state cannot be read; YES only once "off" is confirmed.
static BOOL restoreSleep(int attempts, unsigned pause) {
    for (int attempt = 0; attempt < attempts; attempt++) {
        BOOL done = NO;
        @autoreleasepool { done = setDisabled(NO); }
        stampProgress();
        if (done) return YES;
        if (attempt + 1 < attempts) sleep(pause);
    }
    return NO;
}
typedef NS_ENUM(NSInteger, BatteryState) { BatteryUnknown, BatteryOK, BatteryLow };
static BatteryState batteryStateFromOutput(NSString *output, int status, NSInteger limit) {
    if (status != 0 || ![output containsString:@"Now drawing from '"]) return BatteryUnknown;
    if ([output containsString:@"'AC Power'"]) return BatteryOK;
    if (![output containsString:@"'Battery Power'"]) return BatteryUnknown;
    NSRegularExpression *regex = [NSRegularExpression regularExpressionWithPattern:@"(\\d+)%" options:0 error:NULL];
    NSTextCheckingResult *match = [regex firstMatchInString:output options:0 range:NSMakeRange(0, output.length)];
    if (!match) return BatteryUnknown;
    return [[output substringWithRange:[match rangeAtIndex:1]] integerValue] <= limit ? BatteryLow : BatteryOK;
}
static BatteryState batteryStateWithin(NSInteger limit, double timeout) {
    int status = -1;
    NSString *output = runWithTimeout(@"/usr/bin/pmset", @[@"-g", @"batt"], &status, timeout);
    return batteryStateFromOutput(output, status, limit);
}
static BatteryState batteryState(NSInteger limit) { return batteryStateWithin(limit, 15); }
// Why a session may not start, or nil. An unreadable battery blocks a start: the user is at the Mac and can retry.
static NSString *startBlocker(BatteryState battery, BOOL travel, NSProcessInfoThermalState heat) {
    if (battery == BatteryLow) return @"电量已低于保护阈值，没有开启合盖运行。";
    if (battery == BatteryUnknown) return @"暂时无法读取电池状态，请稍后再试。";
    if (shouldStopForHeat(travel, heat)) return @"系统热状态已触发保护，没有开启合盖运行。";
    return nil;
}

// The app touches the heartbeat file every second from a background thread and deletes it to end
// the session. The watchdog only looks for *changes* of its mtime, timed on the continuous clock,
// so wall-clock jumps cannot end a session. A stale heartbeat means the app process is frozen.
typedef NS_ENUM(NSInteger, HeartbeatState) { HeartbeatMissing, HeartbeatFresh, HeartbeatStale };
typedef struct { struct timespec mtime; double lastChange; } HeartbeatWatch;
static const double HeartbeatLimit = 90;
static HeartbeatState heartbeatCheck(NSString *path, HeartbeatWatch *watch, double now) {
    struct stat info;
    if (stat(path.fileSystemRepresentation, &info) != 0) {
        if (errno == ENOENT) return HeartbeatMissing;  // the app deleted it: the session was ended
        // Any other error may pass: treat it as "no change seen" and let the time limit decide.
        return now - watch->lastChange > HeartbeatLimit ? HeartbeatStale : HeartbeatFresh;
    }
    if (info.st_mtimespec.tv_sec != watch->mtime.tv_sec || info.st_mtimespec.tv_nsec != watch->mtime.tv_nsec) {
        watch->mtime = info.st_mtimespec; watch->lastChange = now;
    }
    return now - watch->lastChange > HeartbeatLimit ? HeartbeatStale : HeartbeatFresh;
}
// Seconds the Mac has spent asleep during this session, as last reported in status.json.
static double reportedSleep = 0;
// When the session ends, on the continuous clock (the app shows the time left from this).
static double sessionLimit = 0;
// Seconds asleep since `base` (continuous minus awake clock) was sampled.
static double sleepSince(double base) { return (continuousNow() - awakeNow()) - base; }
static void writeState(NSString *token, NSString *status, NSString *reason, NSTimeInterval deadline) {
    NSDictionary *state = @{@"token":token ?: @"", @"status":status, @"reason":reason ?: @"",
       @"deadline":@(deadline), @"limit":@(sessionLimit), @"pid":@(getpid()), @"slept":@(reportedSleep)};
    NSData *data = [NSJSONSerialization dataWithJSONObject:state options:0 error:NULL];
    [data writeToFile:[StateDir stringByAppendingPathComponent:@"status.json"] options:NSDataWritingAtomic error:NULL];
}
static NSDictionary *readState(void) {
    NSData *data = [NSData dataWithContentsOfFile:[StateDir stringByAppendingPathComponent:@"status.json"]];
    id state = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL] : nil;
    return [state isKindOfClass:NSDictionary.class] ? state : nil;
}

static BOOL markerExists(void) {
    struct stat info;
    return lstat(MarkerPath.fileSystemRepresentation, &info) == 0;
}
static BOOL writeMarker(NSString *token) {
    int fd = open(MarkerPath.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return NO;
    NSData *data = [token dataUsingEncoding:NSUTF8StringEncoding];
    BOOL ok = write(fd, data.bytes, data.length) == (ssize_t)data.length && fsync(fd) == 0;
    close(fd);
    return ok;
}
static void removeMarker(void) { unlink(MarkerPath.fileSystemRepresentation); }
// The token of the session that set the flag, or nil.
static NSString *markerToken(void) {
    NSData *data = [NSData dataWithContentsOfFile:MarkerPath];
    if (!data.length || data.length > 64) return nil;
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

static struct flock lockRange(short type) {
    struct flock range;
    memset(&range, 0, sizeof range);
    range.l_type = type; range.l_whence = SEEK_SET;
    return range;
}
// The user a process runs as, or -1 when there is no such process. Readable without privileges.
static int processOwner(pid_t pid) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    struct kinfo_proc info;
    size_t size = sizeof info;
    if (pid <= 0 || sysctl(mib, 4, &info, &size, NULL, 0) != 0 || size == 0) return -1;
    return (int)info.kp_eproc.e_ucred.cr_uid;
}
// YES while a process of user `owner` holds an fcntl write lock on the file. A flock() by any
// other program shows up as a write lock without a holder (l_pid is -1) and does not count.
// Probing takes no lock, so it never gets in the way of the watchdog. Do not call it from a
// process that holds the lock: closing any descriptor of the file drops its own fcntl locks.
static BOOL writeLockHeldAt(const char *path, uid_t owner) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return NO;
    struct flock probe = lockRange(F_RDLCK);
    BOOL held = fcntl(fd, F_GETLK, &probe) == 0 && probe.l_type == F_WRLCK && probe.l_pid > 0 && processOwner(probe.l_pid) == (int)owner;
    close(fd);
    return held;
}
static BOOL sessionLockHeld(void) { return writeLockHeldAt(LockPath.fileSystemRepresentation, 0); }
// Returns the descriptor that holds the write lock (keep it open; never open the file again in
// this process), or -1. Only async-signal-safe calls, so the self-test can use it after fork().
static int acquireWriteLockAt(const char *path, int attempts) {
    int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != geteuid() || fchmod(fd, 0644) != 0) { close(fd); return -1; }
    struct flock lock = lockRange(F_WRLCK);
    for (int attempt = 0; attempt < attempts; attempt++) {
        if (fcntl(fd, F_SETLK, &lock) == 0) return fd;
        if (errno != EAGAIN && errno != EACCES) break;
        usleep(100000);
    }
    close(fd);
    return -1;
}
// SleepDisabled may still be on because one of our sessions ended without restoring it.
static BOOL isOwnLeftover(void) { return markerExists() && !sessionLockHeld(); }

static NSString *shellQuote(NSString *value) { return [NSString stringWithFormat:@"'%@'",[value stringByReplacingOccurrencesOfString:@"'" withString:@"'\\''"]]; }
static NSString *fileSHA256(NSString *path) {
    if (!path) return nil;
    int fd = open(path.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return nil;
    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size > 33554432) { close(fd); return nil; }
    CC_SHA256_CTX context;
    CC_SHA256_Init(&context);
    unsigned char buffer[65536];
    ssize_t n;
    while ((n = read(fd, buffer, sizeof buffer)) > 0) CC_SHA256_Update(&context, buffer, (CC_LONG)n);
    close(fd);
    if (n < 0) return nil;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &context);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [hex appendFormat:@"%02x", digest[i]];
    return hex;
}
// YES when the file and every folder above it, up to /, belong to root, are not symbolic links
// and cannot be written by anyone else. Nothing but root can then replace what the path names.
static BOOL pathChainTrusted(NSString *path) {
    if (![path hasPrefix:@"/"]) return NO;
    for (NSString *current = path; ; current = current.stringByDeletingLastPathComponent) {
        struct stat info;
        if (lstat(current.fileSystemRepresentation, &info) != 0 || S_ISLNK(info.st_mode) || info.st_uid != 0 || (info.st_mode & 0022)) return NO;
        if ([current isEqualToString:@"/"]) return YES;
    }
}
// The installed helper is usable only as an executable regular file with mode 755.
static BOOL helperModeOK(NSString *path) {
    struct stat info;
    return lstat(path.fileSystemRepresentation, &info) == 0 && S_ISREG(info.st_mode) && (info.st_mode & 0777) == 0755;
}
static BOOL helperCurrentAt(NSString *path, NSString *sha) {
    return sha.length == 64 && pathChainTrusted(path) && helperModeOK(path) && [fileSHA256(path) isEqualToString:sha];
}
// Shell commands (run as root, system tools only) that install `source` as directory/name. The
// copy goes to a fresh temporary file (unique per run, so two installs never share one), is
// checked against the expected SHA-256, and only then made executable and moved into place, so a
// file swapped in at `source` is never run or exposed. With setOwner, the target folder must
// belong to root and the copy is given to root.
static NSString *helperInstallScript(NSString *source, NSString *directory, NSString *name, NSString *sha, BOOL setOwner) {
    return [NSString stringWithFormat:
        @"umask 077; D=%@; N=%@; S=%@; T=; "
        @"{ /bin/mkdir -p -m 755 \"$D\" && [ -d \"$D\" ] && [ ! -L \"$D\" ] && %@"
        @"[ -f \"$S\" ] && [ ! -L \"$S\" ] && T=$(/usr/bin/mktemp \"$D/.install.XXXXXX\") && /usr/bin/head -c 33554432 \"$S\" > \"$T\" && "
        @"H=$(/sbin/sha256 -q \"$T\" 2>/dev/null || /usr/bin/shasum -a 256 \"$T\" | /usr/bin/cut -d ' ' -f 1) && [ \"$H\" = %@ ] && "
        @"%@/bin/chmod 755 \"$T\" && /bin/mv -f \"$T\" \"$D/$N\" && T= && [ -f \"$D/$N\" ] && [ -x \"$D/$N\" ] && [ ! -L \"$D/$N\" ]; } || "
        @"{ [ -n \"$T\" ] && /bin/rm -f \"$T\"; echo '后台辅助程序安装或校验失败，没有执行任何操作。' >&2; exit 70; }; umask 022",
        shellQuote(directory), shellQuote(name), shellQuote(source),
        setOwner ? @"[ \"$(/usr/bin/stat -f %u \"$D\")\" = 0 ] && " : @"",
        shellQuote(sha), setOwner ? @"/usr/sbin/chown root:wheel \"$T\" && " : @""];
}

// The guardian is a second root process. With the lid closed the app cannot change power
// settings (it runs as the user), so if the watchdog dies (SIGKILL, crash), stops making
// progress or fails to restore sleep, the guardian restores it. The watchdog restarts the
// guardian if it dies.
typedef NS_ENUM(NSInteger, GuardAction) { GuardNothing, GuardUncleanExit, GuardFailedRestore };
// `marker` is the token stored in the marker file: when the status file is missing, damaged or
// from another session, the marker still says whether the flag belongs to this session.
static GuardAction guardAction(NSDictionary *state, NSString *token, NSString *marker) {
    if (![state[@"token"] isEqual:token]) return [marker isEqualToString:token] ? GuardUncleanExit : GuardNothing;
    NSString *status = state[@"status"];
    if ([status isEqual:@"active"] || [status isEqual:@"starting"]) return GuardUncleanExit;
    if ([status isEqual:@"handover"]) return GuardFailedRestore;  // the watchdog asked for help
    return GuardNothing;  // "stopped", "recovered", "restoring" or "error": nothing left to do
}
// A pmset that a dying watchdog had started may still write "disabled" just after a restore.
// Restore, then look again a few times and undo such a late write.
static BOOL restoreAndSettle(int attempts, unsigned pause) {
    if (!restoreSleep(attempts, pause)) return NO;
    for (int check = 0; check < 3; check++) {
        sleep(2);
        if (sleepFlag() == SleepFlagOn && !restoreSleep(3, 1)) return NO;
    }
    return YES;
}
static BOOL prepareStateDir(void) {
    struct stat info;
    if (mkdir(StateDir.fileSystemRepresentation, 0755) != 0 && errno != EEXIST) return NO;
    return lstat(StateDir.fileSystemRepresentation, &info) == 0 && S_ISDIR(info.st_mode) && info.st_uid == 0 && !(info.st_mode & 0022);
}
// Starts the installed helper (argv[0] is replaced by its path) detached from the caller: its own
// session, so signals sent to the caller's group do not reach it; /dev/null for input and
// output; no inherited descriptors; the fixed minimal environment.
static pid_t spawnHelper(char *argv[]) {
    argv[0] = (char *)HelperPath.fileSystemRepresentation;
    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr) != 0) return -1;
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT);
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    pid_t pid = -1;
    if (posix_spawn(&pid, argv[0], &actions, &attr, argv, minimalEnvironment) != 0) pid = -1;
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    return pid;
}
static pid_t spawnGuardian(NSString *token, double limit) {
    char owner[16], deadline[32];
    snprintf(owner, sizeof owner, "%d", getpid());
    snprintf(deadline, sizeof deadline, "%.0f", limit);
    char *argv[] = {NULL, "--guard", owner, (char *)token.UTF8String, deadline, NULL};
    return spawnHelper(argv);
}
// Keeps a guardian running (the zombie of a dead one is reaped here). NO when none could be started.
static BOOL ensureGuardian(pid_t *guard, NSString *token, double limit) {
    int status = 0;
    if (*guard > 0 && waitpid(*guard, &status, WNOHANG) != *guard) return YES;
    *guard = spawnGuardian(token, limit);
    return *guard > 0;
}
static int guardian(NSArray<NSString *> *args) {
    if (geteuid() != 0 || args.count != 5) return 2;
    pid_t watch = (pid_t)[args[2] intValue]; NSString *token = args[3];
    double deadline = [args[4] doubleValue];  // on the continuous clock
    if (watch <= 1 || token.length != 36 || deadline <= 0) return 2;
    // At shutdown the watchdog restores sleep itself; the guardian just waits for it to exit.
    signal(SIGTERM, SIG_IGN); signal(SIGINT, SIG_IGN); signal(SIGHUP, SIG_IGN);
    // The guardian is the watchdog's child; once the watchdog is gone, launchd adopts it. A
    // watchdog that stops touching its progress stamp, or is far past its time limit, is stuck
    // (all its protections are off), so the guardian ends it and takes over.
    char *lockPath = strdup(LockPath.fileSystemRepresentation);
    struct timespec stamp = {0, 0};
    double lastProgress = continuousNow(), sleepBase = lastProgress - awakeNow(), noKillBefore = 0, sleptSeen = 0;
    BOOL stuck = NO;
    while (getppid() == watch) {
        double now = continuousNow();
        // After the Mac slept, the clock has jumped ahead although the watchdog did nothing
        // wrong. Give it a fresh allowance to run its own checks before judging it.
        double asleep = (now - awakeNow()) - sleepBase;
        if (asleep > 5) { sleepBase += asleep; sleptSeen += asleep; lastProgress = now; noKillBefore = now + 90; }
        struct stat info;
        if (stat(lockPath, &info) == 0 &&
            (info.st_mtimespec.tv_sec != stamp.tv_sec || info.st_mtimespec.tv_nsec != stamp.tv_nsec)) {
            stamp = info.st_mtimespec; lastProgress = now;
        }
        if (now >= noKillBefore && (now - lastProgress > 90 || now > deadline + 180)) {
            stuck = YES;
            kill(watch, SIGKILL);
            for (int attempt = 0; attempt < 20 && getppid() == watch; attempt++) usleep(250000);
            break;
        }
        usleep(500000);
    }
    // A stuck watchdog that cannot even be killed still holds the lock; restore without it.
    BOOL unkillable = stuck && getppid() == watch;
    // Otherwise take the session lock before changing anything, so a session that starts
    // meanwhile cannot be undone halfway. If a write lock is still held after a few seconds, a
    // new session owns the setting. If the lock cannot be taken only because of read locks
    // (which any process can place), restore anyway.
    int lockFd = unkillable ? -1 : acquireWriteLockAt(lockPath, 50);
    if (lockFd < 0 && !unkillable && writeLockHeldAt(lockPath, 0)) return 0;
    progressFd = lockFd;
    NSDictionary *state = readState();
    GuardAction action = guardAction(state, token, markerToken());
    if (action == GuardNothing) return 0;
    BOOL mine = [state[@"token"] isEqual:token];  // otherwise only the marker identified this session
    NSTimeInterval shown = mine ? [state[@"deadline"] doubleValue] : 0;
    sessionLimit = deadline;
    // The watchdog reports sleep it noticed; the guardian may have seen more (for example when
    // the watchdog never ran again after the Mac woke).
    reportedSleep = MAX(mine ? [state[@"slept"] doubleValue] : 0, sleptSeen);
    NSString *original = mine && [state[@"reason"] isKindOfClass:NSString.class] ? state[@"reason"] : @"";
    // The watchdog could not confirm its own restore, but sleep is in fact back to normal.
    if (action == GuardFailedRestore && sleepFlag() == SleepFlagOff) {
        removeMarker();
        writeState(token, @"stopped", original, shown);
        return 0;
    }
    // Tell the app that the session is over and who is restoring, before the slow part.
    writeState(token, @"restoring", @"后备守护进程正在恢复正常休眠…", shown);
    // Do not trust a failed read here: run disablesleep 0 until "off" is confirmed.
    BOOL restored = restoreAndSettle(10, 3);
    if (restored) removeMarker();
    NSString *reason = !restored ? @"无法恢复正常休眠，系统休眠仍被禁用。"
        : stuck ? @"看护进程没有响应，后备守护进程已结束它并恢复正常休眠。合盖任务提前结束。"
        : action == GuardUncleanExit ? @"看护进程意外退出，后备守护进程已恢复正常休眠。合盖任务提前结束。"
        : [NSString stringWithFormat:@"%@%@看护进程没能恢复休眠，已由后备守护进程恢复。", original, original.length ? @"。" : @""];
    writeState(token, restored ? @"recovered" : @"error", reason, shown);
    return restored ? 0 : 7;
}

static NSString *const StaleReason = @"应用超过 90 秒没有响应";
// One pass of the watchdog's checks. Returns why the session must end, or nil to continue.
// A single unreadable pmset result never ends a closed-lid session; three rounds in a row do.
static NSString *sessionCheck(pid_t owner, NSString *heartbeat, HeartbeatWatch *watch, BOOL travel, int *unknownBattery, int *flagFailures) {
    if (kill(owner, 0) != 0 && errno == ESRCH) return @"应用已退出";
    HeartbeatState beat = heartbeatCheck(heartbeat, watch, continuousNow());
    if (beat == HeartbeatMissing) return @"应用已结束会话";
    if (beat == HeartbeatStale) return StaleReason;
    BatteryState battery = batteryState(travel ? 40 : 20);
    if (battery == BatteryLow) return @"电量保护已触发";
    *unknownBattery = battery == BatteryUnknown ? *unknownBattery + 1 : 0;
    if (*unknownBattery >= 3) return @"连续无法读取电池状态，按电量保护结束";
    if (shouldStopForHeat(travel, NSProcessInfo.processInfo.thermalState)) return @"温度保护已触发";
    // macOS may clear this setting on its own (for example when the power source changes).
    SleepFlag flag = sleepFlag();
    BOOL ok = flag == SleepFlagOn || (flag == SleepFlagOff && setDisabled(YES));
    *flagFailures = ok ? 0 : *flagFailures + 1;
    if (*flagFailures >= 3) return @"macOS 不再允许合盖运行";
    return nil;
}
static int watchdog(NSArray<NSString *> *args) {
    if (geteuid() != 0 || args.count != 7) return 2;
    pid_t owner = (pid_t)[args[2] intValue]; NSString *token = args[3], *heartbeat = args[4];
    NSInteger seconds = [args[5] integerValue];
    BOOL travel = [args[6] isEqualToString:@"travel"];
    if (!travel && ![args[6] isEqualToString:@"standard"]) return 2;
    if (owner <= 1 || token.length != 36 || seconds < 60 || seconds > (travel ? 14400 : 28800) || ![[NSFileManager defaultManager] fileExistsAtPath:heartbeat]) return 2;
    if (!prepareStateDir()) return 3;
    // Held until this process exits. Never open LockPath again here (that would drop the lock).
    int lockFd = acquireWriteLockAt(LockPath.fileSystemRepresentation, 20);
    if (lockFd < 0) return 4;
    progressFd = lockFd; stampProgress();
    NSTimeInterval deadline = NSDate.date.timeIntervalSince1970 + seconds;  // wall-clock copy, for reference only
    double limit = continuousNow() + seconds;                               // what the watchdog obeys
    sessionLimit = limit;
    // A session of ours was killed, or the Mac was force-restarted, before sleep was restored.
    if (markerExists()) {
        if (!restoreSleep(3, 1)) { writeState(token, @"error", @"上次会话遗留的休眠设置无法恢复。请在终端运行：sudo pmset -a disablesleep 0", deadline); return 5; }
        removeMarker();
    }
    NSString *blocker = startBlocker(batteryState(travel ? 40 : 20), travel, NSProcessInfo.processInfo.thermalState);
    if (blocker) { writeState(token, @"error", blocker, deadline); return 5; }
    SleepFlag flag = sleepFlag();
    if (flag != SleepFlagOff) {
        writeState(token, @"error", flag == SleepFlagOn ? @"另一个工具已禁用系统休眠。请先在该工具中结束会话。" : @"暂时无法读取电源设置，请稍后再试。", deadline);
        return 5;
    }
    signal(SIGTERM, onSignal); signal(SIGINT, onSignal); signal(SIGHUP, onSignal);
    writeState(token, @"starting", @"正在开启合盖运行", deadline);
    // Never disable sleep without the process that restores it if this one dies.
    pid_t guard = -1;
    if (!ensureGuardian(&guard, token, limit) && !ensureGuardian(&guard, token, limit)) {
        writeState(token, @"error", @"无法启动后备守护进程，没有开启合盖运行。", deadline); return 6;
    }
    if (!writeMarker(token)) { writeState(token, @"error", @"无法记录会话状态，没有开启合盖运行。", deadline); return 6; }
    if (!setDisabled(YES)) {
        BOOL restored = restoreSleep(3, 1);
        // Hand over only to a guardian that is running; with none, keep retrying here.
        if (!restored && !ensureGuardian(&guard, token, limit)) restored = restoreSleep(10, 3);
        if (restored) { removeMarker(); writeState(token, @"error", @"macOS 没有开启合盖运行。", deadline); }
        else if (guard > 0) writeState(token, @"handover", @"macOS 没有开启合盖运行，也暂时无法确认休眠已恢复；后备守护进程会继续重试", deadline);
        else writeState(token, @"error", @"macOS 没有开启合盖运行，也无法恢复正常休眠，系统休眠仍被禁用。", deadline);
        return 6;
    }
    writeState(token, @"active", @"合盖运行已开启", deadline);
    NSString *reason = @"已到设定时限";
    HeartbeatWatch beat = {{0, 0}, continuousNow()};
    int unknownBattery = 0, flagFailures = 0, guardFailures = 0;
    double sleepBase = continuousNow() - awakeNow();
    sleep(3);
    while (!interrupted && continuousNow() < limit) {
        stampProgress();
        // If the Mac slept anyway (macOS cleared the setting, e.g. on a power-source change),
        // nobody was at fault while it was asleep: restart the heartbeat allowance and report it.
        double asleep = sleepSince(sleepBase);
        if (asleep - reportedSleep > 5) {
            reportedSleep = asleep; beat.lastChange = continuousNow(); unknownBattery = 0; flagFailures = 0;
            writeState(token, @"active", @"合盖运行已开启", deadline);
        }
        NSString *stop = nil;
        @autoreleasepool { stop = sessionCheck(owner, heartbeat, &beat, travel, &unknownBattery, &flagFailures); }
        // The Mac fell asleep between the two checks above: not the app's fault, look again next round.
        if (stop == StaleReason && sleepSince(sleepBase) - reportedSleep > 5) stop = nil;
        if (stop) { reason = stop; break; }
        // Without a guardian, a crash of this process would leave sleep disabled with nobody to
        // restore it. If none can be kept running, end the session while this process still can.
        guardFailures = ensureGuardian(&guard, token, limit) ? 0 : guardFailures + 1;
        if (guardFailures >= 3) { reason = @"后备守护进程无法保持运行，为免失去保护已提前结束"; break; }
        if (sleepSince(sleepBase) - reportedSleep > 5) continue;  // just woke: account for it right away
        sleep(3);
    }
    if (interrupted) reason = @"看护进程收到退出信号（例如关机）";
    // Sleep that ended the loop (the time limit passed while asleep) must be reported too.
    reportedSleep = MAX(reportedSleep, sleepSince(sleepBase));
    BOOL restored = restoreSleep(5, 1);
    // Hand over only to a guardian that is running; with none, keep retrying here.
    if (!restored && !ensureGuardian(&guard, token, limit)) restored = restoreSleep(10, 3);
    if (restored) removeMarker();
    writeState(token, restored ? @"stopped" : guard > 0 ? @"handover" : @"error",
               restored || guard > 0 ? reason : @"无法恢复正常休眠，系统休眠仍被禁用。", deadline);
    close(lockFd);
    return restored ? 0 : 7;
}
// Run as root by the app's "恢复正常休眠" button. Only undoes a flag our marker says we set,
// and only while holding the session lock, so it cannot collide with a session that is starting.
static int recoverLeftover(void) {
    if (geteuid() != 0) return 2;
    // The lock's folder is gone after a restart: recreate it, so the lock can be taken and a
    // session that starts meanwhile has to wait instead of being undone.
    int lockFd = prepareStateDir() ? acquireWriteLockAt(LockPath.fileSystemRepresentation, 20) : -1;
    if (lockFd < 0 && writeLockHeldAt(LockPath.fileSystemRepresentation, 0)) { fprintf(stderr, "看护进程仍在运行，可能正在恢复休眠。\n"); return 4; }
    progressFd = lockFd;
    if (!markerExists()) return 0;
    if (!restoreAndSettle(3, 1)) { fprintf(stderr, "无法恢复正常休眠。\n"); return 7; }
    removeMarker();
    NSDictionary *state = readState();
    NSString *status = state[@"status"];
    if ([status isEqual:@"active"] || [status isEqual:@"starting"] || [status isEqual:@"handover"] || [status isEqual:@"restoring"] || [status isEqual:@"error"]) {
        writeState(state[@"token"], @"stopped", @"已清理异常结束的会话", [state[@"deadline"] doubleValue]);
    }
    return 0;
}
// ---- Automatic mode ----

// The apps whose own "do not idle-sleep" requests mean an AI task is running, matched by where
// the requesting executable lives (which covers each app's helper processes too). caffeinate is
// the way to include command-line tools: `caffeinate -i codex …`.
static NSString *watchedAppForPath(NSString *path) {
    NSDictionary<NSString *, NSString *> *apps = @{@"/Applications/ChatGPT.app/": @"Codex", @"/Applications/Codex.app/": @"Codex",
        @"/Applications/Claude.app/": @"Claude", @"/Applications/Antigravity.app/": @"Antigravity"};
    for (NSString *prefix in apps) if ([path hasPrefix:prefix]) return apps[prefix];
    if ([path isEqualToString:@"/usr/bin/caffeinate"]) return @"caffeinate";
    return nil;
}
static BOOL assertionKeepsAwake(id type) {
    return [type isKindOfClass:NSString.class] && [@[@"PreventUserIdleSystemSleep", @"NoIdleSleepAssertion", @"PreventSystemSleep"] containsObject:type];
}
// Names of the watched apps that currently ask the system not to sleep.
static NSArray<NSString *> *busyApps(void) {
    CFDictionaryRef raw = NULL;
    if (IOPMCopyAssertionsByProcess(&raw) != kIOReturnSuccess || !raw) return @[];
    NSDictionary *byProcess = CFBridgingRelease(raw);
    NSMutableOrderedSet<NSString *> *names = [NSMutableOrderedSet orderedSet];
    for (NSNumber *pid in byProcess) {
        BOOL keeps = NO;
        for (NSDictionary *assertion in byProcess[pid]) {
            if ([assertion isKindOfClass:NSDictionary.class] && assertionKeepsAwake(assertion[@"AssertType"])) keeps = YES;
        }
        char path[PROC_PIDPATHINFO_MAXSIZE];
        if (!keeps || ![pid isKindOfClass:NSNumber.class] || proc_pidpath(pid.intValue, path, sizeof path) <= 0) continue;
        NSString *app = watchedAppForPath([NSString stringWithUTF8String:path] ?: @"");
        if (app) [names addObject:app];
    }
    return names.array;
}
// A switch file the app set. maxAge (seconds, by its modification time) makes an old one expire.
static BOOL sharedSwitchOn(NSString *path, double maxAge) {
    struct stat info;
    if (lstat(path.fileSystemRepresentation, &info) != 0) return NO;
    return maxAge <= 0 || NSDate.date.timeIntervalSince1970 - info.st_mtimespec.tv_sec < maxAge;
}
// Why the service must let the Mac sleep although an AI app is busy, or nil.
static NSString *autoBlocker(BOOL off, BOOL paused, BatteryState battery, NSProcessInfoThermalState heat, BOOL capped) {
    if (off) return @"自动模式已关闭";
    if (paused) return @"已允许这次休眠，开盖后恢复自动模式";
    if (battery == BatteryLow) return @"电量低于 20%，允许休眠";
    if (shouldStopForHeat(NO, heat)) return @"系统过热，允许休眠";
    if (capped) return @"已连续保持唤醒 8 小时，允许休眠，开盖后重新计时";
    return nil;
}
static void writeAutoStatus(BOOL keeping, NSArray<NSString *> *busy, NSString *note, NSString *helper) {
    NSDictionary *status = @{@"keeping":@(keeping), @"busy":busy ?: @[], @"note":note ?: @"", @"updated":@(continuousNow()),
        @"pid":@(getpid()), @"helper":helper ?: @""};
    NSData *data = [NSJSONSerialization dataWithJSONObject:status options:0 error:NULL];
    [data writeToFile:AutoStatusPath options:NSDataWritingAtomic error:NULL];
}
// Takes the session lock for one change and returns its descriptor (close it to release), or -1
// while a manual session holds it. Never call sessionLockHeld() while holding it.
static int lockForChange(void) { return acquireWriteLockAt(LockPath.fileSystemRepresentation, 1); }
// The service run by launchd (KeepAlive: launchd restarts it if it ever dies, and on the next
// start it cleans up what it left). A manual session from the app always takes precedence: while
// one holds the session lock, the service does not touch anything.
static int autoDaemon(void) {
    signal(SIGTERM, onSignal); signal(SIGINT, onSignal); signal(SIGHUP, onSignal);
    if (!prepareStateDir()) return 3;
    NSString *helper = fileSHA256(HelperPath);  // lets the app tell when this service is outdated
    BOOL owning = NO, capped = NO, wasClosed = NO;
    double lastBusy = 0, keepingSince = 0;
    int unknownBattery = 0;
    while (!interrupted) {
        @autoreleasepool {
            double now = continuousNow();
            NSArray<NSString *> *busy = busyApps();
            if (busy.count) lastBusy = now;
            BOOL wanted = lastBusy > 0 && now - lastBusy < AutoGrace;
            BOOL closed = lidClosed();
            if (wasClosed && !closed) capped = NO;  // opening the lid starts a new allowance
            wasClosed = closed;
            if (!wanted) capped = NO;
            BatteryState battery = batteryState(20);
            unknownBattery = battery == BatteryUnknown ? unknownBattery + 1 : 0;
            if (unknownBattery >= 3) battery = BatteryLow;  // unreadable for three rounds: be careful
            NSString *blocker = autoBlocker(sharedSwitchOn(AutoOffPath, 0), sharedSwitchOn(AutoPausePath, AutoPauseExpiry),
                                            battery, NSProcessInfo.processInfo.thermalState, capped);
            NSString *note = blocker;
            if (sessionLockHeld()) { owning = NO; note = @"手动合盖会话进行中"; }
            else {
                BOOL keep = wanted && !blocker;
                SleepFlag flag = sleepFlag();
                BOOL change = keep ? !(owning && flag == SleepFlagOn) : (owning || (markerExists() && flag != SleepFlagOff));
                int fd = change ? lockForChange() : -1;
                if (fd >= 0) {
                    if (keep) {
                        if (flag == SleepFlagOn && !owning && !markerExists()) note = @"另一个工具已禁用系统休眠";
                        else if (writeMarker(@"auto") && (flag == SleepFlagOn || setDisabled(YES))) { if (!owning) keepingSince = now; owning = YES; }
                    } else {
                        // Our own flag, or one a crashed session of ours left behind: restore it.
                        if (restoreSleep(3, 1)) { removeMarker(); owning = NO; }
                    }
                    close(fd);
                } else if (!change && !keep && markerExists() && flag == SleepFlagOff && (fd = lockForChange()) >= 0) {
                    removeMarker(); close(fd);  // a stale marker: the flag is already off
                }
                if (owning && now - keepingSince > AutoMaxKeep) capped = YES;  // allows sleep from the next round
            }
            writeAutoStatus(owning, busy, note, helper);
        }
        for (int tick = 0; tick < 10 && !interrupted; tick++) usleep(500000);
    }
    // Stopped by launchd (switched off, removed, updated) or by shutdown: leave sleep as it was.
    if (owning) {
        int fd = acquireWriteLockAt(LockPath.fileSystemRepresentation, 20);
        if (restoreSleep(5, 1)) removeMarker();
        if (fd >= 0) close(fd);
    }
    writeAutoStatus(NO, @[], @"自动模式服务已停止", helper);
    return 0;
}
static NSString *autoPlistContents(void) {
    NSDictionary *plist = @{@"Label":AutoLabel, @"ProgramArguments":@[HelperPath, @"--daemon"],
        @"RunAtLoad":@YES, @"KeepAlive":@YES, @"ThrottleInterval":@10, @"ProcessType":@"Background",
        @"StandardOutPath":@"/dev/null", @"StandardErrorPath":@"/dev/null"};
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:plist format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}
// Root: (re)install the launchd service and start it. The service runs the installed helper,
// which only root can replace.
static int installAuto(void) {
    NSData *data = [autoPlistContents() dataUsingEncoding:NSUTF8StringEncoding];
    NSString *temporary = [AutoPlistPath stringByAppendingString:@".new"];
    unlink(temporary.fileSystemRepresentation);
    int fd = open(temporary.fileSystemRepresentation, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) { fprintf(stderr, "无法写入自动模式服务配置。\n"); return 8; }
    BOOL ok = data && write(fd, data.bytes, data.length) == (ssize_t)data.length && fchown(fd, 0, 0) == 0 && fchmod(fd, 0644) == 0 && fsync(fd) == 0;
    close(fd);
    if (!ok || rename(temporary.fileSystemRepresentation, AutoPlistPath.fileSystemRepresentation) != 0) {
        unlink(temporary.fileSystemRepresentation); fprintf(stderr, "无法写入自动模式服务配置。\n"); return 8;
    }
    int status = 0;
    runWithTimeout(@"/bin/launchctl", @[@"bootout", [@"system/" stringByAppendingString:AutoLabel]], &status, 20);  // an older copy, if any
    NSString *output = runWithTimeout(@"/bin/launchctl", @[@"bootstrap", @"system", AutoPlistPath], &status, 20);
    if (status != 0) { fprintf(stderr, "无法启动自动模式服务：%s\n", output.UTF8String); return 8; }
    return 0;
}
// Root: stop the service (it restores sleep as it exits) and remove it.
static int removeAuto(void) {
    int status = 0;
    runWithTimeout(@"/bin/launchctl", @[@"bootout", [@"system/" stringByAppendingString:AutoLabel]], &status, 30);
    unlink(AutoPlistPath.fileSystemRepresentation);
    return 0;
}

// Every root entry point starts here: fully root (so processes of the user cannot signal it),
// predictable file modes, default child handling and a fixed environment.
static BOOL enterRootMode(void) {
    if (geteuid() != 0 || setgid(0) != 0 || setuid(0) != 0) return NO;
    umask(022);
    signal(SIGCHLD, SIG_DFL);
    environ = (char **)minimalEnvironment;
    return YES;
}
// The app hands its environment to the shell that `do shell script` starts, and a shell acts on
// some variables (SHELLOPTS with PS4, exported functions, …). Keep only what the app itself needs.
static void sanitizeEnvironment(void) {
    NSSet<NSString *> *keep = [NSSet setWithArray:@[@"HOME", @"USER", @"LOGNAME", @"TMPDIR", @"__CF_USER_TEXT_ENCODING", @"__CFBundleIdentifier", @"XPC_SERVICE_NAME", @"XPC_FLAGS", @"COMMAND_MODE"]];
    for (NSString *name in NSProcessInfo.processInfo.environment.allKeys) {
        if (![keep containsObject:name]) unsetenv(name.UTF8String);
    }
    setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin", 1);
}
static NSDictionary *runAppleScript(NSString *command, BOOL administrator) {
    NSString *escaped=[[command stringByReplacingOccurrencesOfString:@"\\" withString:@"\\\\"] stringByReplacingOccurrencesOfString:@"\"" withString:@"\\\""];
    NSString *source=[NSString stringWithFormat:@"do shell script \"%@\"%@",escaped, administrator ? @" with administrator privileges" : @""];
    NSDictionary *error=nil;
    [[[NSAppleScript alloc] initWithSource:source] executeAndReturnError:&error];
    return error;
}
static NSDictionary *runAsAdministrator(NSString *command) { return runAppleScript(command, YES); }

@interface AppDelegate : NSObject <NSApplicationDelegate, NSMenuDelegate>
@property NSStatusItem *item;
@property NSMenu *menu;
@property NSMenuItem *headline;
@property NSMenuItem *detail;
@property NSMenuItem *stopItem;
@property NSMenuItem *recoverItem;
@property NSMenuItem *autoItem;
@property NSMenuItem *pauseItem;
@property NSMenuItem *removeAutoItem;
@property BOOL startedAtLogin;
@property NSDictionary *autoReportCache;   // the automatic-mode service's last report, nil if none
@property BOOL pauseSawLidClosed;
@property NSTimer *timer;
@property NSString *token;
@property NSString *heartbeat;
@property dispatch_source_t beatTimer;
@property id<NSObject> activity;
@property NSString *lastReason;
@property BOOL active;
@property BOOL authorizing;
@property BOOL stopping;
@property BOOL finishing;
@property BOOL resolvingLoss;
@property BOOL quitAfterStop;
@property NSInteger presenting;       // modal alerts currently on screen
@property BOOL leftover;              // our marker is there, no session is running, sleep is not confirmed off
@property BOOL leftoverUnknown;       // ...and the setting could not be read
@property BOOL leftoverChecking;
@property NSTimeInterval stateMissingSince;  // the session's status file is missing or from another session
@property struct timespec lockStamp;          // the session lock's progress stamp as last seen
@property NSTimeInterval lockStampChanged;
@property NSTimeInterval nextLeftoverCheck;
@property NSWindow *window;
@property NSTextField *windowStatus;
@property NSTextField *windowDetail;
@property NSMutableArray<NSButton *> *startButtons;
@property NSButton *windowStop;
@property NSPopUpButton *modePicker;
@property NSPopUpButton *durationPicker;
@property NSTextField *instructions;
@property TaskMode mode;
@property NSURL *target;
@property DownloadWatch *downloadWatch;
@property BOOL scanRunning;
@property BOOL sawWriter;
@property NSTimeInterval quietSince;
@property NSTimeInterval nextScan;
@property BOOL wasClosed;
@property NSInteger lockAttempts;
@property NSTimeInterval nextLockAttempt;
@property AVPlayer *player;
@property NSWindow *movieWindow;
@property NSString *endReason;
@property BOOL endExpected;  // the session ended the way the user asked for (stop, task finished)
@property NSTimeInterval stopRequestedAt;
@property NSTimeInterval lostSince;
@property NSTimeInterval handoverSince;

@end

@implementation AppDelegate
- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    // Thermal state is sampled by the 1-second main-thread timer below. Do not observe
    // NSProcessInfoThermalStateDidChangeNotification here: it is posted on a global queue,
    // and tick: updates AppKit UI, which must only happen on the main thread.
    self.item=[[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
    self.item.button.image=[NSImage imageWithSystemSymbolName:@"laptopcomputer" accessibilityDescription:@"OpenLidTasks"];
    self.item.button.image.template=YES;
    self.menu=[NSMenu new]; self.menu.autoenablesItems=NO; self.menu.delegate=self;
    self.headline=[[NSMenuItem alloc] initWithTitle:@"正常休眠" action:NULL keyEquivalent:@""];
    self.headline.enabled=NO; [self.menu addItem:self.headline];
    self.detail=[[NSMenuItem alloc] initWithTitle:@"选择任务模式和最长运行时间。" action:NULL keyEquivalent:@""];
    self.detail.enabled=NO; [self.menu addItem:self.detail];
    [self.menu addItem:NSMenuItem.separatorItem];
    self.stopItem=[[NSMenuItem alloc] initWithTitle:@"结束并恢复休眠" action:@selector(stop:) keyEquivalent:@""];
    self.stopItem.target=self; self.stopItem.enabled=NO; [self.menu addItem:self.stopItem];
    self.recoverItem=[[NSMenuItem alloc] initWithTitle:@"恢复正常休眠…" action:@selector(recoverFromMenu:) keyEquivalent:@""];
    self.recoverItem.target=self; self.recoverItem.hidden=YES; [self.menu addItem:self.recoverItem];
    [self.menu addItem:NSMenuItem.separatorItem];
    self.autoItem=[self.menu addItemWithTitle:@"自动模式：AI 运行时合盖不休眠" action:@selector(toggleAuto:) keyEquivalent:@""];
    self.autoItem.target=self;
    self.pauseItem=[self.menu addItemWithTitle:@"这次允许休眠（开盖后恢复自动模式）" action:@selector(pauseAuto:) keyEquivalent:@""];
    self.pauseItem.target=self; self.pauseItem.hidden=YES;
    self.removeAutoItem=[self.menu addItemWithTitle:@"卸载自动模式服务…" action:@selector(removeAutoService:) keyEquivalent:@""];
    self.removeAutoItem.target=self; self.removeAutoItem.hidden=YES;
    [self.menu addItem:NSMenuItem.separatorItem];
    NSMenuItem *controls=[self.menu addItemWithTitle:@"打开控制窗口…" action:@selector(showControls:) keyEquivalent:@""];
    controls.target=self;
    NSMenuItem *quit=[self.menu addItemWithTitle:@"退出" action:@selector(quit:) keyEquivalent:@"q"]; quit.target=self;
    self.item.menu=self.menu;
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(screensChanged:) name:NSApplicationDidChangeScreenParametersNotification object:nil];
    self.timer=[NSTimer scheduledTimerWithTimeInterval:1 target:self selector:@selector(tick:) userInfo:nil repeats:YES];
    [NSRunLoop.mainRunLoop addTimer:self.timer forMode:NSRunLoopCommonModes];
    [self tick:nil];  // also starts the first leftover check
    if (!self.startedAtLogin) [self showControls:nil];
}

// ---- Automatic mode (app side) ----
// The service's last report, or nil when it is not installed or has not reported for 30 s.
- (NSDictionary *)autoReport {
    NSData *data=[NSData dataWithContentsOfFile:AutoStatusPath];
    NSDictionary *report=data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL] : nil;
    if (![report isKindOfClass:NSDictionary.class] || continuousNow()-[report[@"updated"] doubleValue]>30) return nil;
    return report;
}
- (BOOL)autoInstalled { struct stat info; return lstat(AutoPlistPath.fileSystemRepresentation,&info)==0; }
- (BOOL)autoOff { return sharedSwitchOn(AutoOffPath,0); }
- (BOOL)autoKeeping { return [self.autoReportCache[@"keeping"] boolValue]; }
- (BOOL)autoOutdated {
    NSString *running=self.autoReportCache[@"helper"], *expected=@HELPER_SHA256;
    return self.autoReportCache && expected.length==64 && running.length && ![running isEqualToString:expected];
}
- (BOOL)setSwitch:(NSString *)path on:(BOOL)on {
    if (!on) return unlink(path.fileSystemRepresentation)==0 || errno==ENOENT;
    [[NSFileManager defaultManager] createDirectoryAtPath:SharedDir withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0755} error:NULL];
    return [@"" writeToFile:path atomically:NO encoding:NSUTF8StringEncoding error:NULL];
}
// Starts the app at login (in the menu bar, without the window), so the screen gets locked when
// the lid closes. A per-user launch agent; no password needed.
- (NSString *)loginAgentPath { return [NSHomeDirectory() stringByAppendingPathComponent:@"Library/LaunchAgents/local.openlidtasks.app.plist"]; }
- (void)setLoginItem:(BOOL)on {
    if (!on) { [[NSFileManager defaultManager] removeItemAtPath:[self loginAgentPath] error:NULL]; return; }
    NSDictionary *agent=@{@"Label":@"local.openlidtasks.app", @"ProgramArguments":@[NSBundle.mainBundle.executablePath ?: @"/Applications/OpenLidTasks.app/Contents/MacOS/OpenLidTasks", @"--at-login"],
        @"RunAtLoad":@YES, @"LimitLoadToSessionType":@"Aqua", @"ProcessType":@"Interactive"};
    [[NSFileManager defaultManager] createDirectoryAtPath:[self loginAgentPath].stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:NULL];
    [agent writeToURL:[NSURL fileURLWithPath:[self loginAgentPath]] error:NULL];
}
- (void)toggleAuto:(id)sender {
    if (self.presenting>0) { NSBeep(); return; }
    if (!self.autoInstalled || !self.autoReportCache || self.autoOutdated) { [self installAutoService]; return; }
    [self setSwitch:AutoOffPath on:!self.autoOff];
    if (self.autoOff) [self setSwitch:AutoPausePath on:NO];
    [self tick:nil];
}
- (void)installAutoService {
    BOOL first=!self.autoInstalled;
    if (first) {
        [NSApp activateIgnoringOtherApps:YES];
        NSAlert *alert=[NSAlert new]; alert.messageText=@"开启自动模式";
        alert.informativeText=@"开启后，只要 Codex、Claude 或 Antigravity 在运行任务（它们会向系统申请“不要休眠”），Mac 就保持唤醒，你可以随时合盖，不用再点“开始”。AI 停止约 2 分钟后恢复正常休眠。电量低于 20%、系统过热或连续 8 小时后也会恢复休眠。\n\n"
            @"需要输入一次管理员密码，安装一个一直运行的后台服务；以后不用再输。OpenLidTasks 会在登录时自动启动，用来在合盖时锁屏。\n\n"
            @"注意：Claude 桌面应用打开期间会一直申请“不要休眠”，所以 Claude 开着时合盖不会睡。想让 Mac 睡，可以在菜单里点“这次允许休眠”，或者退出 Claude。AI 运行时，菜单里的“睡眠”也不起作用。";
        [alert addButtonWithTitle:@"开启"]; [alert addButtonWithTitle:@"取消"];
        self.presenting++; NSModalResponse answer=[alert runModal]; self.presenting--;
        if (answer!=NSAlertFirstButtonReturn) return;
    }
    NSString *setup=[self helperSetup];
    if (!setup) return;
    NSDictionary *error=runAsAdministrator([self helperCommand:@"--install-auto" setup:setup]);
    if (error) { if ([error[NSAppleScriptErrorNumber] integerValue]!=-128) [self showError:error[NSAppleScriptErrorMessage] ?: @"无法安装自动模式服务。"]; return; }
    [self setSwitch:AutoOffPath on:NO]; [self setSwitch:AutoPausePath on:NO];
    [self setLoginItem:YES];
    self.lastReason=@"自动模式已开启";
    [self tick:nil];
}
- (void)removeAutoService:(id)sender {
    if (self.presenting>0) { NSBeep(); return; }
    [NSApp activateIgnoringOtherApps:YES];
    NSAlert *alert=[NSAlert new]; alert.messageText=@"卸载自动模式服务";
    alert.informativeText=@"后台服务会先恢复正常休眠再退出。需要输入一次管理员密码。只想暂时关掉的话，取消勾选菜单里的“自动模式”即可，不需要卸载。";
    [alert addButtonWithTitle:@"卸载"]; [alert addButtonWithTitle:@"取消"];
    self.presenting++; NSModalResponse answer=[alert runModal]; self.presenting--;
    if (answer!=NSAlertFirstButtonReturn) return;
    NSString *setup=[self helperSetup];
    if (!setup) return;
    NSDictionary *error=runAsAdministrator([self helperCommand:@"--remove-auto" setup:setup]);
    if (error) { if ([error[NSAppleScriptErrorNumber] integerValue]!=-128) [self showError:error[NSAppleScriptErrorMessage] ?: @"无法卸载自动模式服务。"]; return; }
    [self setLoginItem:NO]; [self setSwitch:AutoOffPath on:NO]; [self setSwitch:AutoPausePath on:NO];
    self.lastReason=@"自动模式服务已卸载"; self.nextLeftoverCheck=0;
    [self tick:nil];
}
- (void)pauseAuto:(id)sender { [self setSwitch:AutoPausePath on:YES]; self.pauseSawLidClosed=NO; self.lastReason=@"已允许这次休眠，开盖后恢复自动模式"; [self tick:nil]; }
// Locks the screen when the lid closes. SACLockScreenImmediate is private and its return value is
// undocumented, so success is checked through the session's lock state. Retry a few times while
// still unlocked; once the screen was seen locked, stop for this lid close (the user may unlock on
// an external display). A failure never ends anything: that would put the Mac to sleep.
- (void)lockForClosedLid:(BOOL)closed now:(NSTimeInterval)now {
    if (!closed) { self.wasClosed=NO; return; }
    if (!self.wasClosed) { self.lockAttempts=0; self.nextLockAttempt=0; }
    self.wasClosed=YES;
    if (self.lockAttempts>=5 || now<self.nextLockAttempt || !lockFunction()) return;
    if (screenLocked()) { self.lockAttempts=5; return; }
    int lockResult=lockFunction()();
    if (lockResult!=0) NSLog(@"OpenLidTasks: SACLockScreenImmediate returned %d", lockResult);
    self.lockAttempts++; self.nextLockAttempt=now+3;
}
// Runs every second while no manual session is active.
- (void)tickAuto:(NSTimeInterval)now {
    self.autoReportCache=self.autoInstalled ? [self autoReport] : nil;
    BOOL closed=lidClosed();
    if (self.autoKeeping) [self lockForClosedLid:closed now:now]; else self.wasClosed=closed;
    // "这次允许休眠" lasts until the lid is opened again after having been closed.
    if (sharedSwitchOn(AutoPausePath,AutoPauseExpiry)) {
        if (closed) self.pauseSawLidClosed=YES;
        else if (self.pauseSawLidClosed) { [self setSwitch:AutoPausePath on:NO]; self.pauseSawLidClosed=NO; }
    }
}
- (void)showControls:(id)sender {
    if (!self.window) {
        self.window=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,500,278) styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskMiniaturizable backing:NSBackingStoreBuffered defer:NO];
        self.window.title=@"OpenLidTasks · 合盖任务"; self.window.releasedWhenClosed=NO;
        NSView *view=self.window.contentView;
        self.windowStatus=[NSTextField labelWithString:@""];
        self.windowStatus.font=[NSFont systemFontOfSize:22 weight:NSFontWeightSemibold];
        self.windowStatus.frame=NSMakeRect(24,225,450,34); [view addSubview:self.windowStatus];
        self.windowDetail=[NSTextField wrappingLabelWithString:@""];
        self.windowDetail.frame=NSMakeRect(24,176,452,45); [view addSubview:self.windowDetail];
        self.modePicker=[[NSPopUpButton alloc] initWithFrame:NSMakeRect(20,140,234,32) pullsDown:NO];
        for (TaskMode mode=AITask; mode<=TravelTask; mode++) [self.modePicker addItemWithTitle:modeName(mode)];
        self.modePicker.target=self; self.modePicker.action=@selector(modeChanged:); [view addSubview:self.modePicker];
        self.durationPicker=[[NSPopUpButton alloc] initWithFrame:NSMakeRect(262,140,212,32) pullsDown:NO]; [view addSubview:self.durationPicker];
        self.instructions=[NSTextField wrappingLabelWithString:@""]; self.instructions.frame=NSMakeRect(24,63,452,70); [view addSubview:self.instructions];
        [self modeChanged:nil];
        NSButton *start=[NSButton buttonWithTitle:@"开始…" target:self action:@selector(start:)];
        start.frame=NSMakeRect(20,20,140,34); [view addSubview:start]; self.startButtons=[@[start] mutableCopy];
        self.windowStop=[NSButton buttonWithTitle:@"结束并恢复休眠" target:self action:@selector(stop:)];
        self.windowStop.frame=NSMakeRect(170,20,190,34); [view addSubview:self.windowStop];
        [self.window center];
    }
    [NSApp activateIgnoringOtherApps:YES]; [self.window makeKeyAndOrderFront:nil]; [self tick:nil];
}
- (BOOL)applicationShouldHandleReopen:(NSApplication *)application hasVisibleWindows:(BOOL)flag { [self showControls:nil]; return YES; }
- (void)modeChanged:(id)sender {
    self.mode=(TaskMode)self.modePicker.indexOfSelectedItem;
    [self.durationPicker removeAllItems];
    NSArray *hours=self.mode==TravelTask ? @[@1,@2,@3,@4] : @[@1,@2,@4,@8];
    for (NSNumber *hour in hours) {
        [self.durationPicker addItemWithTitle:[NSString stringWithFormat:@"%@ 小时上限",hour]];
        self.durationPicker.lastItem.tag=hour.integerValue;
    }
    [self.durationPicker selectItemAtIndex:1];
    self.instructions.stringValue=(@[@"整台 Mac 保持运行，适用于 Codex、Claude、Antigravity 等任何程序。合盖时锁屏。即使任务一直在等云端响应，也会保持运行到时限。用电池时到 20% 或系统报告严重热压力时结束。合盖期间不要插拔电源。",
        @"选择正在写入的 .crdownload、.part 文件或 Safari .download 包。合盖时锁屏。文件改为最终名称、移除或达到时限时结束。",
        @"开始导出后选择正在写入的视频输出文件。合盖时锁屏。观察到写入者后，文件连续 30 秒没有写入者即结束。",
        @"打开本地视频，自动放到首个外接屏幕，也可点播放器右下角选择 AirPlay。此模式允许外屏播放时保持解锁。影片结束即恢复休眠。",
        @"合盖锁屏。系统报告轻度热压力、电量降至 40% 或达到时限即结束。密闭包内散热差，热状态可能滞后。"])[self.mode];
}
- (void)screensChanged:(NSNotification *)note {
    NSScreen *screen=externalScreen();
    if (self.movieWindow && screen) [self.movieWindow setFrame:screen.frame display:YES];
}
- (void)startMovie {
    AVPlayerItem *item=[AVPlayerItem playerItemWithURL:self.target];
    self.player=[AVPlayer playerWithPlayerItem:item]; self.player.allowsExternalPlayback=YES;
    self.movieWindow=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,800,460) styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskResizable backing:NSBackingStoreBuffered defer:NO];
    self.movieWindow.title=self.target.lastPathComponent; self.movieWindow.releasedWhenClosed=NO;
    AVPlayerView *view=[[AVPlayerView alloc] initWithFrame:self.movieWindow.contentView.bounds];
    view.player=self.player; view.controlsStyle=AVPlayerViewControlsStyleFloating;
    self.movieWindow.contentView=view;
    AVRoutePickerView *picker=[[AVRoutePickerView alloc] initWithFrame:NSMakeRect(742,32,40,32)];
    picker.autoresizingMask=NSViewMinXMargin|NSViewMaxYMargin; picker.player=self.player;
    [view addSubview:picker]; [self.movieWindow center]; [self screensChanged:nil];
    [self.movieWindow makeKeyAndOrderFront:nil];
    for (NSNotificationName event in @[AVPlayerItemDidPlayToEndTimeNotification, AVPlayerItemFailedToPlayToEndTimeNotification]) {
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(movieEnded:) name:event object:item];
    }
    [self.player play];
}
- (void)movieEnded:(NSNotification *)note {
    // AVPlayerItem notifications may arrive on a background thread; stop: and tick: touch AppKit.
    if (!NSThread.isMainThread) { dispatch_async(dispatch_get_main_queue(),^{ [self movieEnded:note]; }); return; }
    if (!self.token || self.stopping || note.object!=self.player.currentItem) return;
    self.endExpected=[note.name isEqualToString:AVPlayerItemDidPlayToEndTimeNotification];
    self.endReason=self.endExpected ? @"影片播放完毕" : @"影片播放失败";
    [self stop:nil];
}
- (void)releaseTarget {
    self.downloadWatch=nil;
    if (self.player.currentItem) [NSNotificationCenter.defaultCenter removeObserver:self name:nil object:self.player.currentItem];
    [self.player pause]; self.player=nil; [self.movieWindow close]; self.movieWindow=nil;
    self.target=nil;
}
- (void)scanWriter {
    if (self.scanRunning || NSProcessInfo.processInfo.systemUptime < self.nextScan) return;
    NSString *token=self.token; NSURL *url=self.target;
    self.scanRunning=YES; self.nextScan=NSProcessInfo.processInfo.systemUptime+4;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        WriterState state=writersForURL(url);
        dispatch_async(dispatch_get_main_queue(),^{
            if (![self.token isEqual:token]) return;
            self.scanRunning=NO;
            if (self.stopping) return;
            if (exportEnded(state,&self->_sawWriter,NSProcessInfo.processInfo.systemUptime,&self->_quietSince)) {
                self.endReason=@"导出文件已结束写入"; self.endExpected=YES; [self stop:nil];
            }
        });
    });
}
// What must run (as root, before the helper itself) so that the installed helper is the one this
// app was built with: @"" when it already is, the install commands when it is missing or
// outdated, nil (after telling the user) when this app has no usable helper to install.
- (NSString *)helperSetup {
    NSString *expected=@HELPER_SHA256;
    if (expected.length!=64) { [self showError:@"这个构建不包含后台辅助程序，无法请求管理员权限。请用 build.sh 重新构建。"]; return nil; }
    if (helperCurrentAt(HelperPath, expected)) return @"";
    NSString *bundled=[NSBundle.mainBundle.executablePath.stringByDeletingLastPathComponent stringByAppendingPathComponent:@"OpenLidTasksHelper"];
    if (![fileSHA256(bundled) isEqualToString:expected]) {
        [self showError:@"应用包里的后台辅助程序缺失，或与本应用不匹配（可能被修改过）。请重新构建并安装 OpenLidTasks。"]; return nil;
    }
    NSString *install=helperInstallScript(bundled, HelperDir, HelperName, expected, YES);
    // A running automatic-mode service still runs the old helper: restart it on the new one.
    if (self.autoInstalled) install=[install stringByAppendingFormat:@"; /bin/launchctl kickstart -k system/%@ >/dev/null 2>&1 || true", AutoLabel];
    return install;
}
- (NSString *)helperCommand:(NSString *)arguments setup:(NSString *)setup {
    return [NSString stringWithFormat:@"%@%@ %@", setup.length ? [setup stringByAppendingString:@"; "] : @"", shellQuote(HelperPath), arguments];
}
// The heartbeat is written off the main thread, so a modal window, a slow system call or a
// throttled main run loop cannot make the watchdog think the app is gone.
- (void)startHeartbeatTimer {
    char *path=strdup(self.heartbeat.fileSystemRepresentation);
    dispatch_source_t timer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0));
    dispatch_source_set_timer(timer,DISPATCH_TIME_NOW,NSEC_PER_SEC,NSEC_PER_SEC/10);
    dispatch_source_set_event_handler(timer,^{ utimes(path,NULL); });  // never creates the file again once it is removed
    dispatch_source_set_cancel_handler(timer,^{ free(path); });
    dispatch_resume(timer);
    self.beatTimer=timer;
}
- (void)clearHeartbeat {
    if (self.beatTimer) { dispatch_source_cancel(self.beatTimer); self.beatTimer=nil; }
    if (self.heartbeat) [[NSFileManager defaultManager] removeItemAtPath:self.heartbeat error:NULL];
    self.heartbeat=nil;
}
- (void)endActivity { if (self.activity) { [NSProcessInfo.processInfo endActivity:self.activity]; self.activity=nil; } }
- (void)start:(id)sender {
    if (self.token || self.authorizing || self.stopping) return;
    BOOL travel=self.mode==TravelTask;
    NSString *blocker=startBlocker(batteryStateWithin(travel ? 40 : 20,5),travel,NSProcessInfo.processInfo.thermalState);
    if (blocker) { [self showError:blocker]; return; }
    SleepFlag flag=sleepFlag();
    if (flag==SleepFlagUnknown) { [self showError:@"暂时无法读取电源设置，请稍后再试。"]; return; }
    if (flag==SleepFlagOn) {
        if (sessionLockHeld()) { [self showError:@"上一个合盖会话还在结束，请稍等几秒再试。"]; return; }
        if (!markerExists()) { [self showError:@"另一个工具已在保持唤醒。请先在该工具中结束会话。"]; return; }
        // Our own leftover: the watchdog restores it before starting, so one password covers both.
    }
    // Movie mode never locks the screen; every other mode does when the lid closes.
    if (self.mode!=MovieTask && !lockFunction()) { [self showError:@"此 macOS 版本无法调用合盖锁屏。"]; return; }
    NSString *setup=[self helperSetup];
    if (!setup) return;
    [self releaseTarget]; self.wasClosed=NO; self.lockAttempts=0; self.nextLockAttempt=0;
    self.sawWriter=NO; self.quietSince=-1; self.nextScan=0; self.scanRunning=NO; self.endReason=nil; self.endExpected=NO;
    self.lostSince=0; self.handoverSince=0; self.resolvingLoss=NO; self.stateMissingSince=0;
    if (self.mode==DownloadTask || self.mode==ExportTask || self.mode==MovieTask) {
        NSOpenPanel *panel=[NSOpenPanel openPanel]; panel.prompt=@"选择"; panel.treatsFilePackagesAsDirectories=NO;
        panel.canChooseDirectories=self.mode==DownloadTask; panel.showsHiddenFiles=YES;
        if ([panel runModal]!=NSModalResponseOK) return;
        self.target=panel.URL;
        if (self.mode==DownloadTask) {
            if (!isPartialDownload(self.target)) { [self releaseTarget]; [self showError:@"请选择正在下载的 .part、.crdownload 或 .download 项目。"]; return; }
            self.downloadWatch=[[DownloadWatch alloc] initWithURL:self.target];
            if (!self.downloadWatch) { [self releaseTarget]; [self showError:@"无法监测所选下载文件。"]; return; }
        }
        if (self.mode==ExportTask) self.sawWriter=writersForURL(self.target)==HasWriter;
    }
    NSString *directory=[NSTemporaryDirectory() stringByAppendingPathComponent:@"OpenLidTasks"];
    [[NSFileManager defaultManager] createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:NULL];
    NSString *token=NSUUID.UUID.UUIDString;
    NSString *heartbeat=[directory stringByAppendingPathComponent:token];
    if (![@"alive" writeToFile:heartbeat atomically:YES encoding:NSUTF8StringEncoding error:NULL]) {
        [self releaseTarget]; [self showError:@"无法创建会话心跳文件。"]; return;
    }
    self.token=token; self.heartbeat=heartbeat; self.leftover=NO;
    // Keeps App Nap and timer throttling away from this app for the whole session.
    self.activity=[NSProcessInfo.processInfo beginActivityWithOptions:NSActivityUserInitiated reason:@"OpenLidTasks 合盖会话"];
    [self startHeartbeatTimer];
    self.authorizing=YES;
    self.lastReason=setup.length ? @"请在 macOS 系统窗口确认。这次会同时安装或更新后台辅助程序。" : @"请在 macOS 系统窗口确认本次会话";
    [self tick:nil];
    NSString *arguments=[NSString stringWithFormat:@"--launch-watch %d %@ %@ %ld %@",getpid(),shellQuote(token),shellQuote(heartbeat),(long)self.durationPicker.selectedItem.tag*3600,travel ? @"travel" : @"standard"];
    NSDictionary *error=runAsAdministrator([self helperCommand:arguments setup:setup]);
    self.authorizing=NO;
    // --launch-watch only succeeds once the watchdog reported "active" for this token.
    if (error) {
        [self releaseTarget]; [self clearHeartbeat]; [self endActivity]; self.token=nil; self.lastReason=@"会话没有开始"; self.nextLeftoverCheck=0;
        if ([error[NSAppleScriptErrorNumber] integerValue]!=-128) [self showError:error[NSAppleScriptErrorMessage] ?: @"没有获得管理员授权。"];
    }
    [self tick:nil];
}
- (void)showError:(NSString *)message {
    [NSApp activateIgnoringOtherApps:YES]; NSAlert *alert=[NSAlert new]; alert.messageText=@"OpenLidTasks"; alert.informativeText=message ?: @""; alert.alertStyle=NSAlertStyleWarning;
    self.presenting++; [alert runModal]; self.presenting--;
}
- (BOOL)offerRecovery:(NSString *)message {
    [NSApp activateIgnoringOtherApps:YES];
    NSAlert *alert=[NSAlert new]; alert.messageText=@"OpenLidTasks"; alert.alertStyle=NSAlertStyleWarning;
    alert.informativeText=[message stringByAppendingString:@"\n\n点“恢复正常休眠”后，需要输入一次管理员密码。之后也可以从菜单栏的“恢复正常休眠…”操作。"];
    [alert addButtonWithTitle:@"恢复正常休眠"]; [alert addButtonWithTitle:@"稍后"];
    self.presenting++; NSModalResponse answer=[alert runModal]; self.presenting--;
    if (answer!=NSAlertFirstButtonReturn) return NO;
    NSString *setup=[self helperSetup];
    if (!setup) return NO;
    NSDictionary *error=runAsAdministrator([self helperCommand:@"--recover" setup:setup]);
    self.nextLeftoverCheck=0;
    if (!error) {
        // The helper restored what this app had left behind (or found nothing of ours to restore).
        // Only a confirmed "off" counts as restored.
        SleepFlag flag=sleepFlag();
        self.leftover=NO; self.leftoverUnknown=NO;
        self.lastReason=flag==SleepFlagOff ? @"已恢复正常休眠"
            : flag==SleepFlagOn ? @"本应用没有遗留设置，但系统休眠仍被禁用，可能是其他工具设置的。"
            : @"已执行恢复，但暂时无法确认系统休眠状态。请稍后在终端运行 pmset -g 查看 SleepDisabled。";
        [self tick:nil];
        if (flag!=SleepFlagOff) [self showError:self.lastReason];
        return flag==SleepFlagOff;
    }
    if ([error[NSAppleScriptErrorNumber] integerValue]==-128) return NO;  // password prompt cancelled
    NSString *detail=error[NSAppleScriptErrorMessage];
    [self showError:[detail containsString:@"仍在运行"]
        ? @"看护进程仍在运行，可能正在恢复休眠。请稍等片刻后查看菜单栏状态；如果仍未恢复，菜单栏里会继续显示“恢复正常休眠…”。"
        : [detail containsString:@"辅助程序"] ? detail
        : @"没能自动恢复。请先结束其他保持唤醒的工具，再在终端运行：sudo pmset -a disablesleep 0"];
    return NO;
}
- (void)recoverFromMenu:(id)sender {
    if (self.presenting>0 || self.token) { NSBeep(); return; }
    [self offerRecovery:@"系统休眠仍被禁用，Mac 不会自动睡眠。"];
}
// Alerts are never opened from inside tick: (a timer callback, also called while the status menu
// is open). They are queued for the default run loop mode and shown one at a time.
- (void)presentLater:(NSString *)message kind:(NSString *)kind quit:(BOOL)quit {
    NSDictionary *info=@{@"message":message ?: @"", @"kind":kind, @"quit":@(quit)};
    [self performSelector:@selector(presentPending:) withObject:info afterDelay:0 inModes:@[NSDefaultRunLoopMode]];
}
- (void)presentPending:(NSDictionary *)info {
    if (self.presenting>0) { [self performSelector:_cmd withObject:info afterDelay:0.5 inModes:@[NSDefaultRunLoopMode]]; return; }
    NSString *kind=info[@"kind"], *message=info[@"message"];
    BOOL canRecover=self.leftover && !self.token;
    if ([kind isEqualToString:@"leftover"]) { if (canRecover) [self offerRecovery:message]; }
    else if ([kind isEqualToString:@"recover"] && canRecover) [self offerRecovery:message];
    else [self showError:message];
    if ([info[@"quit"] boolValue]) [NSApp terminate:nil];
}
// pmset runs on a background queue, so a slow answer never freezes the menu or the window.
- (void)checkLeftover {
    NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
    if (self.token || self.authorizing || self.leftoverChecking || now<self.nextLeftoverCheck) return;
    // A running automatic-mode service owns the setting whenever no session is active: it keeps
    // our flag on for a busy AI app and clears whatever an ended session left behind by itself.
    if (self.autoReportCache) { if (self.leftover) { self.leftover=NO; self.leftoverUnknown=NO; } return; }
    self.nextLeftoverCheck=now+5; self.leftoverChecking=YES;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        // Cheap file checks first; pmset only runs when our marker exists.
        BOOL marked=isOwnLeftover();
        SleepFlag flag=marked ? sleepFlag() : SleepFlagOff;
        dispatch_async(dispatch_get_main_queue(),^{
            self.leftoverChecking=NO;
            if (self.token || self.authorizing) return;
            // Our marker with a setting that is on, or that cannot be read, needs the user: keep the
            // warning and the recovery entry. Only a confirmed "off" clears it.
            BOOL leftover=marked && flag!=SleepFlagOff;
            // A marker without a disabled flag is harmless (the next session removes it): check rarely.
            if (marked && !leftover) self.nextLeftoverCheck=NSProcessInfo.processInfo.systemUptime+60;
            if (leftover && !self.leftover) {
                self.leftover=YES;
                [self presentLater:flag==SleepFlagOn
                    ? @"上次合盖会话没有正常结束（例如进程被强制结束，或 Mac 被强制重启），系统休眠仍被禁用，Mac 不会自动睡眠。"
                    : @"上次合盖会话没有正常结束，而且暂时无法读取系统休眠设置，可能仍被禁用。" kind:@"leftover" quit:NO];
            }
            self.leftover=leftover; self.leftoverUnknown=leftover && flag==SleepFlagUnknown;
            [self refresh];
        });
    });
}
- (void)finishSession:(NSString *)reason alert:(BOOL)alert recover:(BOOL)recover {
    if (!self.token || self.finishing) return;
    self.finishing=YES;
    [self clearHeartbeat]; [self endActivity];
    self.token=nil; self.active=NO; self.stopping=NO; self.resolvingLoss=NO; self.lostSince=0; self.handoverSince=0; self.stateMissingSince=0;
    self.lastReason=reason; [self releaseTarget];
    self.finishing=NO;
    self.leftover=recover; self.leftoverUnknown=NO; self.nextLeftoverCheck=NSProcessInfo.processInfo.systemUptime+5;
    BOOL quit=self.quitAfterStop; self.quitAfterStop=NO;
    [self refresh];
    if (recover || alert) [self presentLater:reason kind:recover ? @"recover" : @"error" quit:quit];
    else if (quit) [NSApp terminate:nil];
}
// The watchdog (and its guardian) died without reporting, or stopped answering. Never leave
// the UI stuck in "正在结束…"; tell the user whether sleep is still disabled and offer to fix it.
- (void)watchdogLost:(NSString *)what {
    if (!self.token || self.finishing || self.resolvingLoss) return;
    self.resolvingLoss=YES;
    NSString *token=self.token;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        SleepFlag flag=sleepFlag();
        BOOL ours=markerExists();
        dispatch_async(dispatch_get_main_queue(),^{
            if (![self.token isEqual:token] || !self.resolvingLoss) return;  // the session ended another way meanwhile
            NSString *tail=flag==SleepFlagOn ? @"，系统休眠仍被禁用。" : flag==SleepFlagOff ? @"，系统休眠已恢复正常。" : @"，暂时无法确认系统休眠是否已恢复。";
            [self finishSession:[what stringByAppendingString:tail] alert:YES recover:flag!=SleepFlagOff && ours];
        });
    });
}
- (void)stop:(id)sender {
    if (!self.token || self.stopping) return;
    if (sender) { self.endExpected=YES; if (!self.endReason) self.endReason=@"已手动结束"; }
    self.stopRequestedAt=NSProcessInfo.processInfo.systemUptime;
    [self clearHeartbeat]; self.stopping=YES; self.lastReason=@"正在恢复正常休眠…";
    [self tick:nil];
}
- (void)quit:(id)sender {
    if (self.token) { self.quitAfterStop=YES; [self stop:nil]; }
    else [NSApp terminate:nil];
}
// YES while a root process holds the session lock and keeps touching its progress stamp (the
// watchdog every round; the guardian after each restore attempt). Slow but working is fine.
- (BOOL)sessionWorking:(NSTimeInterval)now {
    struct stat info;
    if (stat(LockPath.fileSystemRepresentation,&info)==0) {
        struct timespec seen=self.lockStamp;
        if (info.st_mtimespec.tv_sec!=seen.tv_sec || info.st_mtimespec.tv_nsec!=seen.tv_nsec) { self.lockStamp=info.st_mtimespec; self.lockStampChanged=now; }
    }
    return sessionLockHeld() && now-self.lockStampChanged<60;
}
- (void)tick:(id)sender {
    if (self.finishing) return;
    NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
    NSDictionary *state=self.token ? readState() : nil;
    BOOL working=self.token && [self sessionWorking:now];
    BOOL matched=self.token && [state[@"token"] isEqual:self.token];
    BOOL handover=NO;  // a root process is finishing the session ("handover" or "restoring")
    if (self.token && !self.authorizing && !matched) {
        // The status file is missing, damaged or belongs to another session. Never keep showing
        // "合盖运行已生效" on old information. A working watchdog writes it again; otherwise give up.
        self.active=NO;
        if (working) self.stateMissingSince=0;
        else {
            if (self.stateMissingSince<=0) self.stateMissingSince=now;
            if (now-self.stateMissingSince>10) [self watchdogLost:@"会话状态文件丢失，看护进程也没有回应"];
        }
        self.lastReason=@"正在确认会话状态…";
    } else self.stateMissingSince=0;
    if (matched) {
        NSString *status=state[@"status"];
        handover=[status isEqual:@"handover"] || [status isEqual:@"restoring"];
        // The watchdog takes the session lock before it reports anything and holds it until it
        // exits, so "starting"/"active" without the lock means it died without cleaning up.
        BOOL lost=([status isEqual:@"active"] || [status isEqual:@"starting"]) && !sessionLockHeld();
        if (!lost) self.lostSince=0;
        else {
            // The guardian normally restores sleep and reports "recovered" within a second or two.
            if (self.lostSince<=0) self.lostSince=now;
            if (now-self.lostSince>10) [self watchdogLost:@"看护进程意外退出，后备守护进程也没有回应"];
            self.lastReason=@"看护进程意外退出，正在等待后备守护进程恢复休眠…";
        }
        // The guardian is restoring sleep, which can take minutes when pmset is slow. Wait as long
        // as it keeps making progress; give up only once it has been quiet for 30 seconds.
        if (!handover) self.handoverSince=0;
        else {
            if (self.handoverSince<=0 || working) self.handoverSince=now;
            if (now-self.handoverSince>30) [self watchdogLost:@"后备守护进程没有回应"];
            self.lastReason=[status isEqual:@"restoring"] ? @"看护进程已退出，后备守护进程正在恢复正常休眠…" : @"看护进程没能确认休眠已恢复，后备守护进程正在重试…";
        }
        self.active=[status isEqualToString:@"active"] && !lost;
        if (self.active && !self.stopping) {
            if (shouldStopForHeat(self.mode==TravelTask,NSProcessInfo.processInfo.thermalState)) {
                self.endReason=@"温度保护已触发"; [self stop:nil]; return;
            }
            if (self.mode==MovieTask && !self.player) [self startMovie];
            BOOL closed=lidClosed();
            BOOL movieRouted=self.mode==MovieTask && (externalScreen()!=nil || self.player.externalPlaybackActive);
            // Movie mode needs a picture on an external display; with the lid closed and nothing routed, end it.
            if (closed && !movieRouted && !self.wasClosed && self.mode==MovieTask) { self.endReason=@"合盖后没有外接屏幕或 AirPlay 输出"; [self stop:nil]; return; }
            [self lockForClosedLid:closed && !movieRouted now:now];
            if (self.mode==MovieTask && self.player.currentItem.status==AVPlayerItemStatusFailed) { self.endReason=@"无法播放该视频"; [self stop:nil]; return; }
            if (self.mode==DownloadTask && self.downloadWatch.ended) { self.endReason=@"下载已完成或已取消"; self.endExpected=YES; [self stop:nil]; return; }
            if (self.mode==ExportTask) [self scanWriter];
            // The watchdog's own clock, so changing the system time does not change what is shown.
            double limit=[state[@"limit"] doubleValue];
            NSInteger remaining=limit>0 ? MAX(0,(NSInteger)(limit-continuousNow()))
                : MAX(0,(NSInteger)[state[@"deadline"] doubleValue]-(NSInteger)NSDate.date.timeIntervalSince1970);
            self.lastReason=[NSString stringWithFormat:@"%@ · 剩余 %ld:%02ld%@%@",modeName(self.mode),(long)remaining/60,(long)remaining%60,
                self.mode==ExportTask && !self.sawWriter ? @" · 等待发现写入者" : @"", [self sleptNote:state prefix:@" · "]];
        }
        if ([status isEqualToString:@"stopped"] || [status isEqualToString:@"error"] || [status isEqualToString:@"recovered"]) {
            BOOL stopped=[status isEqualToString:@"stopped"], failed=[status isEqualToString:@"error"];
            NSString *reason=(stopped ? (self.endReason ?: state[@"reason"]) : state[@"reason"]) ?: @"会话已结束";
            // Errors and guardian recoveries always alert. So does any other early end (battery, heat,
            // macOS, no TV output): the user comes back to a Mac that stopped working before the time limit.
            // And so does a session during which the Mac slept: the task was paused for that long.
            NSString *slept=[self sleptNote:state prefix:@"\n\n"];
            BOOL notify=!stopped || slept.length || (!self.endExpected && !self.quitAfterStop && ![reason isEqualToString:@"已到设定时限"]);
            reason=[reason stringByAppendingString:slept];
            // "error" after a session was active means nobody could restore sleep: offer the fix right away.
            [self finishSession:reason alert:notify recover:failed && markerExists()];
            return;
        }
    }
    // A healthy watchdog restores sleep and reports within a few seconds of the heartbeat
    // disappearing. While it keeps making progress (a slow pmset), keep waiting.
    if (self.token && self.stopping && !handover) {
        if (working) self.stopRequestedAt=now;
        if (now-self.stopRequestedAt>15) [self watchdogLost:@"看护进程 15 秒内没有回应"];
    }
    if (!self.token) [self tickAuto:now];
    [self checkLeftover];
    [self refresh];
}
// A note for the user when the Mac slept during the session although it should not have.
- (NSString *)sleptNote:(NSDictionary *)state prefix:(NSString *)prefix {
    double slept=[state[@"slept"] doubleValue];
    if (slept<=5) return @"";
    return [NSString stringWithFormat:@"%@期间系统曾睡眠约 %ld 分钟，任务在睡眠时是暂停的",prefix,(long)MAX(1,(NSInteger)((slept+30)/60))];
}
- (void)refresh {
    BOOL warn=self.leftover && !self.token;
    BOOL ending=self.stopping || self.handoverSince>0;
    self.headline.title=warn ? (self.leftoverUnknown ? @"无法确认系统休眠状态" : @"系统休眠仍被禁用") : ending ? @"正在结束…" : self.active ? @"合盖运行已生效" : self.authorizing ? @"等待系统授权…" : self.token ? @"正在确认会话状态…" : @"未开启合盖任务";
    self.detail.title=warn ? @"点“恢复正常休眠…”，输入一次管理员密码即可恢复。" : (self.lastReason ?: @"选择任务模式和最长运行时间。");
    // Without a manual session, the automatic mode decides what the Mac does with the lid closed.
    NSDictionary *report=self.token || self.authorizing ? nil : self.autoReportCache;
    BOOL installed=self.autoInstalled, off=self.autoOff, keeping=report && self.autoKeeping;
    if (!warn && !self.token && !self.authorizing && installed) {
        NSArray *busy=[report[@"busy"] isKindOfClass:NSArray.class] ? report[@"busy"] : @[];
        NSString *note=[report[@"note"] isKindOfClass:NSString.class] ? report[@"note"] : @"";
        if (keeping) {
            self.headline.title=@"自动模式：保持唤醒，可以随时合盖";
            self.detail.title=busy.count ? [NSString stringWithFormat:@"%@ 正在运行", [busy componentsJoinedByString:@"、"]] : @"AI 刚停止，约 2 分钟后恢复正常休眠";
        } else if (report) {
            self.headline.title=off ? @"自动模式已关闭" : @"自动模式：待命";
            self.detail.title=note.length ? note : off ? @"合盖会正常睡眠。勾选“自动模式”可重新开启。" : @"没有 AI 在运行，合盖会正常睡眠";
        } else {
            self.headline.title=@"自动模式服务没有响应";
            self.detail.title=@"点菜单里的“自动模式”可以重新安装服务";
        }
    }
    self.autoItem.title=!installed ? @"开启自动模式：AI 运行时合盖不休眠…"
        : !report && !self.token ? @"自动模式（服务没有响应，点此重新安装…）"
        : self.autoOutdated ? @"自动模式（服务需要更新，点此更新…）" : @"自动模式：AI 运行时合盖不休眠";
    self.autoItem.state=installed && !off && (report || self.token) ? NSControlStateValueOn : NSControlStateValueOff;
    self.autoItem.enabled=!self.token && !self.authorizing;
    self.pauseItem.hidden=!keeping;
    self.removeAutoItem.hidden=!installed || self.token;
    self.recoverItem.hidden=!warn;
    self.item.button.title=warn ? @" 休眠被禁用" : self.active ? @" ON" : keeping ? @" AUTO" : @"";
    self.item.button.toolTip=[NSString stringWithFormat:@"OpenLidTasks: %@",self.headline.title];
    BOOL busy=self.token!=nil || self.authorizing || self.stopping;
    self.modePicker.enabled=!busy; self.durationPicker.enabled=!busy;
    self.stopItem.enabled=self.token!=nil && !self.authorizing && !ending;
    self.windowStatus.stringValue=self.headline.title;
    self.windowDetail.stringValue=self.detail.title;
    for (NSButton *button in self.startButtons) button.enabled=!busy;
    self.windowStop.enabled=self.stopItem.enabled;
}
- (void)menuWillOpen:(NSMenu *)menu { [self tick:nil]; }
- (void)applicationWillTerminate:(NSNotification *)notification { [self clearHeartbeat]; [self endActivity]; }
@end

// A child process that takes one kind of lock on `path` and holds it. It exits by itself after
// 20 seconds even if nobody stops it, and the parent waits at most 5 seconds for it to be ready,
// so the self-test can never hang or leave processes behind.
typedef NS_ENUM(int, LockTest) { LockTestFcntlWrite, LockTestFcntlRead, LockTestFlock };
static BOOL lockHolderStart(LockTest kind, const char *path, pid_t *holder) {
    *holder=-1;
    int ready[2];
    if (pipe(ready)!=0) return NO;
    pid_t child=fork();
    if (child<0) { close(ready[0]); close(ready[1]); return NO; }
    if (child==0) {
        close(ready[0]);
        alarm(20);
        BOOL taken=NO;
        if (kind==LockTestFcntlWrite) taken=acquireWriteLockAt(path,1)>=0;
        else {
            int fd=open(path,O_RDONLY);
            struct flock shared=lockRange(F_RDLCK);
            taken=fd>=0 && (kind==LockTestFlock ? flock(fd,LOCK_EX|LOCK_NB)==0 : fcntl(fd,F_SETLK,&shared)==0);
        }
        char flag=taken ? 'y' : 'n';
        (void)write(ready[1],&flag,1);
        for (;;) pause();
    }
    close(ready[1]);  // so a child that dies early gives end-of-file instead of a hang
    *holder=child;
    struct pollfd poller={ready[0],POLLIN,0};
    char byte=0;
    BOOL ok=poll(&poller,1,5000)==1 && read(ready[0],&byte,1)==1 && byte=='y';
    close(ready[0]);
    return ok;
}
static void lockHolderStop(pid_t holder) {
    if (holder<=0) return;
    kill(holder,SIGKILL);
    while (waitpid(holder,NULL,0)<0 && errno==EINTR) {}
}
static NSUInteger openDescriptorCount(void) {
    return [[NSFileManager.defaultManager contentsOfDirectoryAtPath:@"/dev/fd" error:NULL] count];
}
static BOOL helperSelfTest(void) {
    NSFileManager *fm=NSFileManager.defaultManager;
    NSString *dir=[NSTemporaryDirectory().stringByStandardizingPath stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSString *source=[dir stringByAppendingPathComponent:@"source file"], *target=[dir stringByAppendingPathComponent:@"installed/tools"];
    NSString *abc=@"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    if (![fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:NULL] ||
        ![@"abc" writeToFile:source atomically:NO encoding:NSUTF8StringEncoding error:NULL]) return NO;
    BOOL ok=[fileSHA256(source) isEqualToString:abc] && fileSHA256([dir stringByAppendingPathComponent:@"missing"])==nil;
    // Trust: system files pass, anything the user owns fails, and the hash must match too.
    NSString *ls=fileSHA256(@"/bin/ls");
    ok=ok && pathChainTrusted(@"/bin/ls") && !pathChainTrusted(source) && !pathChainTrusted(@"bin/ls") &&
        helperCurrentAt(@"/bin/ls",ls) && !helperCurrentAt(@"/bin/ls",abc) && !helperCurrentAt(source,abc);
    // Install commands: a wrong hash installs nothing and leaves nothing behind; the right one installs an executable copy.
    int status=0;
    NSString *installed=[target stringByAppendingPathComponent:@"helper"];
    BOOL (^noTemporaryFiles)(void)=^BOOL{
        for (NSString *name in [fm contentsOfDirectoryAtPath:target error:NULL]) if ([name hasPrefix:@".install."]) return NO;
        return YES;
    };
    runWithTimeout(@"/bin/sh",@[@"-c",helperInstallScript(source,target,@"helper",ls,NO)],&status,20);
    ok=ok && status==70 && ![fm fileExistsAtPath:installed] && noTemporaryFiles();
    runWithTimeout(@"/bin/sh",@[@"-c",[helperInstallScript(source,target,@"helper",abc,NO) stringByAppendingString:@"; echo done"]],&status,20);
    NSNumber *mode=[fm attributesOfItemAtPath:installed error:NULL][NSFilePosixPermissions];
    ok=ok && status==0 && [fileSHA256(installed) isEqualToString:abc] && mode.shortValue==0755 && helperModeOK(installed) && noTemporaryFiles();
    // A copy that lost its execute permission is not accepted as current.
    chmod(installed.fileSystemRepresentation,0644);
    ok=ok && !helperModeOK(installed) && helperModeOK(@"/bin/ls");
    // A source that is not a regular file (here a folder) is refused before anything is read.
    runWithTimeout(@"/bin/sh",@[@"-c",helperInstallScript(dir,target,@"folder",abc,NO)],&status,20);
    ok=ok && status==70 && ![fm fileExistsAtPath:[target stringByAppendingPathComponent:@"folder"]] && noTemporaryFiles();
    // The same commands through AppleScript's do shell script, as the app sends them (minus administrator rights).
    NSString *scripted=[target stringByAppendingPathComponent:@"scripted"];
    NSDictionary *scriptError=runAppleScript([helperInstallScript(source,target,@"scripted",abc,NO) stringByAppendingString:@"; /usr/bin/true"],NO);
    ok=ok && !scriptError && [fileSHA256(scripted) isEqualToString:abc];
    scriptError=runAppleScript([helperInstallScript(source,target,@"refused",ls,NO) stringByAppendingString:@"; /usr/bin/true"],NO);
    ok=ok && [scriptError[NSAppleScriptErrorMessage] containsString:@"辅助程序"] && ![fm fileExistsAtPath:[target stringByAppendingPathComponent:@"refused"]];
    [fm removeItemAtPath:dir error:NULL];
    // The helper next to this executable must be the one this app was built for.
    NSString *expected=@HELPER_SHA256;
    if (ok && expected.length) {
        NSString *bundled=[NSBundle.mainBundle.executablePath.stringByDeletingLastPathComponent stringByAppendingPathComponent:@"OpenLidTasksHelper"];
        ok=[fileSHA256(bundled) isEqualToString:expected];
    }
    if (!ok) puts("FAIL: helper install or verification");
    return ok;
}
static BOOL recoverySelfTest(void) {
    // run(): output, no descriptor leak over many calls in one autorelease pool, and a hard timeout.
    int status=-1;
    if (![run(@"/bin/echo", @[@"hello"], &status) isEqualToString:@"hello\n"] || status!=0) { puts("FAIL: run() output"); return NO; }
    NSUInteger before=openDescriptorCount();
    for (int i=0; i<200; i++) run(@"/usr/bin/true", @[], &status);
    if (status!=0 || openDescriptorCount()>before+3) { puts("FAIL: run() leaks file descriptors"); return NO; }
    double started=awakeNow();
    runWithTimeout(@"/bin/sleep", @[@"30"], &status, 1);
    if (status!=-1 || awakeNow()-started>5) { puts("FAIL: run() timeout"); return NO; }
    double gap=continuousNow()-awakeNow();
    usleep(200000);
    if (fabs((continuousNow()-awakeNow())-gap)>1) { puts("FAIL: sleep clocks"); return NO; }
    // Reading the setting: a failed or unrecognised read is "unknown", never "off"; a missing key is the default, off.
    if (sleepFlagFromSettings(@{@"SleepDisabled":@1})!=SleepFlagOn || sleepFlagFromSettings(@{@"SleepDisabled":@YES})!=SleepFlagOn ||
        sleepFlagFromSettings(@{@"SleepDisabled":@0})!=SleepFlagOff || sleepFlagFromSettings(@{})!=SleepFlagOff ||
        sleepFlagFromSettings(nil)!=SleepFlagUnknown || sleepFlagFromSettings(@{@"SleepDisabled":@"1"})!=SleepFlagUnknown ||
        sleepFlag()==SleepFlagUnknown) { puts("FAIL: reading the sleep setting"); return NO; }
    NSString *battery=@"Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1)\t15%; discharging;\n";
    if (batteryStateFromOutput(battery,0,20)!=BatteryLow || batteryStateFromOutput(battery,0,10)!=BatteryOK ||
        batteryStateFromOutput(@"Now drawing from 'AC Power'\n",0,20)!=BatteryOK ||
        batteryStateFromOutput(@"Too many open files",-1,20)!=BatteryUnknown || batteryStateFromOutput(battery,1,20)!=BatteryUnknown) return NO;
    if (startBlocker(BatteryOK,NO,NSProcessInfoThermalStateNominal) || !startBlocker(BatteryUnknown,NO,NSProcessInfoThermalStateNominal) ||
        !startBlocker(BatteryLow,NO,NSProcessInfoThermalStateNominal) || !startBlocker(BatteryOK,YES,NSProcessInfoThermalStateFair)) return NO;
    // Heartbeat: judged by mtime changes on a monotonic clock, not by comparing wall-clock times.
    NSString *beatPath=[NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    HeartbeatWatch beat={{0,0},100};
    BOOL beatOK=heartbeatCheck(beatPath,&beat,100)==HeartbeatMissing && [@"x" writeToFile:beatPath atomically:NO encoding:NSUTF8StringEncoding error:NULL] &&
        heartbeatCheck(beatPath,&beat,101)==HeartbeatFresh && heartbeatCheck(beatPath,&beat,101+HeartbeatLimit)==HeartbeatFresh &&
        heartbeatCheck(beatPath,&beat,102+HeartbeatLimit)==HeartbeatStale;
    struct timeval past[2]={{1000000,0},{1000000,0}};  // a touch far in the past (clock moved back) still counts
    beatOK=beatOK && utimes(beatPath.fileSystemRepresentation,past)==0 && heartbeatCheck(beatPath,&beat,300)==HeartbeatFresh &&
        heartbeatCheck(beatPath,&beat,300+HeartbeatLimit)==HeartbeatFresh;
    // A read error other than "no such file" is not the app ending the session.
    NSString *unreadable=[beatPath stringByAppendingPathComponent:@"x"];  // ENOTDIR: beatPath is a file
    beatOK=beatOK && heartbeatCheck(unreadable,&beat,310)==HeartbeatFresh && heartbeatCheck(unreadable,&beat,301+HeartbeatLimit)==HeartbeatStale;
    unlink(beatPath.fileSystemRepresentation);
    if (!beatOK) { puts("FAIL: heartbeat"); return NO; }
    // Guardian decisions.
    NSString *mine=NSUUID.UUID.UUIDString;
    NSString *other=NSUUID.UUID.UUIDString;
    if (guardAction(@{@"token":mine,@"status":@"active"},mine,mine)!=GuardUncleanExit ||
        guardAction(@{@"token":mine,@"status":@"starting"},mine,nil)!=GuardUncleanExit ||
        guardAction(@{@"token":mine,@"status":@"handover"},mine,mine)!=GuardFailedRestore ||
        guardAction(@{@"token":mine,@"status":@"error"},mine,mine)!=GuardNothing ||
        guardAction(@{@"token":mine,@"status":@"stopped"},mine,nil)!=GuardNothing ||
        guardAction(@{@"token":mine,@"status":@"recovered"},mine,nil)!=GuardNothing ||
        guardAction(@{@"token":other,@"status":@"active"},mine,other)!=GuardNothing ||
        guardAction(nil,mine,nil)!=GuardNothing ||
        // Status file missing or from another session, but the marker says the flag is this session's.
        guardAction(nil,mine,mine)!=GuardUncleanExit ||
        guardAction(@{@"token":other,@"status":@"stopped"},mine,mine)!=GuardUncleanExit) return NO;
    // Session lock: a write lock held by a process of the expected user is visible. A read-only
    // descriptor cannot take one, and neither its read lock nor its flock() fakes "held". The
    // lock is gone as soon as its holder dies. (The real lock belongs to root; here to this user.)
    uid_t me=getuid();
    if (processOwner(getpid())!=(int)me || processOwner(1)!=0 || processOwner(0)!=-1) { puts("FAIL: process owner"); return NO; }
    NSString *lockFile=[NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    char pathCopy[MAXPATHLEN]; strlcpy(pathCopy,lockFile.fileSystemRepresentation,sizeof pathCopy);
    if (writeLockHeldAt(pathCopy,me)) return NO;  // no file at all
    pid_t holder=-1;
    BOOL lockOK=lockHolderStart(LockTestFcntlWrite,pathCopy,&holder) && writeLockHeldAt(pathCopy,me) && !writeLockHeldAt(pathCopy,0);  // held, but not by root
    int readOnly=open(pathCopy,O_RDONLY|O_CLOEXEC);
    struct flock attempt=lockRange(F_WRLCK);
    lockOK=lockOK && readOnly>=0 && fcntl(readOnly,F_SETLK,&attempt)!=0;  // read-only descriptor: refused
    if (readOnly>=0) close(readOnly);
    lockHolderStop(holder);
    lockOK=lockOK && !writeLockHeldAt(pathCopy,me);  // released when the holder died
    // A process holding only a read lock must not look like a session.
    lockOK=lockOK && lockHolderStart(LockTestFcntlRead,pathCopy,&holder) && !writeLockHeldAt(pathCopy,me);
    lockHolderStop(holder);
    // flock() through a read-only descriptor is reported as a write lock without a holder.
    lockOK=lockOK && lockHolderStart(LockTestFlock,pathCopy,&holder) && !writeLockHeldAt(pathCopy,me) && acquireWriteLockAt(pathCopy,1)<0;
    lockHolderStop(holder);
    unlink(pathCopy);
    if (!lockOK) { puts("FAIL: session lock"); return NO; }
    // Environment: nothing a shell would act on survives.
    setenv("SHELLOPTS","xtrace",1); setenv("PS4","+ ",1); setenv("BASH_ENV","/nonexistent",1); setenv("PATH","/tmp",1);
    sanitizeEnvironment();
    if (getenv("SHELLOPTS") || getenv("PS4") || getenv("BASH_ENV") || strcmp(getenv("PATH") ?: "","/usr/bin:/bin:/usr/sbin:/sbin")!=0) { puts("FAIL: environment"); return NO; }
    if (!helperSelfTest()) return NO;
    // Automatic mode: which requests count, when sleep is allowed anyway, and the launchd service definition.
    BOOL autoOK=[watchedAppForPath(@"/Applications/ChatGPT.app/Contents/MacOS/ChatGPT") isEqualToString:@"Codex"] &&
        [watchedAppForPath(@"/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper") isEqualToString:@"Claude"] &&
        [watchedAppForPath(@"/Applications/Antigravity.app/Contents/MacOS/Electron") isEqualToString:@"Antigravity"] &&
        [watchedAppForPath(@"/usr/bin/caffeinate") isEqualToString:@"caffeinate"] &&
        !watchedAppForPath(@"/System/Library/CoreServices/powerd.bundle/powerd") && !watchedAppForPath(@"/Applications/ClaudeX.app/x") &&
        !watchedAppForPath(@"/Applications/OpenLidTasks.app/Contents/MacOS/OpenLidTasks") &&
        assertionKeepsAwake(@"PreventUserIdleSystemSleep") && assertionKeepsAwake(@"NoIdleSleepAssertion") && assertionKeepsAwake(@"PreventSystemSleep") &&
        !assertionKeepsAwake(@"PreventUserIdleDisplaySleep") && !assertionKeepsAwake(@"UserIsActive") && !assertionKeepsAwake(nil) &&
        !autoBlocker(NO,NO,BatteryOK,NSProcessInfoThermalStateFair,NO) && autoBlocker(YES,NO,BatteryOK,NSProcessInfoThermalStateNominal,NO) &&
        autoBlocker(NO,YES,BatteryOK,NSProcessInfoThermalStateNominal,NO) && autoBlocker(NO,NO,BatteryLow,NSProcessInfoThermalStateNominal,NO) &&
        autoBlocker(NO,NO,BatteryOK,NSProcessInfoThermalStateSerious,NO) && autoBlocker(NO,NO,BatteryOK,NSProcessInfoThermalStateNominal,YES) &&
        !autoBlocker(NO,NO,BatteryUnknown,NSProcessInfoThermalStateNominal,NO) && [busyApps() isKindOfClass:NSArray.class];
    NSDictionary *service=[NSPropertyListSerialization propertyListWithData:[autoPlistContents() dataUsingEncoding:NSUTF8StringEncoding] options:0 format:NULL error:NULL];
    autoOK=autoOK && [service[@"Label"] isEqual:AutoLabel] && [service[@"ProgramArguments"] isEqual:(@[HelperPath,@"--daemon"])] &&
        [service[@"KeepAlive"] isEqual:@YES] && [service[@"RunAtLoad"] isEqual:@YES];
    NSString *switchFile=[NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    autoOK=autoOK && !sharedSwitchOn(switchFile,0) && [@"" writeToFile:switchFile atomically:NO encoding:NSUTF8StringEncoding error:NULL] &&
        sharedSwitchOn(switchFile,0) && sharedSwitchOn(switchFile,60);
    struct timeval old[2]={{time(NULL)-7200,0},{time(NULL)-7200,0}};
    autoOK=autoOK && utimes(switchFile.fileSystemRepresentation,old)==0 && !sharedSwitchOn(switchFile,3600) && sharedSwitchOn(switchFile,0);
    unlink(switchFile.fileSystemRepresentation);
    if (!autoOK) { puts("FAIL: automatic mode"); return NO; }
    // Hardened-runtime compatibility: AppleScript (without administrator rights) and the private lock function.
    if (runAppleScript(@"/usr/bin/true",NO)) { puts("FAIL: AppleScript do shell script"); return NO; }
    if (!lockFunction()) { puts("FAIL: SACLockScreenImmediate not found"); return NO; }
    puts("PASS: run() output/leak/timeout, sleep clocks, unknown pmset reads, heartbeat clock, guardian decisions, session lock (fcntl/flock), environment, helper install and verification, automatic mode, AppleScript.");
    return YES;
}

int main(int argc,const char *argv[]) {
    @autoreleasepool {
        NSArray<NSString *> *args=NSProcessInfo.processInfo.arguments;
        NSString *command=argc>1 ? args[1] : @"";
        if ([@[@"--launch-watch",@"--watch",@"--guard",@"--recover",@"--daemon",@"--install-auto",@"--remove-auto"] containsObject:command]) {
            if (!enterRootMode()) { fprintf(stderr,"需要管理员权限。\n"); return 2; }
        } else sanitizeEnvironment();
        if (argc==7 && [command isEqualToString:@"--launch-watch"]) {
            // The watchdog always runs from the installed helper, detached and without any of
            // this process's descriptors (so `do shell script` is not kept waiting on a pipe).
            char *watchArguments[]={NULL,"--watch",(char *)argv[2],(char *)argv[3],(char *)argv[4],(char *)argv[5],(char *)argv[6],NULL};
            pid_t child=spawnHelper(watchArguments);
            if (child<=0) { fprintf(stderr,"无法启动看护进程。\n"); return 3; }
            // The watchdog's start-up normally takes well under a second; allow for a slow pmset.
            for (int attempt=0; attempt<450; attempt++) {
                int result=0;
                if(waitpid(child,&result,WNOHANG)==child) {
                    // Show the watchdog's own reason (battery, heat, another tool…) when it reported a failure.
                    NSDictionary *state=readState();
                    BOOL failed=[state[@"token"] isEqual:args[3]] && ([state[@"status"] isEqual:@"error"] || [state[@"status"] isEqual:@"handover"]);
                    NSString *reason=failed && [state[@"reason"] isKindOfClass:NSString.class] ? state[@"reason"] : nil;
                    int code=WIFEXITED(result)?WEXITSTATUS(result):-1;
                    if (reason.length) fprintf(stderr,"%s\n",reason.UTF8String);
                    else if (code==4) fprintf(stderr,"上一个合盖会话还在结束，或另一个会话正在运行。请稍等几秒再试。\n");
                    else fprintf(stderr,"看护进程没有启动（退出码 %d）。\n",code);
                    return 4;
                }
                NSDictionary *state=readState();
                if([state[@"token"] isEqual:args[3]] && [state[@"status"] isEqual:@"active"]) { printf("合盖运行已开启。\n"); return 0; }
                usleep(100000);
            }
            // Do not leave a watchdog finishing its start-up behind an app that has given up on it:
            // on SIGTERM it restores sleep (if it got that far) and exits.
            kill(child,SIGTERM);
            fprintf(stderr,"45 秒内没有确认看护进程已启动，已让它退出。请再试一次。\n"); return 5;
        }
        if ([command isEqualToString:@"--watch"]) return watchdog(args);
        if (argc==2 && [command isEqualToString:@"--recover"]) return recoverLeftover();
        if (argc==5 && [command isEqualToString:@"--guard"]) return guardian(args);
        if (argc==2 && [command isEqualToString:@"--daemon"]) return autoDaemon();
        if (argc==2 && [command isEqualToString:@"--install-auto"]) return installAuto();
        if (argc==2 && [command isEqualToString:@"--remove-auto"]) return removeAuto();
        if (argc==2 && [command isEqualToString:@"--busy"]) {
            // Diagnostic, read-only: which watched apps ask the system not to sleep right now.
            NSArray<NSString *> *busy=busyApps();
            puts(busy.count ? [busy componentsJoinedByString:@", "].UTF8String : "(none)");
            return 0;
        }
        if (argc==3 && [command isEqualToString:@"--inspect-writer"]) {
            WriterState state=writersForURL([NSURL fileURLWithPath:args[2]]);
            puts(state==HasWriter ? "writer" : state==NoWriter ? "no-writer" : "unknown");
            return state==ScanUnknown ? 1 : 0;
        }
        if ([command isEqualToString:@"--self-test"]) {
            NSString *sample=@"a'b c";
            if (![shellQuote(sample) isEqualToString:@"'a'\\''b c'"]) return 1;
            if (!modeSelfTest() || !recoverySelfTest()) return 1;
            printf("PASS: shell quoting, read-only system state. SleepDisabled=%d\n",disabled());
            return 0;
        }
        // A malformed helper command must never fall through to starting the app (possibly as root).
        BOOL atLogin=argc==2 && [command isEqualToString:@"--at-login"];  // started by the login item: stay in the menu bar
        if (([command hasPrefix:@"--"] && !atLogin) || geteuid()==0) { fprintf(stderr,"OpenLidTasks: 无法识别的参数。\n"); return 64; }
#ifdef OLT_HELPER
        fprintf(stderr,"OpenLidTasks 后台辅助程序，由 OpenLidTasks.app 调用。\n");
        return 64;
#else
        NSApplication *app=NSApplication.sharedApplication;
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        AppDelegate *delegate=[AppDelegate new]; delegate.startedAtLogin=atLogin; app.delegate=delegate; [app run];
#endif
    }
    return 0;
}
