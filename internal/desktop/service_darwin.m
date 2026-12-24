//go:build darwin

#import <Cocoa/Cocoa.h>

extern void espcryptEncryptFiles(char *paths);

@interface EspcryptFiles : NSObject
@end

@implementation EspcryptFiles
- (void)encryptFiles:(NSPasteboard *)board userData:(NSString *)data error:(NSString **)error {
  NSArray *urls = [board readObjectsForClasses:@[ [NSURL class] ]
                                       options:@{NSPasteboardURLReadingFileURLsOnlyKey : @YES}];
  NSMutableArray *paths = [NSMutableArray array];
  for (NSURL *url in urls) {
    if ([url path]) [paths addObject:[url path]];
  }
  if ([paths count] == 0) return;
  espcryptEncryptFiles((char *)[[paths componentsJoinedByString:@"\n"] UTF8String]);
}
@end

// The name is that of NSPortName in Info.plist.
void espcryptFileService(void) {
  dispatch_async(dispatch_get_main_queue(), ^{
    static EspcryptFiles *files = nil;
    if (files) return;
    files = [[EspcryptFiles alloc] init];
    NSRegisterServicesProvider(files, @"espcrypt");
  });
}
