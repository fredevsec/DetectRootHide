#import <Foundation/Foundation.h>
#import <RootHideIntegritySpec/RootHideIntegritySpec.h>
#import "RHIntegrityProbe.h"

@interface RCTNativeRootHideIntegrity : NSObject <NativeRootHideIntegritySpec>
@end

@implementation RCTNativeRootHideIntegrity

+ (NSString *)moduleName {
    return @"NativeRootHideIntegrity";
}

- (std::shared_ptr<facebook::react::TurboModule>)getTurboModule:
    (const facebook::react::ObjCTurboModule::InitParams &)params {
    return std::make_shared<facebook::react::NativeRootHideIntegritySpecJSI>(params);
}

- (void)assess:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    (void)reject;
    resolve([RHIntegrityProbe assess]);
}

@end
