# Dopamine RootHide Detection

![Wallpaper with a split apple emblem, rainbow code, and a white silhouette](assets/cover.png)

## In-app detection

Both integrations use the same native iOS probe. It checks the names and paths of libraries loaded in the app process and whether the standard rootless jailbreak path is visible. The check runs locally and returns a status and a list of signal names. [RHIntegrityProbe](ios/RHIntegrityProbe.m)

| Status | Meaning |
| --- | --- |
| `indicators_found` | At least one visible artifact matched an indicator. |
| `no_visible_indicators` | The probe observed zero indicators. The device state remains undetermined. |
| `unsupported` | The current environment is outside the probe's scope, including the iOS Simulator. |

`roothide_library_loaded` and `roothide_path_loaded` indicate artifacts associated with RootHide. `rootless_path_loaded` and `rootless_path_visible` are generic signals of a rootless jailbreak. Use the result as one input to a risk assessment. For sensitive operations that already go through your server, App Attest can provide additional evidence about the app instance. [Apple DeviceCheck](https://developer.apple.com/documentation/DeviceCheck) · [Server-side app validation](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server)

### React Native

1. Copy `react-native/specs/NativeRootHideIntegrity.ts` and `react-native/rootHideIntegrity.ts` into your app, preserving their relative paths. If the app already has a directory for specs, put the spec there and update the import.
2. Add `ios/RHIntegrityProbe.h`, `ios/RHIntegrityProbe.m`, and `react-native/ios/RCTNativeRootHideIntegrity.mm` to the Xcode project and select the app target.
3. Merge the following configuration into `package.json`. If `codegenConfig` already exists, keep its `name` and `jsSrcsDir` and add the entry under `ios.modules`. Update the import in `RCTNativeRootHideIntegrity.mm` to use the header generated for that `name`. This setup uses the New Architecture. [React Native Codegen](https://reactnative.dev/docs/the-new-architecture/using-codegen)
4. Run `pod install` in `ios/` and rebuild the app from the Xcode workspace.

```json
{
  "codegenConfig": {
    "name": "RootHideIntegritySpec",
    "type": "modules",
    "jsSrcsDir": "specs",
    "ios": {
      "modules": {
        "NativeRootHideIntegrity": {
          "className": "RCTNativeRootHideIntegrity"
        }
      }
    }
  }
}
```

```typescript
import {assessIOSIntegrity} from './rootHideIntegrity';

const assessment = await assessIOSIntegrity();
```

### Flutter

1. Copy `flutter/lib/root_hide_integrity.dart` into the app's `lib/` directory.
2. Add `ios/RHIntegrityProbe.h`, `ios/RHIntegrityProbe.m`, and `flutter/ios/RootHideIntegrityChannel.swift` to the Runner target in Xcode. Add `#import "RHIntegrityProbe.h"` to the Runner bridging header.
3. For apps using `UIScene`, add the call below to `didInitializeImplicitFlutterEngine` in `AppDelegate` alongside the existing plugin registration. If the app uses its own engine, use that engine's `binaryMessenger` after initialization. [Flutter platform channels](https://docs.flutter.dev/platform-integration/platform-channels)

```swift
// Inside didInitializeImplicitFlutterEngine(_:)
RootHideIntegrityChannel.register(
    using: engineBridge.applicationRegistrar.messenger()
)
```

```dart
import 'root_hide_integrity.dart';

final assessment = await assessIOSIntegrity();
```
