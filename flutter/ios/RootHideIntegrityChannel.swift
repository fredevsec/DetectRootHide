import Flutter

enum RootHideIntegrityChannel {
    static func register(using messenger: FlutterBinaryMessenger) {
        let channel = FlutterMethodChannel(
            name: "roothide_detection/integrity",
            binaryMessenger: messenger
        )
        channel.setMethodCallHandler { call, result in
            guard call.method == "assess" else {
                result(FlutterMethodNotImplemented)
                return
            }
            result(RHIntegrityProbe.assess())
        }
    }
}
