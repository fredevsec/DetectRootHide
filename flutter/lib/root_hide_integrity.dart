import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

enum IntegrityStatus { indicatorsFound, noVisibleIndicators, unsupported }

class IntegrityAssessment {
  const IntegrityAssessment(this.status, this.signals);

  final IntegrityStatus status;
  final List<String> signals;
}

const _channel = MethodChannel('roothide_detection/integrity');

Future<IntegrityAssessment> assessIOSIntegrity() async {
  if (kIsWeb || defaultTargetPlatform != TargetPlatform.iOS) {
    return const IntegrityAssessment(IntegrityStatus.unsupported, []);
  }

  final response =
      await _channel.invokeMapMethod<String, Object?>('assess');
  if (response == null) {
    throw const FormatException('The iOS integrity response was empty');
  }
  final status = switch (response['status']) {
    'indicators_found' => IntegrityStatus.indicatorsFound,
    'no_visible_indicators' => IntegrityStatus.noVisibleIndicators,
    'unsupported' => IntegrityStatus.unsupported,
    _ => throw const FormatException('Unknown iOS integrity status'),
  };
  final signals = response['signals'];
  if (signals is! List || signals.any((signal) => signal is! String)) {
    throw const FormatException('Invalid iOS integrity signals');
  }
  return IntegrityAssessment(status, List<String>.unmodifiable(signals));
}
