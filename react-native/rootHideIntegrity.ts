import {Platform} from 'react-native';
import nativeIntegrity from './specs/NativeRootHideIntegrity';

export type IntegrityStatus =
  | 'indicators_found'
  | 'no_visible_indicators'
  | 'unsupported';

export type IntegrityAssessment = {
  status: IntegrityStatus;
  signals: ReadonlyArray<string>;
};

export async function assessIOSIntegrity(): Promise<IntegrityAssessment> {
  if (Platform.OS !== 'ios') {
    return {status: 'unsupported', signals: []};
  }
  if (!nativeIntegrity) {
    throw new Error('NativeRootHideIntegrity is not registered on iOS');
  }
  const {status, signals} = await nativeIntegrity.assess();
  if (
    status !== 'indicators_found' &&
    status !== 'no_visible_indicators' &&
    status !== 'unsupported'
  ) {
    throw new Error('NativeRootHideIntegrity returned an unknown status');
  }
  return {status, signals};
}
