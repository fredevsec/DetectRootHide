import {TurboModuleRegistry} from 'react-native';
import type {TurboModule} from 'react-native';

type NativeAssessment = {
  status: string;
  signals: ReadonlyArray<string>;
};

export interface Spec extends TurboModule {
  assess(): Promise<NativeAssessment>;
}

export default TurboModuleRegistry.get<Spec>('NativeRootHideIntegrity');
