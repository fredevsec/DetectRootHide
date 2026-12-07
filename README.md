# Detecção defensiva do Dopamine RootHide

![Ilustração de uma maçã dividida entre código colorido e uma silhueta branca](assets/cover.png)

O inspetor identifica o arquivo distribuído pelo hash e por indicadores no pacote. O módulo iOS observa sinais do ambiente a partir do próprio processo do app. Ambos usam os arquivos fornecidos como referência.

## Arquivos IPA e TIPA

Os dois arquivos locais da versão **3.0.13-30** são idênticos byte a byte. Cada um tem **55.348.740 bytes**, **104 arquivos** e SHA‑256 `98bc39c88161da1671eda56bd4139c85507b9089a8fdae80b333e975b88438f9`. O app declara o bundle ID `com.opa334.Dopamine-roothide`, iOS mínimo 15.0 e um executável arm64. O pacote contém `libroothider.dylib`, o marcador `Dopamine.roothide` e o RootHide Manager 1.4.0. O `basebin.tar` também contém `roothidehooks.dylib`. A presença de dados de assinatura Mach-O e de `CodeResources` foi verificada. A validade criptográfica da assinatura e a procedência da distribuição ficaram sem validação.

O ZIP de código 3.x confirma o bundle ID usado no empacotamento e o formato de diretório associado ao RootHide observado nas amostras. A correspondência entre o código e todos os binários da distribuição ficou sem validação.

Com Python 3.11 ou posterior, execute o inspetor na raiz do repositório e informe os caminhos das suas cópias locais dos pacotes. O programa lê os arquivos diretamente e imprime um relatório JSON.

```powershell
python .\inspect_package.py --verify-crc ..\Dopamine-roothide-3.0.13-30.ipa ..\Dopamine-roothide-3.0.13-30.tipa
```

| Veredito | Significado |
| --- | --- |
| `exact_sample` | SHA‑256 coincide com os arquivos analisados. |
| `roothide_package_indicators` | O bundle ID ou um dos marcadores conhecidos apareceu no pacote. |
| `no_package_indicators` | O pacote pôde ser lido e os indicadores procurados estavam ausentes. |

O código de saída é 1 se algum arquivo falhar na inspeção. Use `--verify-crc` para verificar todas as entradas, além das lidas para identificar o app.

## Detecção dentro do app

As duas integrações usam [RHIntegrityProbe](ios/RHIntegrityProbe.m). Ele observa o nome e o caminho das bibliotecas carregadas no próprio processo e verifica se o caminho rootless padrão está visível. O retorno contém apenas o status e nomes de sinais. O detector opera localmente.

| Status | Significado |
| --- | --- |
| `indicators_found` | Pelo menos um artefato visível corresponde a um indicador. |
| `no_visible_indicators` | A sondagem terminou com zero indicadores visíveis. O estado do sistema segue indeterminado. |
| `unsupported` | A plataforma ou ambiente atual, inclusive o simulador iOS, está fora do escopo da sondagem. |

`roothide_library_loaded` e `roothide_path_loaded` indicam artefatos associados ao RootHide. `rootless_path_loaded` e `rootless_path_visible` são sinais genéricos de jailbreak rootless. Use o status como entrada para uma avaliação de risco. Em operações sensíveis que já passam pelo seu servidor, o App Attest pode acrescentar evidência sobre a instância do app. A Apple documenta os limites da atestação para identificar um sistema comprometido. [Apple DeviceCheck](https://developer.apple.com/documentation/DeviceCheck) · [Validação de apps no servidor](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server)

### React Native

1. Copie `react-native/specs/NativeRootHideIntegrity.ts` e `react-native/rootHideIntegrity.ts` para o app preservando os caminhos relativos entre eles. Se o app já usa outra pasta para specs, ajuste o import e ponha a spec nessa pasta.
2. Adicione `ios/RHIntegrityProbe.h`, `ios/RHIntegrityProbe.m` e `react-native/ios/RCTNativeRootHideIntegrity.mm` ao projeto Xcode e marque o target do app.
3. Incorpore a configuração abaixo ao `package.json`. Se já existir `codegenConfig`, preserve seu `name` e `jsSrcsDir` e acrescente a entrada a `ios.modules`. O import de `RCTNativeRootHideIntegrity.mm` deve usar o nome do cabeçalho gerado para esse `name`. A configuração abaixo usa a Nova Arquitetura e o formato atual de registro do Codegen. [React Native Codegen](https://reactnative.dev/docs/the-new-architecture/using-codegen)
4. Rode `pod install` em `ios/` e recompile o app a partir do workspace Xcode.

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

1. Copie `flutter/lib/root_hide_integrity.dart` para `lib/` do app.
2. Adicione `ios/RHIntegrityProbe.h`, `ios/RHIntegrityProbe.m` e `flutter/ios/RootHideIntegrityChannel.swift` ao target Runner no Xcode. No bridging header do Runner, adicione `#import "RHIntegrityProbe.h"`.
3. Em apps com `UIScene`, acrescente a chamada abaixo ao `didInitializeImplicitFlutterEngine` do `AppDelegate`, junto ao registro de plugins que o app já faz. Se o app tem uma engine própria, use o `binaryMessenger` dessa engine após a inicialização. [Canais de plataforma do Flutter](https://docs.flutter.dev/platform-integration/platform-channels)

```swift
// Dentro de didInitializeImplicitFlutterEngine(_:)
RootHideIntegrityChannel.register(
    using: engineBridge.applicationRegistrar.messenger()
)
```

```dart
import 'root_hide_integrity.dart';

final assessment = await assessIOSIntegrity();
```

### Validação no aparelho

Em testes locais com caminhos simulados, a função de classificação deixou passar um dos 27 casos na primeira execução. O caso reproduzia um nome de biblioteca gerado pelo RootHide 3.x. Confirmei o formato no código e no binário distribuído. Após a correção, a mesma bateria passou nos 27 casos. O teste substituiu `dladdr` por entradas controladas e cobriu apenas a classificação das imagens. O Codegen do React Native 0.84.1 gerou o seletor esperado. A integração Flutter passou por conferência estática do canal, método e campos.

Falta medir a visibilidade dos sinais em iPhones reais. O RootHide pode estar ativo enquanto o processo do app observa apenas bibliotecas comuns. Uma biblioteca com nome coincidente também pode gerar um sinal positivo.

Compare o retorno em um iPhone sem jailbreak, em um aparelho autorizado com RootHide e no simulador. Registre o status e os sinais em cada ambiente. Um retorno sem indicadores num aparelho com RootHide mede um limite da visibilidade do app. Um erro de registro do módulo deve ser tratado como falha de integração.
