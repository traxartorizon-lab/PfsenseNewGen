# Agente nativo de laboratório

Além do ensaio inicial abaixo, o modo `-local-source` verifica arquivos e identidades locais. [Contrato e limites](LOCAL-SOURCE.md) · [Validação no guest](LOCAL-SOURCE-VALIDATION.json). O verificador PF separado está descrito em [PF-LAB.md](PF-LAB.md); ele não transforma a CLI em um serviço de produção.

Em 07/12/2026, o pipeline EVE → política local → análise restrita ARTEX → validação foi executado em **pfSense CE 2.9.2**, build `20261204-0514`, como `nobody` (UID 65534). O resultado aceitou quatro observações sintéticas e terminou com cinco intenções de bloqueio em memória, `analysisStatus: accepted` e `applicationStatus: simulation_only`. Registro: [NATIVE-VALIDATION.json](NATIVE-VALIDATION.json).

O executável `artex-analysis/cmd/pfsense-ligth` usa os pacotes Go `native/eve`, `native/policy`, `native/ledger` e `native/safejson`, além do analisador restrito existente. O caminho nativo não depende de Node.js, pacotes externos ou SDK Norma. A licença e a proveniência estão em [artex-analysis/NOTICE.md](artex-analysis/NOTICE.md) e [artex-analysis/LICENSE](artex-analysis/LICENSE).

## Executar a demonstração

Na raiz do repositório, usando o executável compilado para o sistema em uso:

```text
pfsense-ligth -config config/lab.json -source-config config/suricata-lab.json -input fixtures/eve.synthetic.jsonl -lab-envelopes -lab-retime -analysis fixture -compact
```

`-lab-envelopes` aceita as identidades sintéticas do envelope. `-lab-retime` altera explicitamente os horários das fixtures para o relógio atual. Esses modos não autenticam coletores. Sem envelopes, a CLI exige `-collector`, `-sensor-boot` e `-interface` fornecidos pelo chamador e recebe EVE JSONL por arquivo ou stdin; o transporte autenticado ainda precisa ser implementado.

`-analysis none` é o padrão e preserva a prevenção local em simulação. `-analysis fixture` gera resposta sintética sem rede. `-analysis openai` seleciona explicitamente o cliente remoto existente e exige `OPENAI_API_KEY` e `ARTEX_LLM_MODEL`; não houve chamada real nesta validação. A resposta analítica só pode escolher candidatos locais e passa pela revalidação de escopo, política, identidade, digest, expiração e replay.

## Build e mídia

`lab/Build-NativeLabMedia.ps1` exige PowerShell 7 e o toolchain Go previamente verificado no caminho local esperado. Ele executa os testes do módulo e `go vet`, compila Windows/amd64 e FreeBSD/amd64 com `CGO_ENABLED=0` e produz uma ISO **de dados, sem boot**, com binário, configurações, fixtures, fontes, licença, aviso e manifesto de hashes. O build validado capturou as fontes Go e os dados; a inclusão dos scripts PowerShell foi adicionada ao helper depois desse build. Os artefatos ficam fora do Git; `artifacts/native/latest-build.json` identifica o build. A ISO não instala pfSense e não é a mídia de instalação offline prevista em [OFFLINE-INSTALLATION.md](OFFLINE-INSTALLATION.md).

No guest isolado, o binário foi copiado para `/usr/local/share/pfsense-ligth-lab/agent`, proprietário root, modo `0555`; configurações e fixtures ficaram root `0444`. A execução usou `su -m nobody` e `GOMEMLIMIT=64MiB`. Esse valor é alvo flexível do runtime Go; não é teto rígido, benchmark ou medição no Celeron. A VM tinha 4 GiB de RAM e duas interfaces em redes privadas. A mídia foi desmontada e ejetada depois, e o shell root foi encerrado.

## Limites atuais

A CLI limita cada configuração a 64 KiB, a entrada total a 8 MiB e 4.096 registros; envelopes têm até 64 KiB e registros EVE têm teto de 32 KiB. O ledger mantém até 128 evidências e 16 pacotes, com até 12 eventos e 64 KiB de contexto por pacote. A política conserva seus limites de entradas, admissões, deduplicação, TTL e vínculos. Esses limites de estruturas não medem RAM ou vazão.

A configuração sintética usa `192.168.10.0/24`, enquanto a LAN observada do guest é `192.168.1.0/24`. A demonstração é um lote sintético e não representa coleta da rede real. Não há serviço, listener, sensor autenticado, persistência, reconciliação, conector `pf`, alteração de regras ou encerramento de estados. A dashboard permanece desconectada. Revisão de kernel/backports, restauração offline e testes no hardware alvo continuam pendentes; produção não está aprovada.
