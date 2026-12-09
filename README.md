# pfSense Ligth — política defensiva e análise restrita

Protótipo de uma política defensiva que prioriza bloquear suspeitas, conforme a preferência escolhida para o projeto. O objetivo é executar coleta, decisão e contenção no próprio pfSense, sem exigir um SIEM.

**A execução padrão continua em simulação e o projeto ainda não é um pacote pfSense para produção.** Um experimento explícito de laboratório já aplicou bloqueios reais no PF, com pacotes controlados e escopo fixo; isso não habilita contenção de uma rede real. O plano declarativo **não é uma configuração importável** do pfSense.

**Validação de 09/12:** Go 1.27.5; 155 testes Go e 122 Node aprovados; NOC com 31 verificações reais de autenticação/arquivos e bloqueio/liberação no PF. O instalador passou testes de recuperação e proteção de arquivos. A expiração independente e os processos do supervisor passaram testes nativos. `govulncheck` não encontrou achados conhecidos nos dois alvos; sua base ainda informa 04/12. Node local atualizado para 24.24.0 após o boletim de hoje; a base pfSense mantém pendências. [Resultados e limites](SECURITY-REVIEW.md).

O protótipo conecta contexto local, um componente analítico restrito derivado do ARTEX e validação das decisões. No **pfSense CE 2.9.2**, doze cabeçalhos UDP controlados em uma TAP geraram logs reais do kernel. O leitor protegido e o classificador ARTEX estatístico produziram uma intenção que o controlador NOC aplicou no PF de laboratório; pacotes confirmaram bloqueio automático, controle não afetado e liberação temporária, sem nuvem. Esse ensaio usou diário em memória e child anchor exclusivo. Persistência nativa e autenticação HTTPS foram ensaiadas separadamente. Serviço de produção continua pendente. [Coleta e contenção](COLLECTOR-NATIVE-VALIDATION.json), [PF persistente](NOC-NATIVE-VALIDATION.json).

A leitura local verificável passou seis verificações no pfSense como `nobody` (UID 65534): arquivo protegido aceito; arquivo gravável por terceiros, link simbólico e três flags de identidade recusados. Isso verifica o arquivo local e não autentica o processo sensor. [Leitura local](LOCAL-SOURCE.md) e [resultado](LOCAL-SOURCE-VALIDATION.json).

O [perfil High](profiles/high/README.md) reutiliza o mesmo núcleo para CPUs mais potentes e RAM a partir de 8 GiB. Seu arquivo de perfil é descritivo e ainda não configura o runtime. No PC do projeto, `pfsense high` contém o perfil e uma cópia verificada do Netgate Installer original, que exige Internet; não é um novo instalador offline. O modelo local mais complexo ainda não está implementado e exige integração e benchmarks; 8 GiB não garantem que ele caiba na memória.

As atualizações oficiais da base serão preservadas; a integração terá verificação própria de compatibilidade e assinatura. [Estado da implementação e limites](UPDATES.md).

A [instalação por terminal em um pfSense existente](install/README.md) está em desenvolvimento: bootstrap com assinatura fixada, pacote verificado, diário transacional, rollback e proteção contra downgrade. Nenhuma release foi aprovada para produção. A ISO offline inicializável e o ensaio completo de instalação ainda não foram concluídos.

## ARTEX como analisador de logs e decisões

O diretório `artex-analysis` contém um **recorte analítico derivado do ARTEX**, adaptado do caminho de conclusão de contexto de `Compactor.compress` no ARTEX 0.3.15, snapshot `e6ec56999175509551a1e43a3ee3b053d0941bd9`. Ele preserva o padrão de prompt controlado pelo host, contexto serializado, resposta limitada e chamada `Complete`, com tipos locais e um prompt defensivo. Usa somente a biblioteca padrão do Go, sem importar o SDK Norma. A autoria, as modificações e a licença AGPL-3.0 estão registradas em `artex-analysis/NOTICE.md` e `artex-analysis/LICENSE`. [Trecho de referência preservado](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/agent/compaction.go#L514-L529).

O componente não inicia os agentes, ferramentas de pentest, shell, MCP, scanners, banco ou interface do ARTEX original. Não possui acesso ao firewall nem um executor de ferramentas. Não é a execução integral do ARTEX nem um modo defensivo pronto encontrado no projeto original. `ARTEX-ANALYSIS-REVIEW.json` registra a inspeção arquitetural e os limites da adaptação; essa revisão não é uma auditoria completa de segurança ou de qualidade da detecção.

O backend OpenAI só é selecionado com `--openai`, exige `OPENAI_API_KEY` e `ARTEX_LLM_MODEL` e usa o endpoint fixo da API. A seleção de um modelo compatível com o schema e os limites precisa ser validada antes de habilitar chamadas. Sem seleção explícita de backend, a CLI Go retorna `provider_unavailable`; `--fixture-response` lê uma resposta local de teste. O código impõe uma análise simultânea por instância, prazo de 20 segundos, limites de entrada/saída e rejeição de chamadas de ferramentas. Esses limites não constituem uma medição de memória, custo ou latência no equipamento alvo.

### Pipeline de evidências e decisões

1. `lib/suricata.mjs` normaliza alertas EVE, preserva IDs exatos e produz IDs estáveis por coletor, inicialização do sensor, interface, horário e sessão. Só campos selecionados entram na evidência; payloads, credenciais, URLs e a narrativa livre da assinatura ficam de fora. A interface vem do canal fornecido pelo chamador. Isso ainda não autentica o sensor.
2. Uma assinatura explicitamente aprovada em `config/suricata-lab.json`, com direção e atribuição válidas e contadores de sessão nas duas vias, pode gerar intenção preventiva imediatamente, antes da análise. Alertas desconhecidos com a mesma prova e uma tupla original coerente podem oferecer candidatos para triagem; sua presença não confirma invasão. Alerta unilateral ou sem atribuição suficiente não oferece esses candidatos. Alertas de rede não fabricam quarentena de um ativo LAN.
3. `lib/analysis.mjs` mantém evidências e mapeamentos privados em memória. O pacote analítico usa referências pseudonimizadas de sujeitos e pares, evidências e candidatos permitidos; não envia IPs literais. Seu digest vincula o pacote à política, à revisão da normalização e ao contexto local de identidade. Nas informações de sinal, `sourcePort` pertence a `subjectRef` e `destinationPort` a `peerRef`, inclusive quando a direção do pacote observado está invertida.
4. O analisador responde com IDs de evidências e candidatos, ação e risco dentre os oferecidos. O host revalida digest, prazo, replay, política, vínculos do ativo e escopo antes de admitir as ações no simulador. Uma resposta não escolhe IPs, TTLs ou comandos arbitrários. Alteração relevante de identidade DHCP invalida o contexto anterior. A classificação `benign` ou a ação `observe` não liberam bloqueios existentes.

O contexto, as evidências e os candidatos são limitados. A base ainda não correlaciona todo o histórico da rede, não mede falsos positivos e não possui dataset de detecção validado. A aprovação humana por ocorrência não é exigida: a autorização vem da validação local. O classificador estatístico foi ensaiado com metadados reais controlados. Há um serviço experimental com fila de 128 origens e descarte de evidência antiga; o NOC informa cobertura parcial em sobrecarga. Serviço contínuo, recuperação independente, C2/upload/quarentena ao vivo, provedor externo e LLM local continuam pendentes.

`config/artex-analysis-plan.json` registra o estado e as próximas lacunas. `analysis-demo.mjs` e `cmd/pfsense-ligth` continuam em simulação. No caminho nativo, `native/eve`, `native/policy` e `native/ledger` executam normalização, política e validação no mesmo processo Go. A aplicação real restrita é um ensaio separado em `cmd/artex-lab-enforce`, com `native/labpf`, acionado explicitamente pelo operador como root.

## Dashboard NOC demonstrativa

`dashboard/connected.*`, `pfsense/` e `native/noc`/`native/noclocal` implementam liberação de 15/30/60 minutos, exceção exata removível, revisão, diário persistido e novo bloqueio por suspeita nova. O gateway usa sessão nativa e socket local exclusivo para root. **O laboratório confirmou operações NOC→PF, persistência nativa e 31 verificações de autenticação/arquivos. Coleta contínua e ciclo de serviço de produção ainda não foram validados.** [Gateway](pfsense/README.md), [PF nativo](NOC-NATIVE-VALIDATION.json), [autenticação](NOC-AUTH-VALIDATION.json).

Cada bloqueio oferece **Desbloquear**, com confirmação, motivo e revisão. Uma nova suspeita pode bloquear novamente durante a liberação temporária; a exceção permanece até remoção manual. No backend nativo, o alcance é global para aquele IP e tipo de bloqueio, em todas as interfaces, conforme informado na tela. O laboratório genérico também suporta escopos por interface. O NOC conectado persiste exceções e auditoria no diário protegido; a demonstração anterior mantém dados somente em memória e não aplica ações no PF.

O painel distingue a interface de origem da evidência do alcance do bloqueio. O histórico é limitado: para admitir novas detecções, registros antigos já expirados e confirmados como removidos podem ser descartados com suas referências de auditoria. Exceções permanentes e efeitos incertos são preservados.

Abra [dashboard/index.html](dashboard/index.html) diretamente no navegador do PC. A página funciona com arquivos locais, sem instalar dependências, abrir servidor, consultar APIs ou carregar recursos de terceiros. Os quatro arquivos do diretório `dashboard` devem permanecer juntos.

A interface oferece mapa ilustrativo dos fluxos entre IP observado, gateway e ativo, série de eventos por minuto simulado, filtros por risco/ativo/busca, seleção de incidente com evidências, linha do tempo e leitura ARTEX de exemplo. Há pausa, reinício e tela cheia quando suportada pelo navegador. A preferência de movimento reduzido inicia a emulação pausada. O cenário é finito e as métricas são calculadas a partir dos eventos filtrados; alvos repetidos não duplicam a contagem de intenções ativas.

O fluxo ilustrativo respeita a política de bloquear primeiro: uma intenção preventiva é solicitada antes da leitura ARTEX de exemplo. Os segundos demonstrados são etapas fictícias, não uma medição ou promessa de latência. Solicitação, confirmação simulada e falha simulada aparecem como estados distintos. Uma falha não é contabilizada como contenção ativa. A interface não modifica a administração do pfSense nem aplica regras.

**Todos os dados da dashboard são sintéticos; ela ainda não está ligada ao pipeline EVE/ARTEX.** O mapa representa uma topologia, sem geolocalização real. A página não recebe logs, chamadas de modelos, telemetria, sessões administrativas ou credenciais. O contrato da futura integração está em `config/dashboard-contract.json` e exige origem dos dados, autorização, distinção entre intenção e ação confirmada e indicação de dados desatualizados.

Os 15 testes da dashboard exercitam o modelo de apresentação, filtros, séries, prazos, deduplicação, cancelamento, revisão obsoleta, exceções e auditoria. A renderização e os controles em navegador não foram validados nesta etapa.

## Situação de segurança em 06/12/2026

O uso em produção continua **não aprovado**. `SECURITY-BASELINE.json` registra a revisão datada de fontes oficiais de pfSense, FreeBSD e Suricata, incluindo pendências de aplicabilidade e de backports. `SECURITY-NODE.json` registra o runtime de desenvolvimento e o boletim pendente do Node.js. Esses registros não são uma auditoria de uma instalação real e não garantem ausência de vulnerabilidades.

A integridade da mídia fornecida foi verificada em 06/12/2026: o SHA-256 de `netgate-installer-v1.2-RELEASE-amd64.iso.gz` corresponde ao publicado pela Netgate, e a ISO extraída possui o mesmo tamanho e hash do conteúdo descomprimido em streaming. O registro está em `MEDIA-VERIFICATION.json`. Posteriormente, uma cópia local foi usada para instalar a base oficial no laboratório; a mídia original continua intacta. Essa conferência confirma os bytes da mídia oficial; não constitui auditoria de malware ou garantia de ausência de vulnerabilidades.

O Netgate Installer oficial busca os pacotes pela Internet durante a instalação; a versão 1.2 é a do instalador e não fixa a versão do pfSense que será instalada. Os checksums oficiais se referem ao arquivo originalmente baixado e comprimido, como `.gz`; o hash da ISO descomprimida foi comparado separadamente ao conteúdo descomprimido daquele arquivo. A mídia ficará fora do versionamento do código. [Funcionamento do instalador](https://docs.netgate.com/pfsense/en/latest/install/netinstaller.html), [verificação da mídia](https://docs.netgate.com/pfsense/en/latest/install/download-installer-image.html).

## Executar

As versões de desenvolvimento declaradas em `package.json` são **Node.js `^24.24.0 || ^26.15.0`**, incluindo as correções publicadas em 09/12. Node.js é usado pelo simulador; o agente nativo usa Go e não depende de Node no pfSense. Ainda não existe pacote aprovado para produção. Não há dependências externas; não é necessário executar `npm install`. O programa não baixa modelos, pacotes ou amostras e os exemplos não contêm malware.

Essas versões não representam aprovação de segurança para produção. Em 09/12/2026, o projeto Node.js publicou correções de severidade máxima **HIGH** nas versões 22.24.0, 24.24.0 e 26.15.0. O runner local 24.24.0 teve checksum oficial e assinatura Authenticode conferidos e passou os 122 testes. [Boletim oficial do Node.js](https://nodejs.org/en/blog/vulnerability/december-2026-security-releases).

O runner embutido 24.22.3 foi usado somente para testes offline com dados sintéticos. Ele não satisfaz a faixa declarada em `package.json` e não está aprovado para produção. A seleção do runtime para qualquer serviço depende de atualizar e revisar `SECURITY-NODE.json`.

Na raiz deste repositório:

```powershell
node tools/run-tests.mjs
node cli.mjs config/lab.json fixtures/suspicions.jsonl
```

Os atalhos equivalentes são `npm test` e `npm run demo`. O primeiro comando executa os testes encontrados pelo Node; a quantidade e o resultado aparecem na saída. A demonstração escreve JSONL no terminal: primeiro `rule_plan`, depois uma decisão por evento e, ao final, `snapshot`.

### Testar e compilar o componente Go

O módulo declara Go **1.27.5** em `artex-analysis/go.mod`, sem dependências externas. Use um toolchain instalado e revisado; `GOTOOLCHAIN=local` impede obtenção automática de outro toolchain e `GOPROXY=off` desabilita o proxy de módulos. Na raiz, em PowerShell no Windows:

```powershell
Push-Location .\artex-analysis
$env:GOTOOLCHAIN = 'local'
$env:GOPROXY = 'off'
go test ./...
go vet ./...
go build -trimpath -o artex-analysis.exe ./cmd/artex-analysis
Pop-Location
```

Para gerar o artefato FreeBSD/amd64, execute os comandos abaixo em uma sessão PowerShell dedicada de build, a partir da raiz. A compilação cruzada não executa testes nem demonstra compatibilidade com uma instalação pfSense:

```powershell
Push-Location .\artex-analysis
$env:GOTOOLCHAIN = 'local'
$env:GOPROXY = 'off'
$env:GOOS = 'freebsd'
$env:GOARCH = 'amd64'
$env:CGO_ENABLED = '0'
go build -trimpath -o artex-analysis-freebsd-amd64 ./cmd/artex-analysis
Pop-Location
```

### Pipeline nativo no pfSense

`lab/Build-NativeLabMedia.ps1` testa e compila os componentes nativos e cria uma ISO de dados sem boot, contendo fontes, licença, manifesto, binários FreeBSD e fixtures. A compilação atual passou **151 testes Go e `go vet`**; a suíte Node passou **122 testes**. Os registros antigos permanecem históricos. As provas recentes estão em [NOC-NATIVE-VALIDATION.json](NOC-NATIVE-VALIDATION.json), [NOC-AUTH-VALIDATION.json](NOC-AUTH-VALIDATION.json) e [INSTALL-RECOVERY-VALIDATION.json](INSTALL-RECOVERY-VALIDATION.json).

O lote histórico FreeBSD/amd64, sem CGO, executado como `nobody` (UID 65534), produziu quatro registros, nenhum rejeitado, análise `fixture` aceita e cinco intenções simuladas. A mídia e o shell foram encerrados naquela execução, conforme [NATIVE-VALIDATION.json](NATIVE-VALIDATION.json). A mídia de dados não é um instalador offline. Comandos e limites do agente estão em [NATIVE-AGENT.md](NATIVE-AGENT.md).

### Aplicação real restrita no LAB

Em 08/12/2026, o ensaio `pfenforce` passou no guest CE 2.9.2 com 4 GiB e duas interfaces Hyper-V `Private`. Pacotes controlados por TAP confirmaram baseline, bloqueio de entrada e de saída, controle não afetado, liberação manual e parcial, nova revisão com duas intenções após decisão ARTEX `fixture` e novo bloqueio. O encaminhamento do pacote de teste reduziu seu TTL de 64 para 63; a expiração de 10 segundos restaurou o tráfego. As regras principais do PF permaneceram iguais e a limpeza dos recursos do ensaio foi confirmada. [Evidências e hashes](PF-LAB-VALIDATION.json).

Ao final, o shell root foi fechado, o menu CE 2.9.2 voltou a ficar visível e o DVD foi ejetado, sem reiniciar a VM. As duas interfaces continuaram privadas.

O adaptador `native/labpf` atua apenas no child anchor fixo `userrules/artex_lab` e nos endereços de documentação do ensaio. Não recarrega as regras globais nem encerra estados globalmente. O descritor TAP foi controlado por root com modo `0600`; o sysctl de abertura de TAP por usuário, já em `1`, permaneceu inalterado. A resposta analítica e as observações eram sintéticas: **não houve Suricata ao vivo, detecção de ataque real ou chamada à API**.

Esse helper exige root e acionamento explícito de laboratório. Não é serviço, pacote de produção ou integração da NOC. A expiração depende da execução do helper; não há watchdog independente que remova o bloqueio após morte do processo.

### Demonstração EVE → contexto → ARTEX → política

Depois de compilar o binário para o sistema em uso, execute na raiz:

```powershell
node analysis-demo.mjs
```

O atalho é `npm run analysis:demo`. A demonstração ajusta **somente os horários das fixtures sintéticas** ao relógio atual, normaliza EVE, admite as intenções preventivas conhecidas, monta um pacote e chama o binário Go com uma resposta de teste local. O resultado passa pela validação do host antes do snapshot final. Ela cria `.tools/analysis-demo/response.json`, fora do versionamento. O resultado não vem de um modelo e o comando não faz chamada à API.

`node analysis-demo.mjs --openai` está bloqueado por `SECURITY-NODE.json.networkAnalysisApproved=false` enquanto a revisão de segurança do Node estiver pendente. Depois da atualização e revisão, poderá substituir a resposta de teste pelo backend remoto explicitamente. Esse comando pode gerar cobrança e exige as duas variáveis de ambiente descritas acima; não foi executado nesta implementação. Antes desse uso, atualize o runtime conforme `SECURITY-NODE.json` e reveja o boletim pendente. As credenciais ficam fora dos arquivos de configuração e do repositório. Não há instrução para usar uma assinatura do ChatGPT como credencial de API.

O cliente envia `store: false`, mas isso não garante retenção zero: controles de monitoramento de abuso e de cache da API têm regras próprias. A compatibilidade do modelo com Chat Completions e Structured Outputs deve ser conferida; modelos fine-tuned podem rejeitar os limites de arrays usados neste schema. [Formato de resposta](https://developers.openai.com/api/docs/guides/structured-outputs), [controles de dados](https://developers.openai.com/api/docs/guides/your-data).

## Laboratório e instalação offline

O laboratório Hyper-V já iniciou a base oficial **CE 2.9.2**, build `20261204-0514`, pelo disco e sem Internet. A ISO do instalador foi ejetada após confirmar o boot; WAN e LAN voltaram às redes privadas. A instalação usou saída temporária com 14 ACLs restritas. O agente nativo e o recorte ARTEX foram depois executados no guest com fixtures, sem privilégios e sem serviço permanente. A VM tem 4 GiB de RAM e duas interfaces privadas. A configuração sintética `192.168.10.0/24` não corresponde à LAN real observada `192.168.1.0/24`; o teste não coletou tráfego dessa LAN. Estado e limitações: [LAB-VALIDATION.json](LAB-VALIDATION.json) e [lab/README.md](lab/README.md).

A ISO Netgate fornecida continua intacta. O instalador oficial depende de Internet e não inclui os pacotes de instalação. O caminho inicial para reinstalação offline será uma imagem de disco de uma base oficial instalada e validada, com restauração ensaiada sem rede. Uma ISO própria completa é uma segunda etapa de engenharia, ainda não construída nem validada. O escopo e as condições de aceitação estão em [OFFLINE-INSTALLATION.md](OFFLINE-INSTALLATION.md).

Uma decisão `would_block` e `applicationStatus: "simulation_only"` representam intenção no motor. O agente padrão não a aplica ao firewall. No ensaio PF explícito, o adaptador restrito confirmou ações reais sobre os pacotes do laboratório; isso não demonstra isolamento de equipamentos ou contenção de uma rede de produção.

A CLI Node.js de simulação limita o arquivo de configuração a **64 KiB** antes de interpretar o JSON e cada linha/envelope JSONL a **16 KiB** antes de formar sua representação completa. UTF-8 inválido, JSON inválido e entradas acima desses limites interrompem a simulação. Dentro de cada envelope, o motor aplica ainda o limite de **8 KiB por evento** configurado no laboratório. Os limites do agente Go estão em [NATIVE-AGENT.md](NATIVE-AGENT.md).

## Política de bloqueio

Um evento autorizado e válido já pode produzir bloqueio no nível `suspected`; não é necessário aguardar confirmação por IA. A preferência por contenção rápida aumenta a possibilidade de interromper tráfego legítimo.

| Nível informado pelo detector | Prazo inicial configurado |
| --- | --- |
| `suspected` | 15 minutos |
| `high` | 1 hora |
| `critical` | 4 horas |

Uma nova evidência pode estender uma entrada existente, até o limite de 4 horas contado da primeira decisão daquele episódio. Repetir o mesmo evento não renova o prazo. Uma `evidenceId` já usada também não renova ações já tratadas, mas pode justificar uma ação diferente para os endereços originalmente relacionados à observação. O relógio da simulação precisa avançar; expiração é avaliada nas chamadas ao motor, sem agendador em segundo plano.

Os limites do laboratório são 1.024 entradas ativas, 60 novas entradas por minuto, 4.096 chaves lembradas para deduplicação e **2.048 endereços em `assetBindings`**. Um ataque externo novo gera duas entradas e consome duas admissões. Eventos antigos há mais de 120 segundos ou mais de 10 segundos no futuro são rejeitados. O código também impõe tetos aos parâmetros numéricos e valida os timestamps antes de admitir ações. Esses limites de estruturas não constituem um limite medido de RAM do processo.

Cada evento admitido recebe uma revisão global crescente; suas ações compartilham essa revisão. Uma liberação condicional exige a revisão atual, impedindo que uma liberação atrasada de um episódio anterior remova uma nova admissão na mesma instância do motor. O contador não é reutilizado após expiração ou troca de identidade DHCP e rejeita novas admissões antes de transbordar. Ainda não existe persistência dessas revisões entre processos.

## Três grupos para a integração de produção

| Alias proposto | Regra declarativa | Uso |
| --- | --- | --- |
| `AI_SUSPECT_SOURCES` | WAN, entrada: bloquear origem do alias para qualquer destino | Impedir novas conexões da origem externa suspeita |
| `AI_SUSPECT_DESTS` | LAN/VLAN, entrada: bloquear qualquer origem para destino do alias | Impedir comunicação de saída para o IP suspeito |
| `AI_QUARANTINE` | LAN/VLAN, entrada: bloquear origem do alias para qualquer destino | Conter o endereço de um ativo interno identificado |

O detector `external_attack` inclui o **mesmo IP externo atribuído ao atacante** nos aliases de origem e destino; não inclui automaticamente a vítima. `suspicious_destination` inclui somente o destino externo. `lan_compromise` inclui somente o endereço interno que passou pela validação de vínculo do ativo.

O ensaio `native/labpf` implementa apenas origem e destino em IPv4, com endereços e anchor fixos. A tabela acima descreve a integração de produção pretendida; quarentena LAN real, cobertura geral IPv6 e regras de uma rede real ainda não foram implementadas ou validadas.

O bloqueio de destino é **global nas interfaces internas configuradas**: todos os clientes perdem acesso àquele IP. Não se limita ao cliente que originou o alerta. Essa abrangência atende à política de bloquear primeiro, mas pode interromper serviços compartilhados, CDN, VPN ou destinos usados legitimamente por outros clientes.

As regras pretendidas ficam acima das permissões gerais, em todas as interfaces internas e nas duas famílias de endereços. O conector ainda terá de validar a ordem real diante de regras flutuantes, automáticas, NAT e demais configurações existentes. Aliases podem agrupar endereços IPv4 e IPv6, mas a regra também precisa cobrir a família correspondente. [Regras do pfSense](https://docs.netgate.com/pfsense/en/latest/firewall/configure.html), [aliases e famílias de endereços](https://docs.netgate.com/pfsense/en/latest/firewall/aliases-features.html).

`recovery` lista destinos de recuperação de exemplo. O protótipo não converte essa lista em permissões. A integração deverá criar exceções estreitas, preservar o acesso administrativo definido e tratar os serviços de rede necessários sem liberar acesso geral de um ativo em quarentena.

### Conexões existentes e upload

O plano informa intenção de encerrar estados relacionados ao IP remoto ou ao host em quarentena. O conector de produção deverá primeiro confirmar a regra e depois encerrar seletivamente os estados correspondentes. Criar uma intenção não encerra uma sessão já aberta; o ensaio PF não executa esse encerramento. O tratamento de estados exige atenção especial às traduções de endereços e conexões em andamento. [Estados do firewall](https://docs.netgate.com/pfsense/en/latest/firewall/states.html).

As regras declarativas usam protocolo `any`: pretendem bloquear a comunicação inteira com o endereço selecionado, incluindo download e upload. O ensaio TAP confirmou bloqueio de pacotes controlados nas duas direções e encaminhamento do pacote de teste; não avaliou aplicações ou uploads reais. Conteúdo cifrado, serviços compartilhados e túneis limitam a atribuição; não há descriptografia neste projeto.

## Eventos, origem e identidade do ativo

Cada linha da demonstração contém `{ receivedAt, collectorId, event }`. `receivedAt` controla o relógio da simulação. O `collectorId` da CLI é apenas uma identidade de laboratório; escrever esse valor no JSON não autentica um sensor real.

O evento contém identificadores `id` e `evidenceId`, horário `observedAt`, `detector`, `risk`, `subjectIp`, interface e forma de atribuição. Para fontes e destinos externos, `subjectIp` é sempre o IP externo e `peerIp` é o ativo interno; exige-se `attribution: "bidirectional_session"`. Isso é uma declaração validada no formato, não prova de que o protótipo observou uma sessão. Um adaptador confiável deverá demonstrá-la.

A identidade de evento inclui coletor, detector e `id`, representados como tupla para evitar colisões entre identificadores que contenham `:`. A identidade da evidência usa um namespace separado e é compartilhada entre coletores. Por exemplo, uma observação pode primeiro bloquear um destino e depois acrescentar a quarentena do ativo interno relacionado, sem renovar o bloqueio já tratado. Reutilizar a evidência para um `subjectIp` ou `peerIp` fora do conjunto original é rejeitado com `evidence_scope_changed`. A primeira admissão ocupa duas chaves de memória; uma nova ação da mesma evidência acrescenta a chave do novo evento.

Para quarentena, `subjectIp` é interno e exige `attribution: "endpoint_binding"`, `assetId` e `bindingId` correspondentes a um vínculo ainda válido em `assetBindings`. Cada vínculo exige também **`generation` inteira, positiva e segura**, começando em 1 nos exemplos. Atualizações com geração menor são rejeitadas. A mesma geração só pode repetir o mesmo registro; mudar identidade ou validade nessa geração gera conflito. Uma alteração aceita precisa usar geração maior.

Mudar `assetId` ou `bindingId` remove a intenção antiga de quarentena daquele IP; um vínculo vencido também a invalida. Renovar o mesmo vínculo com geração maior não remove a quarentena por si só. Os registros de vínculo, inclusive expirados, permanecem em memória para preservar a geração mais recente e impedir rollback, respeitando `maxAssetBindings`; não há retirada automática desses registros. Ainda não há sincronização com DHCP, ARP/ND ou inventário real, nem persistência de gerações após reinício.

IPv4 e IPv6 são normalizados e tratados separadamente. Um alerta para o IPv4 de um equipamento **não coloca automaticamente todos os IPv6 desse equipamento em quarentena**, nem o contrário. O futuro adaptador precisará acompanhar todos os endereços válidos do ativo e as mudanças de concessão ou de endereços temporários. Endereços numéricos são usados sem resolução de nomes; IPv4 mapeado/embutido em IPv6 e endereços com zona são rejeitados.

Os IPs em `protectedIps` não podem ser sujeitos de contenção. Isso não cria permissões reais de administração. Sessão bidirecional e vínculo de ativo ajudam a reduzir erros de atribuição, mas não equivalem à identidade de uma pessoa e não eliminam os riscos de NAT compartilhado ou falsificação de IP.

## Cobertura e topologia

`config/lab.json` e `fixtures/suspicions.jsonl` são exemplos de laboratório. As sub-redes, interfaces, IPs de documentação e vínculos com validade fixa não representam a rede de produção. A simulação aceita faixas de documentação como candidatos externos para permitir demonstrações sem endereços reais; isso deverá ser revisto antes de qualquer conector operacional.

O pfSense consegue atuar sobre tráfego que o atravessa. Comunicação entre dois equipamentos da mesma VLAN pode ocorrer apenas no switch e escapar tanto à detecção quanto à contenção pelo firewall. Sensores adicionais, segmentação ou controles no switch/endpoint seriam necessários para essa cobertura. Reconhecimento puramente passivo ou consultas feitas fora da rede também podem não produzir sinais observáveis no pfSense.

## Perfil Celeron, 8 GB e link de 100 Mb/s

O perfil registrado é uma premissa de projeto, não uma medição de desempenho. O modelo exato do Celeron, as interfaces de rede, os pacotes, o volume de conexões e o uso de VPN ainda precisam ser conhecidos. A Netgate destaca que recursos habilitados e inspeção de tráfego alteram o dimensionamento e tornam imprecisa a estimativa para hardware de terceiros. [Dimensionamento oficial](https://docs.netgate.com/pfsense/en/latest/hardware/size.html).

O orçamento inicial propõe um agente leve, filas e histórico limitados, um único IDS com regras seletivas e prioridade de recursos para o firewall. Como alvo preliminar a medir, reservar pelo menos 2 GiB de folga e buscar consumo do agente inferior a 256 MiB; esses valores não são limites implementados nem resultados de benchmark. A memória do IDS deve ser dimensionada após escolher suas regras e medir a carga.

Não está previsto LLM grande nesse Celeron. O recorte atual pode solicitar análise remota de um contexto limitado, enquanto as políticas locais continuam autônomas. O driver demonstra um processo de análise e configura `GOMEMLIMIT=64MiB` como alvo do runtime Go; isso não é um teto rígido do processo nem do conjunto Node/Go/IDS. Ainda faltam fila de serviço, redundância de modelos e medições no hardware alvo. O protótipo não demonstra que o equipamento sustentará 100 Mb/s com IDS, VPN e todos os serviços habilitados.

## Próxima etapa operacional

1. Revisar os patches de Node.js após sua publicação e atualizar o runtime e `SECURITY-NODE.json` antes de habilitar qualquer serviço dependente dele; revisar também o toolchain Go escolhido.
2. Inventariar a edição/build, kernel, patches e pacotes realmente instalados no pfSense; resolver as pendências de aplicabilidade e de correção registradas em `SECURITY-BASELINE.json`.
3. Evoluir o adaptador restrito de LAB para um pacote e conector de produção, com aplicação, confirmação, reversão, recuperação após falha do processo e encerramento seletivo de estados.
4. Implementar sensores confiáveis, ingestão autenticada, acompanhamento de vínculos/gerações e persistência com reconciliação após reinício.
5. Avaliar as análises com dados benignos anonimizados, falsos positivos e falhas do provedor; definir fila, quotas, retenção e eventual redundância antes de habilitar a API.
6. Conectar a dashboard a dados autenticados e preservar a distinção entre intenção, aplicação confirmada, falha e dado desatualizado.
7. Validar recuperação administrativa, NAT, IPv4/IPv6, expiração, reinício e carga no equipamento Celeron antes de qualquer uso em produção.

A análise não autoriza cada pacote ou cada bloqueio local. Os testes automatizados verificam os contratos do pipeline; o ensaio PF acrescenta uma prova de pacotes reais no escopo fixo do LAB. Ainda faltam validações de produção, atualização, reinício e carga. Não houve chamada paga nem certificação de ausência de vulnerabilidades.
