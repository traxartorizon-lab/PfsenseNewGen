# Laboratório isolado

Registro de 07/12/2026: Hyper-V habilitado após reinicialização; a VM `PfsenseLigth-Lab` foi criada e iniciada. Ela usa geração 2, 2 vCPUs e disco dinâmico de 32 GiB. Foi criada com 8 GiB de RAM fixa e iniciada para instalação com **4 GiB**, devido à memória livre do host. Isso não valida desempenho de Celeron nem o orçamento final de 8 GiB. Secure Boot está desativado conforme a [documentação da Netgate](https://docs.netgate.com/pfsense/en/latest/recipes/virtualize-hyper-v.html).

A instalação de **pfSense CE 2.9.2**, build `20261204-0514`, foi concluída e o console confirmou **Bootup complete** no sistema instalado. A VM usa 4 GiB, 2 vCPUs, disco de 32 GiB e duas redes privadas. O lote histórico como `nobody` gerou quatro registros e cinco intenções simuladas, sem rejeições. Em 08/12/2026, um ensaio separado como root confirmou bloqueio e reversão reais no PF, restritos ao laboratório. A revisão dos patches efetivamente aplicados continua pendente. [Lote histórico](../NATIVE-VALIDATION.json) e [prova PF atual](../PF-LAB-VALIDATION.json).

## Criação e inicialização

`New-IsolatedLab.ps1` imprime um plano por padrão. `-Apply` exige sessão administrativa, VMMS em execução e ISO **local** com o SHA-256 conhecido; UNC é permitida somente no preview. O script recusa colisões de nomes/diretório e falhas de enumeração antes de criar recursos. `Invoke-IsolatedLabSetup.ps1` executa e confere a configuração. Não há exclusão automática em falhas; inspecionar os recursos antes de repetir.

`Start-IsolatedLab.ps1` verifica configuração, disco, mídia e redes antes de iniciar, com orçamento de memória e reserva do host. A criação deixa duas redes `Private`, sem uplink; a VM não inicia automaticamente. `lab/vm/` e os resultados em `artifacts/` ficam fora do Git.

O modo padrão exige a ISO local conhecida e seu hash. Após ejetar a mídia, use `-BootInstalledSystem`: esse modo exige o DVD vazio e prioriza o VHDX próprio antes de iniciar, preservando as mesmas verificações de propriedade e isolamento. O resultado informa `bootMode`; `guestOperatingSystemVerified: false` significa que o script confirma o estado Hyper-V, sem verificar a versão ou o sucesso do boot dentro do guest.

`Set-LabDiskBoot.ps1 -Apply` prioriza o disco sem retirar a ISO e não reinicia a VM. O instalador ainda pode ler a mídia até terminar e reiniciar. A ejeção exige `-EjectInstaller` explícito, somente após confirmar o boot do sistema instalado.

## Saída temporária para instalar a base oficial

`Enable-BuildEgress.ps1` move somente a WAN do laboratório para o **Default Switch já existente**, após instalar e conferir as ACLs. A LAN continua em `PfsenseLigth-TestLAN`, do tipo `Private`. Não foram criados NAT/rotas nem alterados adaptadores físicos ou o firewall do host.

Foram conferidas **14 ACLs no readback** da WAN temporária. O plano restringe a saída aos fluxos previstos de DHCP/DNS e HTTPS para os IPv4 públicos revisados dos serviços EWS/pkg da Netgate; bloqueia o restante de IPv4 e IPv6. As ACLs filtram IP/porta, **não FQDN, SNI ou URL**. IPs compartilhados por CDN não garantem exclusividade de domínio, e DNS/TTL não são atualizados automaticamente: resolver e revisar novamente os destinos antes de outra aplicação.

O script rejeita ACLs adicionais ou divergentes e tenta desconectar a WAN se uma etapa falhar; conferir o resultado da desconexão em caso de erro. Readback de regras não equivale a uma validação completa de isolamento por testes de pacotes. `Disconnect-BuildEgress.ps1` devolve a WAN à rede privada, **mantendo as ACLs**. A retomada só aceita um subconjunto exato, sem duplicatas, do plano aprovado; a WAN desconectada exige seu ID observado. Mudança de destinos exige revisão das regras antigas, sem exclusão automática.

## Console e menu do instalador

`Invoke-LabMenu.ps1` usa **Windows PowerShell 5.1**, WMI e as APIs Hyper-V `Msvm_Keyboard`/thumbnail para operar apenas o guest FreeBSD. Não controla a interface do Windows. Possui oito ações enumeradas: `Snapshot`, seis teclas (`PageDown`, `Enter`, `Tab`, `Up`, `Down`, `Escape`) e `OpenShell` (opção fixa 8 do menu). Cada ação de entrada exige o SHA-256 de um frame previamente inspecionado e é recusada se a imagem mudou.

`Grant-LabConsoleAccess.ps1` usa `Grant-VMConnectAccess` somente para o console desta VM. Isso não concede administração Hyper-V nem enumeração geral de VMs; a concessão não resolveu o acesso pela GUI neste PC. O controle do instalador foi feito pelas APIs do guest, sem ampliar a associação a grupos administrativos.

## Agente nativo em lote

`Build-NativeLabMedia.ps1` executa os testes Go e `go vet`, compila o agente FreeBSD/amd64 sem CGO e cria uma ISO de dados sem boot, com fontes, licença, manifesto e fixtures. `Attach-NativeLabMedia.ps1` verifica a propriedade e o isolamento da VM antes de anexar a mídia. `Invoke-NativeLabDemo.ps1` exige um frame de console inspecionado, verifica hashes, copia arquivos root `0555`/`0444` e executa o lote como `nobody`. É uma ação fixa do operador; não é uma ferramenta disponível ao modelo analítico.

O lote histórico confirmou `runtime: freebsd/amd64`, UID 65534, backend `fixture`, análise `accepted` e `applicationStatus: simulation_only`. Sua mídia foi ejetada e o shell encerrado, conforme o registro daquela execução. `GOMEMLIMIT=64MiB` é apenas alvo flexível do Go. A configuração usa LAN sintética `192.168.10.0/24`, diferente da LAN real observada `192.168.1.0/24`; não houve ingestão de tráfego dessa LAN. [Comandos e limites](../NATIVE-AGENT.md).

## Leitura local e aplicação PF restrita

A leitura local protegida passou seis verificações como `nobody` (UID 65534): aceitação do arquivo válido e recusa de arquivo gravável por terceiros, symlink e três flags de identidade. A proveniência confirma o snapshot do arquivo, sem autenticar o processo ou o boot do sensor. [Resultado](../LOCAL-SOURCE-VALIDATION.json).

O helper root `cmd/artex-lab-enforce` (`pfenforce`) usa `native/labpf` somente no child anchor `userrules/artex_lab`, com endereços de documentação fixos e pacotes controlados por TAP. A prova confirmou baseline, bloqueio de entrada e de saída, controle não afetado, liberações manual e parcial, nova revisão ARTEX `fixture` com duas intenções e novo bloqueio, encaminhamento com TTL 64 → 63 e restauração após expiração de 10 segundos. As regras principais permaneceram iguais e a limpeza foi confirmada. O descritor TAP ficou sob root, modo `0600`; o sysctl de abertura por usuário já estava em `1` e não foi alterado. [Prova, hashes e limites](../PF-LAB-VALIDATION.json).

Os sinais e a resposta analítica foram sintéticos, com zero chamadas à API. Não houve Suricata ao vivo nem detecção de ataque real. O agente padrão permanece em simulação; a aplicação PF exige esse helper explícito de LAB. Não há pacote de produção, daemon ou watchdog independente para limpar regras após morte do processo. A execução terminou com o shell root fechado, menu CE 2.9.2 visível e DVD ejetado, sem reiniciar a VM; as duas interfaces permaneceram `Private`.

As verificações atuais passaram 98 testes Go, `go vet` e 109 testes Node, incluindo 15 da NOC. A renderização em navegador não foi validada. **Desbloquear**, liberação temporária de 15 minutos, novas suspeitas, exceções exatas, remoção e auditoria da NOC continuam apenas na demonstração em memória, sem ligação ao PF ou autenticação de operador em servidor. O perfil [High](../profiles/high/README.md) compartilha o núcleo e é descritivo; não implementa um modelo local mais complexo nem um novo instalador offline.

Ainda é necessário revisar patches/kernel/backports, medir consumo e implementar coleta autenticada, persistência, reconciliação e integração de produção. A ISO de dados não instala pfSense; a mídia offline segue [OFFLINE-INSTALLATION.md](../OFFLINE-INSTALLATION.md) e ainda não está pronta.

## Revalidação de segurança de 08/12

Go 1.27.5: 121 testes e vet aprovados, mídia recompilada e ensaio PF repetido com sucesso. Node 24.23.0: 119 testes. PHP da VM: lint de cinco arquivos e 35 verificações do gateway. O controlador NOC e o transporte local estão preparados, mas ainda faltam o daemon e a validação operacional pelo webConfigurator. Pendências e hashes em [SECURITY-DEPENDENCIES.json](../SECURITY-DEPENDENCIES.json); os resultados anteriores acima são históricos.
