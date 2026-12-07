# Laboratório isolado

Registro de 07/12/2026: Hyper-V habilitado após reinicialização; a VM `PfsenseLigth-Lab` foi criada e iniciada. Ela usa geração 2, 2 vCPUs e disco dinâmico de 32 GiB. Foi criada com 8 GiB de RAM fixa e iniciada para instalação com **4 GiB**, devido à memória livre do host. Isso não valida desempenho de Celeron nem o orçamento final de 8 GiB. Secure Boot está desativado conforme a [documentação da Netgate](https://docs.netgate.com/pfsense/en/latest/recipes/virtualize-hyper-v.html).

A instalação de **pfSense CE 2.9.2**, build `20261204-0514`, foi concluída e o console confirmou **Bootup complete** no sistema instalado. A VM estava com 4 GiB, 2 vCPUs, disco de 32 GiB e duas redes privadas. A revisão dos patches efetivamente aplicados continua pendente; o ARTEX ainda não foi instalado no guest.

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

`Invoke-LabMenu.ps1` usa **Windows PowerShell 5.1**, WMI e as APIs Hyper-V `Msvm_Keyboard`/thumbnail para operar apenas o guest FreeBSD. Não controla a interface do Windows. Possui sete ações enumeradas: `Snapshot` e seis teclas (`PageDown`, `Enter`, `Tab`, `Up`, `Down`, `Escape`). Cada tecla exige o SHA-256 de um frame previamente inspecionado e é recusada se a imagem mudou.

`Grant-LabConsoleAccess.ps1` usa `Grant-VMConnectAccess` somente para o console desta VM. Isso não concede administração Hyper-V nem enumeração geral de VMs; a concessão não resolveu o acesso pela GUI neste PC. O controle do instalador foi feito pelas APIs do guest, sem ampliar a associação a grupos administrativos.

Após revisar os patches, validar o componente FreeBSD sem privilégios, medir consumo e implementar coleta, persistência e helper local antes de testar bloqueio/reversão. A dashboard continua sintética. A mídia offline segue o plano de `OFFLINE-INSTALLATION.md`; nenhuma ISO offline está pronta.
