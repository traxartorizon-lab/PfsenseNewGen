# Laboratório isolado

O alvo é uma VM nova Hyper-V, geração 2, 2 vCPUs, 8 GiB de RAM fixa e disco dinâmico de 32 GiB. Esses valores reproduzem o orçamento de RAM desejado; não medem desempenho de um Celeron ou do IDS. A interface exige Secure Boot desativado conforme a [documentação da Netgate](https://docs.netgate.com/pfsense/en/latest/recipes/virtualize-hyper-v.html).

O inventário local identificou Windows Pro e capacidade de memória/disco para esse laboratório, porém os recursos de gerenciamento do Hyper-V estavam desativados e esta sessão não possuía token administrativo. A presença de um hipervisor ativo não demonstra que o serviço completo Hyper-V esteja disponível. Não foi criada nem iniciada uma VM.

Em 07/12/2026, o operador informou ter habilitado o recurso e recebido indicação de reinicialização pendente. A criação e o teste da VM aguardam esse reinício e uma nova verificação do serviço. Nenhum reinício foi solicitado automaticamente por este projeto.

Para habilitar o recurso, use um PowerShell **como Administrador**, após salvar o trabalho:

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart
```

O comando pode retornar necessidade de reinicialização. `-NoRestart` evita reinício automático; uma reinicialização necessária deve ser feita pelo operador. [Instruções Microsoft](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/install-hyper-v).

Na raiz do projeto, o primeiro comando apenas valida a mídia pelo SHA-256 já conferido e imprime o plano. O segundo cria recursos e requer Hyper-V funcional e PowerShell elevado:

```powershell
.\lab\New-IsolatedLab.ps1 -IsoPath '<caminho da ISO já verificada>'
.\lab\New-IsolatedLab.ps1 -IsoPath '<caminho da ISO já verificada>' -Apply
```

O script recusa VM, switches ou diretório já existentes. Não altera recursos de outras VMs nem faz exclusão automática em uma falha. Os arquivos grandes e a configuração gerada ficam em `lab/vm/`, ignorado pelo Git.

As duas redes são **Private**, sem adaptador do host ou placa física. São redes reservadas ao laboratório; não conectar VMs de produção a elas. A VM fica desligada e sem Internet. Assim, o Netgate Installer pode ser iniciado manualmente, mas não consegue completar a instalação online. A etapa de obtenção inicial da base precisa de um caminho de saída controlado separado, ainda não configurado; não conectar a LAN de testes à rede real nem criar bridge para resolver essa dependência. O acesso ao console não exige conectar a rede de produção.

Depois de instalar a base e verificar edição/build/patches, validar o componente FreeBSD em usuário sem privilégios, registrar o consumo e integrar coleta, persistência e helper local. Somente após isso testar bloqueio e reversão em ativos de teste. Os dados atuais da dashboard continuam sintéticos. A preparação da mídia offline está descrita em `OFFLINE-INSTALLATION.md`.
