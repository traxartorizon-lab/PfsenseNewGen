# Instalação no pfSense existente

O objetivo é instalar e atualizar ARTEX/NOC pelo terminal, preservando a instalação atual, regras próprias do administrador e atualizações oficiais Netgate. Não exige reinstalar pela ISO.

`install.sh --check` faz a pré-verificação local, sem alterar configuração e sem acessar a Internet. O alvo inicial é CE 2.9.2, amd64, ABI 1600018 e PHP 8.5. Outras combinações serão adicionadas após validação.

Para instalar/atualizar, o bootstrap usa os alvos exatos do manifesto assinado, permitindo acrescentar futuras versões CE aprovadas sem trocar o comando inicial. Uma combinação desconhecida não é aprovada automaticamente; sem release compatível, nenhum binário é executado. Mudanças de edição ou de formato de versão ainda exigirão revisão do bootstrap.

`--install` e `--update` usam releases assinadas: chave pública fixada no bootstrap, HTTPS, limites de download e verificação do binário antes da execução. O binário verifica também o pacote completo, a combinação real CE/ABI/PHP e a sequência contra downgrade. Não usa download de script encadeado diretamente ao shell.

O mecanismo transacional grava um diário privado antes de alterar arquivos, mantém a versão anterior e recusa arquivos existentes sem procedência ou modificados pelo administrador. Em uma falha, restaura somente arquivos da integração. Uma interrupção mantém um bloqueio de inicialização até a recuperação. A sequência máxima aceita permanece salva após rollback. O instalador exige exclusão mútua com o serviço; não o interrompe à força. Configuração do firewall, firmware, repositórios e regras administrativas não são substituídos por esse mecanismo.

`artexd --recover` recupera uma transação local interrompida; `artexd --rollback` restaura a versão anterior registrada, sem reduzir a proteção contra downgrade. Esses comandos exigem um binário local íntegro e o serviço parado. A recuperação não depende da validade temporal de uma release já instalada. A instalação de arquivos não habilita nem inicia automaticamente o analisador.

O pacote assinado inclui o serviço fixo `artex.sh`. `--supervise` observa coleta e efeitos, encerra o grupo do controlador em falhas e executa a expiração independente antes de reiniciar. Desabilitar a coleta mantém reconciliação e NOC; uma mudança de configuração solicita reinício para carregar o novo contexto. Os testes de processos passaram no FreeBSD; a ativação completa do serviço e a instalação em outra VM continuam pendentes. O instalador recusa alterações enquanto o supervisor estiver ativo, mesmo sem controlador naquele instante.

`artexd --verify-release --manifest CAMINHO --signature CAMINHO --payload CAMINHO` confere assinatura, compatibilidade e conteúdo de arquivos locais sem instalar, criar diário ou aplicar contenção. Aceita inspecionar um pacote de laboratório não aprovado; essa verificação não libera sua instalação.

O pacote de laboratório 0.1.1, sequência 2, com os 14 arquivos incluindo `artex.sh`, passou na verificação nativa por OpenSSL e Go. Os testes recusaram payload e manifesto alterados e confirmaram a preservação da configuração. Nenhuma ativação foi solicitada. Evidência: [RELEASE-LAB-VALIDATION.json](../RELEASE-LAB-VALIDATION.json).

**Ainda não habilitado para produção:** a identidade Ed25519 foi provisionada com chave privada fora do repositório e ACL verificada. O utilitário de assinatura e o instalador transacional estão implementados; as simulações de interrupção, rollback e conflito passaram. Faltam o ensaio completo de instalação/atualização em outra VM, ciclo de serviço e recuperação independente dos bloqueios, além de publicar releases aprovadas. O bootstrap exige `productionReady: true`; nenhuma release foi aprovada/publicada. O comando final terá URL fixa e checksum do próprio bootstrap. Não execute o protótipo em um firewall de produção.
